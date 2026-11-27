package com.harpoon;

import com.harpoon.core.RawH1Split;
import com.harpoon.core.RawH1Split.Framing;
import com.harpoon.core.RawH1Split.Message;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for the display-only response split ({@link RawH1Split}) with hostile chunk sizes: it must never
 * throw (a throw used to leave Requester's Raw view stuck in "Sending…"), must say what was wrong, and must never change
 * the bytes it is given.
 */
class RawH1FixSplitTest {

    private static final String CHUNKED_HEAD = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    /** {@code RawH1Split.MAX_MESSAGES} (package-private): past it the rest of the bytes is not split any more. */
    private static final int MAX_MESSAGES = 64;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Splits a copy-protected array: no throw, input untouched, messages in bounds, contiguous and complete. */
    private static List<Message> splitChecked(byte[] bytes, String method) {
        byte[] pristine = bytes.clone();
        List<Message> out = assertDoesNotThrow(() -> RawH1Split.split(bytes, method),
                () -> "split threw for " + printable(pristine));
        assertArrayEquals(pristine, bytes, () -> "split changed its input: " + printable(pristine));
        checkInvariants(bytes, out);
        return out;
    }

    private static void checkInvariants(byte[] bytes, List<Message> out) {
        int at = 0;
        for (Message m : out) {
            assertEquals(at, m.offset(), () -> "messages are contiguous: " + describe(bytes, out));
            assertTrue(m.length() > 0, () -> "a message covers at least one byte: " + describe(bytes, out));
            assertTrue((long) m.offset() + m.length() <= bytes.length, () -> "message inside the bytes: " + describe(bytes, out));
            assertTrue(m.body().length <= bytes.length, () -> "body no larger than the input: " + describe(bytes, out));
            // The Raw view renders these on the FX thread: a throw there would wedge it just the same.
            assertDoesNotThrow(m::summary, () -> "summary() threw: " + describe(bytes, out));
            assertDoesNotThrow(m::displayText, () -> "displayText() threw: " + describe(bytes, out));
            assertDoesNotThrow(m::bodyCharset, () -> "bodyCharset() threw: " + describe(bytes, out));
            at = m.offset() + m.length();
        }
        if (out.size() < MAX_MESSAGES) {
            assertEquals(bytes.length, at, () -> "every byte is in some message: " + describe(bytes, out));
        }
    }

    // ---- hostile chunk sizes that are not hex digits (or do not fit a long) ----

    @ParameterizedTest(name = "chunk size \"{0}\"")
    @ValueSource(strings = {"-5", "+5", "-0", "+0", "-8000000000000000", "-7fffffffffffffff", "ffffffffffffffff",
            "10000000000000000", "0x5", "5 5", "5\t5", " 5", "-5;ext=1", "+5;x"})
    void aMalformedChunkSizeIsReportedNotThrown(String size) {
        byte[] bytes = b(CHUNKED_HEAD + size + "\r\nhello\r\n0\r\n\r\n");
        List<Message> out = splitChecked(bytes, "GET");

        Message first = out.get(0);
        assertEquals(Framing.CHUNKED, first.framing());
        assertEquals(200, first.status());
        assertFalse(first.complete(), "a body with a bad chunk size is not a complete message");
        assertEquals(0, first.body().length, "nothing is de-chunked past the bad size line");
        String expected = "bad chunk size \"" + size.strip() + "\"";
        assertTrue(first.notes().contains(expected), () -> "notes " + first.notes() + " should contain " + expected);
        assertTrue(first.summary().contains(expected), first.summary());
        // The bytes after the bad size line are still shown (as unparsed bytes), not dropped.
        assertEquals(CHUNKED_HEAD.length(), first.length());
        assertEquals(2, out.size(), out.toString());
        assertEquals(Framing.UNPARSED, out.get(1).framing());
        assertArrayEquals(b(size + "\r\nhello\r\n0\r\n\r\n"), out.get(1).body());
    }

    @Test
    void aBadChunkSizeAfterAGoodChunkKeepsWhatWasDeChunked() {
        byte[] bytes = b(CHUNKED_HEAD + "5\r\nhello\r\n-3\r\nabc\r\n0\r\n\r\n");
        Message first = splitChecked(bytes, null).get(0);
        assertArrayEquals(b("hello"), first.body());
        assertFalse(first.complete());
        assertTrue(first.notes().contains("bad chunk size \"-3\""), first.notes().toString());
    }

    // ---- sizes that are hex digits but far larger than the bytes (used to be described as overflowing) ----

    @ParameterizedTest(name = "chunk size \"{0}\"")
    @ValueSource(strings = {"7fffffffffffffff", "100000000", "80000000", "7fffffff", "ffffffff", "0000000000000000000000000000000000000000000000100000000"})
    void anOversizedChunkSizeTakesTheRestAsAnIncompleteBody(String size) {
        byte[] bytes = b(CHUNKED_HEAD + size + "\r\nhello\r\n0\r\n\r\n");
        List<Message> out = splitChecked(bytes, "GET");
        assertEquals(1, out.size(), out.toString());
        Message m = out.get(0);
        assertEquals(Framing.CHUNKED, m.framing());
        assertFalse(m.complete(), "the bytes end long before the chunk does");
        assertArrayEquals(b("hello\r\n0\r\n\r\n"), m.body(), "the rest of the bytes is the (partial) chunk");
        assertEquals(bytes.length, m.length());
        assertTrue(m.summary().contains("incomplete"), m.summary());
    }

    /**
     * A size such as "7fffffffffffffff" or "100000000" is valid hex that fits a long, so it is taken as one huge chunk;
     * besides "incomplete", a note must name it (it overflows 32-bit parsers, a likely desync probe).
     */
    @ParameterizedTest(name = "chunk size \"{0}\"")
    @ValueSource(strings = {"7fffffffffffffff", "100000000"})
    void anOversizedChunkSizeIsNamedInTheNotes(String size) {
        byte[] bytes = b(CHUNKED_HEAD + size + "\r\nhello\r\n0\r\n\r\n");
        Message m = splitChecked(bytes, "GET").get(0);
        assertTrue(m.notes().stream().anyMatch(n -> n.contains("chunk size") && n.contains(size)),
                () -> "expected a note naming chunk size " + size + ", notes were " + m.notes() + " (summary: " + m.summary() + ")");
    }

    // ---- well-formed chunked bodies are unchanged by the fix ----

    @Test
    void wellFormedChunkedBodiesStillDeChunk() {
        byte[] bytes = b(CHUNKED_HEAD + "5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0005\r\nworld\r\na \r\nabcdefghij\r\n0\r\n"
                + "X-Trailer: t\r\n\r\n");
        List<Message> out = splitChecked(bytes, "GET");
        assertEquals(1, out.size());
        Message m = out.get(0);
        assertEquals(Framing.CHUNKED, m.framing());
        assertTrue(m.complete());
        assertEquals(List.of(), m.notes());
        assertArrayEquals(b("hello0123456789worldabcdefghij"), m.body());
        assertEquals(bytes.length, m.length());

        // LF-only framing, then a pipelined second response.
        byte[] lf = b("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n3\nabc\n0\n\nHTTP/1.1 204 No Content\r\n\r\n");
        List<Message> two = splitChecked(lf, "GET");
        assertEquals(2, two.size(), two.toString());
        assertArrayEquals(b("abc"), two.get(0).body());
        assertTrue(two.get(0).complete());
        assertEquals(204, two.get(1).status());
    }

    // ---- deterministic fuzz of the chunked parser ----

    @Test
    void theChunkedParserNeverThrowsOnRandomBodies() {
        Random rnd = new Random(0x5A17C0DEL);
        String[] heads = {
                CHUNKED_HEAD,
                "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 4\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                "HTTP/1.0 500 X\r\ntransfer-encoding:CHUNKED\r\n\r\n",
        };
        String[] sizes = {"0", "1", "5", "a", "F", "-5", "+5", "-0", "7fffffffffffffff", "8000000000000000",
                "ffffffffffffffff", "100000000", "80000000", "7fffffff", "", " ", "\t5", "5;", ";5", "5;a=b",
                "0x10", "g", "-", "+", "00000000000000000001", "-8000000000000000"};
        String[] ends = {"\r\n", "\n", "\r", "", "\r\r\n"};
        int cases = 4000;
        for (int i = 0; i < cases; i++) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.writeBytes(b(heads[rnd.nextInt(heads.length)]));
            int parts = rnd.nextInt(8);
            for (int p = 0; p < parts; p++) {
                switch (rnd.nextInt(6)) {
                    case 0 -> { // a random hex size of up to 18 digits
                        int digits = 1 + rnd.nextInt(18);
                        for (int d = 0; d < digits; d++) {
                            out.write("0123456789abcdefABCDEF".charAt(rnd.nextInt(22)));
                        }
                    }
                    case 1 -> out.writeBytes(b(sizes[rnd.nextInt(sizes.length)]));
                    case 2 -> out.writeBytes(b(ends[rnd.nextInt(ends.length)]));
                    case 3 -> { // chunk data, any byte values
                        byte[] data = new byte[rnd.nextInt(40)];
                        rnd.nextBytes(data);
                        out.writeBytes(data);
                    }
                    case 4 -> out.writeBytes(b("0\r\n\r\n"));
                    default -> out.writeBytes(b(rnd.nextBoolean() ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                            : "X-T: 1\r\n\r\n"));
                }
            }
            byte[] bytes = out.toByteArray();
            String method = switch (rnd.nextInt(3)) {
                case 0 -> null;
                case 1 -> "GET";
                default -> "HEAD";
            };
            // splitChecked's failure messages carry the exact bytes of the case.
            List<Message> split = splitChecked(bytes, method);
            assertFalse(split.isEmpty(), () -> "non-empty bytes give at least one message: " + printable(bytes));
        }
        // Completely random bytes after the chunked head, including size lines made of any byte value.
        for (int i = 0; i < 1000; i++) {
            byte[] tail = new byte[rnd.nextInt(64)];
            rnd.nextBytes(tail);
            byte[] head = b(CHUNKED_HEAD);
            byte[] bytes = new byte[head.length + tail.length];
            System.arraycopy(head, 0, bytes, 0, head.length);
            System.arraycopy(tail, 0, bytes, head.length, tail.length);
            splitChecked(bytes, "GET");
        }
    }

    private static String describe(byte[] bytes, List<Message> out) {
        StringBuilder sb = new StringBuilder(printable(bytes)).append(" ->");
        for (Message m : out) {
            sb.append(" [").append(m.offset()).append('+').append(m.length()).append(' ').append(m.framing()).append(']');
        }
        return sb.toString();
    }

    private static String printable(byte[] bytes) {
        StringBuilder sb = new StringBuilder("\"");
        for (byte x : bytes) {
            int v = x & 0xFF;
            if (v >= 0x20 && v < 0x7F && v != '\\') {
                sb.append((char) v);
            } else {
                sb.append(String.format("\\x%02X", v));
            }
        }
        return sb.append('"').toString();
    }
}
