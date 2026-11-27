package com.harpoon;

import com.harpoon.core.RawH1Split;
import com.harpoon.core.WireText;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The raw editor's lossless text form ({@link WireText}) and the best-effort response split ({@link RawH1Split}). */
class WireTextTest {

    private static final char CR = WireText.CR_MARK;
    private static final char LF = WireText.LF_MARK;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    // ---- WireText ----

    @Test
    void everyByteValueSurvivesTheRoundTrip() {
        byte[] all = new byte[256];
        for (int i = 0; i < 256; i++) {
            all[i] = (byte) i;
        }
        assertArrayEquals(all, WireText.decode(WireText.encode(all)).bytes());
        Random rnd = new Random(42);
        for (int n = 0; n < 200; n++) {
            byte[] r = new byte[rnd.nextInt(300)];
            rnd.nextBytes(r);
            assertArrayEquals(r, WireText.decode(WireText.encode(r)).bytes(), "random sample " + n);
        }
    }

    @Test
    void lineEndsAreVisibleMarkersAndOtherBytesUseTheHexFallback() {
        String text = WireText.encode(b("A\r\nB\nC\rD\tE\u0000\u00e9"));
        assertEquals("A" + CR + LF + "\nB" + LF + "\nC" + CR + "D" + WireText.TAB_MARK + "E\\x00\\xE9", text);
        // Ters eğik çizgi yalnızca bir kaçış gibi okunacaksa kodlanır.
        assertEquals("C:\\dir", WireText.encode(b("C:\\dir")));
        assertEquals("\\x5Cx41", WireText.encode(b("\\x41")));
        assertArrayEquals(b("\\x41"), WireText.decode("\\x5Cx41").bytes());
        assertArrayEquals(b("{\"a\":\"\\n\"}"), WireText.decode("{\"a\":\"\\n\"}").bytes(), "JSON escapes stay text");
    }

    @Test
    void unmarkedLineBreaksAreLayoutAndTypedTextIsUtf8() {
        assertArrayEquals(b("AB"), WireText.decode("A\nB").bytes());
        assertArrayEquals("ç".getBytes(StandardCharsets.UTF_8), WireText.decode("ç").bytes());
        assertArrayEquals("😀".getBytes(StandardCharsets.UTF_8), WireText.decode("😀").bytes());
        assertArrayEquals(b("a\tb"), WireText.decode("a\tb").bytes(), "a typed tab is a tab");
    }

    @Test
    void splitMarkersBecomeWriteBoundariesAndAreNeverSent() {
        WireText.Decoded d = WireText.decode("HEAD" + CR + LF + "\n" + WireText.SPLIT_MARK + "BODY" + WireText.SPLIT_MARK
                + WireText.SPLIT_MARK + "!" + WireText.SPLIT_MARK);
        assertArrayEquals(b("HEAD\r\nBODY!"), d.bytes());
        assertEquals(List.of(6, 10), d.splits(), "duplicates and a trailing marker are dropped");
        assertEquals(List.of(6, 4, 1), WireText.pieces(d.bytes(), d.splits(), 0).stream().map(p -> p.length).toList());
        assertEquals(List.of(3, 3, 3, 1, 1), WireText.pieces(d.bytes(), d.splits(), 3).stream().map(p -> p.length).toList());
        assertEquals("HEAD" + CR + LF + "\n" + WireText.SPLIT_MARK + "BODY" + WireText.SPLIT_MARK + "!",
                WireText.encode(d.bytes(), d.splits()));
    }

    @Test
    void typedAndPastedLineBreaksBecomeCrLfMarkers() {
        // Enter satır sonunda (␊'den sonra): yeni boş bir CRLF satırı, imleç onun başında.
        WireText.Insertion atEnd = WireText.adaptInsertion("\n", LF);
        assertEquals("\n" + CR + LF, atEnd.text());
        assertEquals(1, atEnd.caret());
        // Satırın ortasında: satır CRLF ile bölünür.
        WireText.Insertion mid = WireText.adaptInsertion("\n", 'x');
        assertEquals("" + CR + LF + "\n", mid.text());
        assertEquals(3, mid.caret());
        // Yapıştırma: LF ve CRLF satır sonları işaretlenir, zaten işaretli olanlar olduğu gibi kalır.
        assertEquals("a" + CR + LF + "\nb" + CR + LF + "\nc" + CR + "d",
                WireText.adaptInsertion("a\nb\r\nc\rd", 'z').text());
        String copied = WireText.encode(b("x\r\ny\n"));
        assertEquals(copied, WireText.adaptInsertion(copied, -1).text(), "text copied from the editor is unchanged");
        assertNull(WireText.adaptInsertion("plain", 'q'));
    }

    // ---- RawH1Split ----

    @Test
    void pipelinedResponsesAndTrailingBytesAreSplit() {
        byte[] wire = b("HTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                + "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\nX-T: 1\r\n\r\n"
                + "garbage");
        List<RawH1Split.Message> m = RawH1Split.split(wire, "GET");
        assertEquals(4, m.size());
        assertEquals(100, m.get(0).status());
        assertEquals(RawH1Split.Framing.NO_BODY, m.get(0).framing());
        assertEquals("ok", new String(m.get(1).body(), StandardCharsets.ISO_8859_1));
        assertEquals(RawH1Split.Framing.CHUNKED, m.get(2).framing());
        assertEquals("abcde", new String(m.get(2).body(), StandardCharsets.ISO_8859_1));
        assertTrue(m.get(2).complete());
        assertEquals(RawH1Split.Framing.UNPARSED, m.get(3).framing());
        assertEquals("garbage", new String(m.get(3).body(), StandardCharsets.ISO_8859_1));
        int covered = m.stream().mapToInt(RawH1Split.Message::length).sum();
        assertEquals(wire.length, covered, "every byte belongs to exactly one part");
    }

    @Test
    void anomaliesAreReportedNotRejected() {
        RawH1Split.Message m = RawH1Split.split(b("HTTP/1.1 200 OK\nContent-Length: 5\nContent-Length: 3\nX-F: a\r\n b\r\n\nhel"),
                null).get(0);
        assertTrue(m.notes().contains("bare LF line ends"), m.notes().toString());
        assertTrue(m.notes().contains("conflicting Content-Length"), m.notes().toString());
        assertTrue(m.notes().contains("obsolete line folding"), m.notes().toString());
        assertFalse(m.complete(), "5 bytes announced, 3 arrived");
        assertEquals("a b", m.headers().get(2).value());

        RawH1Split.Message clean = RawH1Split.split(b("HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody until close"), null).get(0);
        assertTrue(clean.notes().isEmpty(), clean.notes().toString());
        assertEquals(RawH1Split.Framing.CLOSE_DELIMITED, clean.framing());
        assertEquals("HTTP/1.1 200 OK\nA: b\n\nbody until close", clean.displayText());

        RawH1Split.Message head = RawH1Split.split(b("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"), "HEAD").get(0);
        assertEquals(RawH1Split.Framing.NO_BODY, head.framing());
        assertTrue(head.complete());

        RawH1Split.Message cut = RawH1Split.split(b("HTTP/1.1 200 OK\r\nServer: x"), null).get(0);
        assertFalse(cut.complete());
        assertEquals("HTTP/1.1 200 OK", cut.startLine());
    }
}
