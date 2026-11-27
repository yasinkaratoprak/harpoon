package com.harpoon.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * A best-effort, display-only split of raw HTTP/1.x response bytes into messages (interim 1xx, pipelined or
 * desynchronised responses, trailing bytes). Lenient on purpose: LF or CRLF line ends, obsolete folding, duplicate
 * and conflicting headers are reported rather than rejected. It never changes the bytes it is given and is not used to
 * send anything; {@link RawHttp} is left alone.
 */
public final class RawH1Split {

    public enum Framing { CONTENT_LENGTH, CHUNKED, CLOSE_DELIMITED, NO_BODY, UNPARSED }

    public record Header(String name, String value) {
    }

    /**
     * One message as found on the wire.
     *
     * @param offset   where it starts in the bytes
     * @param length   how many bytes it covers (head + body as framed)
     * @param body     the body, de-chunked when {@link Framing#CHUNKED}
     * @param complete false when the bytes ended before the framing said the message ends
     * @param notes    anomalies worth showing (bare LF, folding, conflicting lengths ...)
     */
    public record Message(int offset, int length, String startLine, int status, List<Header> headers, byte[] body,
                          Framing framing, boolean complete, List<String> notes) {

        /** Head lines (CR removed) + blank line + body, for a text view. */
        public String displayText() {
            StringBuilder sb = new StringBuilder(startLine);
            for (Header h : headers) {
                sb.append('\n').append(h.name()).append(':').append(h.value().isEmpty() ? "" : " " + h.value());
            }
            sb.append("\n\n").append(new String(body, bodyCharset()));
            return sb.toString();
        }

        public Charset bodyCharset() {
            for (Header h : headers) {
                if (h.name().equalsIgnoreCase("content-type")) {
                    int i = h.value().toLowerCase(Locale.ROOT).indexOf("charset=");
                    if (i >= 0) {
                        String cs = h.value().substring(i + 8).replace("\"", "").split("[;\\s]", 2)[0];
                        try {
                            return Charset.forName(cs);
                        } catch (RuntimeException ignored) {
                            // bilinmeyen karakter kümesi: aşağıdaki sezgiye düş
                        }
                    }
                }
            }
            return validUtf8(body) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
        }

        public String summary() {
            String what = switch (framing) {
                case CONTENT_LENGTH -> "Content-Length " + body.length;
                case CHUNKED -> "chunked, " + body.length + " bytes de-chunked";
                case CLOSE_DELIMITED -> "until close, " + body.length + " bytes";
                case NO_BODY -> "no body";
                case UNPARSED -> length + " bytes that do not start an HTTP message";
            };
            return (framing == Framing.UNPARSED ? "(unparsed)" : startLine) + " - " + what + (complete ? "" : ", incomplete")
                    + (notes.isEmpty() ? "" : " - " + String.join("; ", notes));
        }
    }

    static final int MAX_MESSAGES = 64;

    private RawH1Split() {
    }

    /**
     * @param requestMethod the method that was sent ({@code HEAD} responses have no body), may be null
     */
    public static List<Message> split(byte[] bytes, String requestMethod) {
        List<Message> out = new ArrayList<>();
        byte[] b = bytes == null ? new byte[0] : bytes;
        boolean head = requestMethod != null && requestMethod.equalsIgnoreCase("HEAD");
        int p = 0;
        while (p < b.length && out.size() < MAX_MESSAGES) {
            if (!startsWith(b, p, "HTTP/")) {
                out.add(new Message(p, b.length - p, "", 0, List.of(), java.util.Arrays.copyOfRange(b, p, b.length),
                        Framing.UNPARSED, true, List.of()));
                break;
            }
            Message m = parseOne(b, p, head);
            out.add(m);
            if (m.length() <= 0) {
                break;
            }
            p += m.length();
        }
        return out;
    }

    private static Message parseOne(byte[] b, int start, boolean headRequest) {
        List<String> notes = new ArrayList<>();
        int end = headEnd(b, start);
        if (end < 0) {
            String text = new String(b, start, b.length - start, StandardCharsets.ISO_8859_1);
            String first = text.split("\r?\n", 2)[0];
            return new Message(start, b.length - start, first, status(first), List.of(), new byte[0], Framing.NO_BODY, false,
                    List.of("the header block has no end"));
        }
        String headText = new String(b, start, end - start, StandardCharsets.ISO_8859_1);
        // headText her zaman bir LF ile biter: split'in ürettiği son boş öğe satır değildir.
        String[] lines = headText.split("\n", -1);
        boolean bareLf = blankLineLength(b, end) == 1;
        List<Header> headers = new ArrayList<>();
        String startLine = "";
        for (int i = 0; i < lines.length - 1; i++) {
            String line = lines[i];
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            } else {
                bareLf = true;
            }
            if (i == 0) {
                startLine = line;
                continue;
            }
            if (line.isEmpty()) {
                continue;
            }
            if ((line.charAt(0) == ' ' || line.charAt(0) == '\t') && !headers.isEmpty()) {
                Header last = headers.remove(headers.size() - 1);
                headers.add(new Header(last.name(), last.value() + " " + line.strip()));
                if (!notes.contains("obsolete line folding")) {
                    notes.add("obsolete line folding");
                }
                continue;
            }
            int c = line.indexOf(':');
            if (c < 0) {
                headers.add(new Header(line, ""));
                if (!notes.contains("header line without a colon")) {
                    notes.add("header line without a colon");
                }
                continue;
            }
            headers.add(new Header(line.substring(0, c), line.substring(c + 1).strip()));
        }
        if (bareLf) {
            notes.add("bare LF line ends");
        }
        int bodyStart = end + blankLineLength(b, end);
        int status = status(startLine);
        String te = joined(headers, "transfer-encoding");
        List<String> lengths = all(headers, "content-length");
        if (lengths.size() > 1) {
            notes.add(lengths.stream().distinct().count() > 1 ? "conflicting Content-Length" : "duplicate Content-Length");
        }
        if (te != null && !lengths.isEmpty()) {
            notes.add("both Transfer-Encoding and Content-Length");
        }

        if (headRequest || (status >= 100 && status < 200) || status == 204 || status == 304) {
            return new Message(start, bodyStart - start, startLine, status, headers, new byte[0], Framing.NO_BODY, true, notes);
        }
        if (te != null && lastCodingIsChunked(te)) {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            int q = bodyStart;
            boolean complete = false;
            while (q < b.length) {
                int lineEnd = indexOf(b, q, (byte) '\n');
                if (lineEnd < 0) {
                    break;
                }
                String sizeLine = new String(b, q, lineEnd - q, StandardCharsets.ISO_8859_1).strip();
                int semi = sizeLine.indexOf(';');
                long size = chunkSize((semi < 0 ? sizeLine : sizeLine.substring(0, semi)).strip());
                if (size < 0) {
                    notes.add("bad chunk size \"" + clip(sizeLine) + "\"");
                    break;
                }
                q = lineEnd + 1;
                if (size == 0) {
                    // trailer bölümü: boş satıra kadar
                    while (q < b.length) {
                        int le = indexOf(b, q, (byte) '\n');
                        if (le < 0) {
                            q = b.length;
                            break;
                        }
                        boolean empty = le == q || (le == q + 1 && b[q] == '\r');
                        q = le + 1;
                        if (empty) {
                            complete = true;
                            break;
                        }
                    }
                    break;
                }
                if (size > b.length - q) {
                    if (size > Integer.MAX_VALUE) {
                        // geçerli onaltılık ama int'e sığmayan boyut: 32 bit ayrıştırıcıları şaşırtan bir sınama olabilir
                        notes.add("chunk size \"" + clip(sizeLine) + "\" is over 2 GiB");
                    }
                    body.write(b, q, b.length - q);
                    q = b.length;
                    break;
                }
                // 0 <= size <= b.length - q: int'e sığar
                body.write(b, q, (int) size);
                q += (int) size;
                if (q < b.length && b[q] == '\r') {
                    q++;
                }
                if (q < b.length && b[q] == '\n') {
                    q++;
                }
            }
            return new Message(start, q - start, startLine, status, headers, body.toByteArray(), Framing.CHUNKED, complete, notes);
        }
        if (!lengths.isEmpty()) {
            long n;
            try {
                n = Long.parseLong(lengths.get(0).strip());
            } catch (NumberFormatException e) {
                notes.add("Content-Length is not a number");
                return closeDelimited(b, start, bodyStart, startLine, status, headers, notes);
            }
            long avail = b.length - bodyStart;
            int take = (int) Math.min(Math.max(0, n), avail);
            return new Message(start, bodyStart - start + take, startLine, status, headers,
                    java.util.Arrays.copyOfRange(b, bodyStart, bodyStart + take), Framing.CONTENT_LENGTH, avail >= n, notes);
        }
        return closeDelimited(b, start, bodyStart, startLine, status, headers, notes);
    }

    private static Message closeDelimited(byte[] b, int start, int bodyStart, String startLine, int status,
                                          List<Header> headers, List<String> notes) {
        return new Message(start, b.length - start, startLine, status, headers,
                java.util.Arrays.copyOfRange(b, bodyStart, b.length), Framing.CLOSE_DELIMITED, true, notes);
    }

    /** Offset of the line break that ends the header block (the blank line starts right after the last header). */
    private static int headEnd(byte[] b, int start) {
        for (int i = start; i < b.length; i++) {
            if (b[i] == '\n') {
                int j = i + 1;
                if (j < b.length && b[j] == '\n') {
                    return i + 1;
                }
                if (j + 1 < b.length && b[j] == '\r' && b[j + 1] == '\n') {
                    return i + 1;
                }
            }
        }
        return -1;
    }

    private static int blankLineLength(byte[] b, int at) {
        return at < b.length && b[at] == '\r' ? 2 : 1;
    }

    private static int status(String startLine) {
        String[] parts = startLine.split(" ", 3);
        if (parts.length < 2) {
            return 0;
        }
        try {
            return Integer.parseInt(parts[1].strip());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /**
     * A chunk size of hex digits only, or -1 when it is not one: empty, a sign (Long.parseLong takes "-5" and "+5"),
     * any other character, or too large for a long.
     */
    private static long chunkSize(String s) {
        if (s.isEmpty()) {
            return -1;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return -1;
            }
        }
        try {
            return Long.parseLong(s, 16);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean lastCodingIsChunked(String te) {
        String[] codings = te.split(",");
        return codings[codings.length - 1].strip().equalsIgnoreCase("chunked");
    }

    private static String joined(List<Header> headers, String name) {
        List<String> v = all(headers, name);
        return v.isEmpty() ? null : String.join(",", v);
    }

    private static List<String> all(List<Header> headers, String name) {
        List<String> out = new ArrayList<>();
        for (Header h : headers) {
            if (h.name().strip().equalsIgnoreCase(name)) {
                out.add(h.value());
            }
        }
        return out;
    }

    private static boolean startsWith(byte[] b, int p, String prefix) {
        if (b.length - p < prefix.length()) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (b[p + i] != prefix.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static int indexOf(byte[] b, int from, byte v) {
        for (int i = from; i < b.length; i++) {
            if (b[i] == v) {
                return i;
            }
        }
        return -1;
    }

    private static boolean validUtf8(byte[] b) {
        CharsetDecoder d = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            d.decode(java.nio.ByteBuffer.wrap(b));
            return true;
        } catch (java.nio.charset.CharacterCodingException e) {
            return false;
        }
    }

    private static String clip(String s) {
        return s.length() <= 40 ? s : s.substring(0, 40) + "…";
    }
}
