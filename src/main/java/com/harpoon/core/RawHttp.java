package com.harpoon.core;

import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpHeadersFactory;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpDecoderConfig;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpHeadersFactory;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * HTTP mesajlarını "tel formatı" (wire) bayt dizisi olarak taşır; arayüzde düzenlenebilir metne çevirir.
 * Başlıklar ISO-8859-1, gövde ise geçerli UTF-8 ise UTF-8, değilse ISO-8859-1 olarak gösterilir
 * (böylece ikili veri kayıpsız gidip gelir).
 */
public final class RawHttp {

    /**
     * Arayüzde gösterilen metin, geri çevirirken gövdede kullanılacak karakter kümesi ve gövdenin ham baytları
     * (hex döküm gibi bayt-kesin gösterimler metne çözüp geri kodlamanın bilgi kaybına yol açabileceği durumlar
     * için).
     *
     * @param decoding what display decoding did, e.g. "Content-Encoding: br (decoded for display)"; {@code null}
     *                 when the body had no Content-Encoding or decoding was not requested
     */
    public record View(String text, Charset bodyCharset, byte[] bodyBytes, String decoding) {
        public View(String text, Charset bodyCharset, byte[] bodyBytes) {
            this(text, bodyCharset, bodyBytes, null);
        }
    }

    private RawHttp() {
    }

    /** Header names and values are test input: a fuzzed name like {@code X[]} must pass, not be refused by Netty. */
    private static final HttpHeadersFactory ANY_HEADERS = DefaultHttpHeadersFactory.headersFactory().withValidation(false);

    /**
     * The HTTP/1.1 limits shared by the proxy and its upstream connections. Header names and values are not validated;
     * repeated identical Content-Length values are read as one (RFC 9112, 6.3), conflicting ones stay an error.
     */
    static HttpDecoderConfig decoderConfig(int maxChunkSize) {
        return new HttpDecoderConfig().setMaxInitialLineLength(16384).setMaxHeaderSize(32768).setMaxChunkSize(maxChunkSize)
                .setHeadersFactory(ANY_HEADERS).setTrailersFactory(ANY_HEADERS).setAllowDuplicateContentLengths(true);
    }

    /**
     * {@link #decoderConfig} for what a target answers: a head whose lines end with a bare LF is read too, as browsers
     * and curl do (RFC 9112, 2.2). Requests keep the strict rule, where two readings of one message are dangerous.
     */
    static HttpDecoderConfig responseDecoderConfig(int maxChunkSize) {
        return decoderConfig(maxChunkSize).setStrictLineParsing(false);
    }

    // ---- Netty nesnesi -> wire ----

    public static byte[] toWire(FullHttpRequest req) {
        StringBuilder sb = new StringBuilder();
        sb.append(req.method().name()).append(' ').append(req.uri()).append(' ')
                .append(req.protocolVersion().text()).append("\r\n");
        appendHeaders(sb, req.headers());
        return join(sb, ByteBufUtil.getBytes(req.content()));
    }

    public static byte[] toWire(FullHttpResponse res) {
        StringBuilder sb = new StringBuilder();
        sb.append(res.protocolVersion().text()).append(' ').append(res.status().code()).append(' ')
                .append(res.status().reasonPhrase()).append("\r\n");
        appendHeaders(sb, res.headers());
        return join(sb, ByteBufUtil.getBytes(res.content()));
    }

    private static void appendHeaders(StringBuilder sb, HttpHeaders headers) {
        for (Map.Entry<String, String> e : headers) {
            if (isSyntheticHttp2Header(e.getKey())) {
                continue;
            }
            sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
        }
        sb.append("\r\n");
    }

    private static boolean isSyntheticHttp2Header(String name) {
        return name != null && name.regionMatches(true, 0, "x-http2-", 0, 8);
    }

    private static byte[] join(StringBuilder head, byte[] body) {
        byte[] h = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = Arrays.copyOf(h, h.length + body.length);
        System.arraycopy(body, 0, out, h.length, body.length);
        return out;
    }

    // ---- wire -> Netty nesnesi ----

    public static FullHttpRequest parseRequest(byte[] wire) {
        int split = headEnd(wire);
        String head = new String(wire, 0, split < 0 ? wire.length : split, StandardCharsets.ISO_8859_1);
        byte[] body = split < 0 ? new byte[0] : Arrays.copyOfRange(wire, split + 4, wire.length);
        String[] lines = head.split("\r\n");
        String[] first = lines[0].trim().split(" ", 3);
        if (first.length < 2) {
            throw new IllegalArgumentException("Invalid request line: " + lines[0]);
        }
        HttpVersion version = first.length == 3 ? HttpVersion.valueOf(first[2].trim()) : HttpVersion.HTTP_1_1;
        FullHttpRequest req = new DefaultFullHttpRequest(
                version, HttpMethod.valueOf(first[0]), first[1], Unpooled.wrappedBuffer(body), ANY_HEADERS, ANY_HEADERS);
        addHeaders(req.headers(), lines);
        return req;
    }

    public static FullHttpResponse parseResponse(byte[] wire) {
        int split = headEnd(wire);
        String head = new String(wire, 0, split < 0 ? wire.length : split, StandardCharsets.ISO_8859_1);
        byte[] body = split < 0 ? new byte[0] : Arrays.copyOfRange(wire, split + 4, wire.length);
        String[] lines = head.split("\r\n");
        String[] first = lines[0].trim().split(" ", 3);
        if (first.length < 2) {
            throw new IllegalArgumentException("Invalid status line: " + lines[0]);
        }
        HttpResponseStatus status = HttpResponseStatus.valueOf(
                Integer.parseInt(first[1]), first.length == 3 ? first[2] : "");
        FullHttpResponse res = new DefaultFullHttpResponse(
                HttpVersion.valueOf(first[0]), status, Unpooled.wrappedBuffer(body), ANY_HEADERS, ANY_HEADERS);
        addHeaders(res.headers(), lines);
        return res;
    }

    /**
     * Rewrite Rules / eklentiler yalnızca gövdeyi değiştirdiğinde başlıktaki {@code Content-Length}
     * bayatlar; hedefe ya da tarayıcıya yanlış çerçeveli (desync'e açık) bir mesaj giderdi. Bu metot,
     * gövde boyutu değişmiş ama {@code Content-Length} başlığına kurallar DOKUNMAMIŞSA (ve orijinalde
     * tutarlıysa) değeri yeni gövdeye göre günceller. Gövdesiz ve uzunluksuz bir mesaja (ör. GET) kural gövde
     * eklediyse {@code Content-Length} eklenir.
     *
     * <p>Bilerek yalnızca proxy hattında (kuralların çalıştığı noktada) kullanılır. Requester/Fuzzer gibi
     * manuel araçlar yazılanı aynen göndermeli (ör. Content-Length fuzzing, desync probe'ları), bu yüzden
     * {@link #parseRequest}/{@link #parseResponse} çerçevelemeye dokunmaz. Kullanıcının kuralıyla
     * kasıtlı değiştirdiği değerlere, {@code Transfer-Encoding: chunked} mesajlara ve gövdesi
     * değişmeyen mesajlara (ör. HEAD yanıtı, 304) dokunulmaz.
     *
     * @param original kuralların uygulanmasından ÖNCEKİ wire
     * @param modified kurallar/eklentiler uygulandıktan SONRAKİ wire
     */
    public static byte[] refreshStaleContentLength(byte[] original, byte[] modified) {
        if (original == null || modified == null || original == modified || Arrays.equals(original, modified)) {
            return modified;
        }
        int originalSplit = headEnd(original);
        int modifiedSplit = headEnd(modified);
        if (originalSplit < 0 || modifiedSplit < 0) {
            return modified;
        }
        int originalBody = original.length - (originalSplit + 4);
        int modifiedBody = modified.length - (modifiedSplit + 4);
        if (originalBody == modifiedBody) {
            return modified;
        }
        String originalHead = new String(original, 0, originalSplit, StandardCharsets.ISO_8859_1);
        String modifiedHead = new String(modified, 0, modifiedSplit, StandardCharsets.ISO_8859_1);
        if (CHUNKED.matcher(modifiedHead).find()) {
            return modified;
        }
        String originalLength = declaredContentLength(originalHead);
        String modifiedLength = declaredContentLength(modifiedHead);
        if (originalLength == null && modifiedLength == null && originalBody == 0) {
            // A message without a body (a GET) was given one: without a length the receiver would not read it.
            return join(new StringBuilder(modifiedHead).append("\r\nContent-Length: ").append(modifiedBody).append("\r\n\r\n"),
                    Arrays.copyOfRange(modified, modifiedSplit + 4, modified.length));
        }
        if (originalLength == null || !originalLength.equals(modifiedLength)
                || !originalLength.equals(Integer.toString(originalBody))) {
            return modified;
        }
        String fixed = CONTENT_LENGTH.matcher(modifiedHead).replaceAll("Content-Length: " + modifiedBody);
        return join(new StringBuilder(fixed).append("\r\n\r\n"),
                Arrays.copyOfRange(modified, modifiedSplit + 4, modified.length));
    }

    /** The Content-Length value (repeated identical ones count once), "a, b" for conflicting ones, or {@code null}. */
    private static String declaredContentLength(String head) {
        Matcher m = CONTENT_LENGTH.matcher(head);
        java.util.Set<String> values = new java.util.LinkedHashSet<>();
        while (m.find()) {
            values.add(m.group(1).trim());
        }
        return values.isEmpty() ? null : String.join(", ", values);
    }

    private static void addHeaders(HttpHeaders headers, String[] lines) {
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                String name = lines[i].substring(0, colon).trim();
                if (!isSyntheticHttp2Header(name)) {
                    headers.add(name, lines[i].substring(colon + 1).trim());
                }
            }
        }
    }

    // ---- wire <-> düzenlenebilir metin ----

    /** Görüntüleme için açılan/alınan gövdenin en fazla kaç bayt tutacağı (UI thread'inin çok büyük
     *  bir yanıtı metne çevirirken donmasını/aşırı bellek kullanmasını önler). Bu sınır yalnızca
     *  {@code decodeBody=true} (salt-okunur gösterim) yolunda uygulanır; isteklerin yeniden
     *  gönderilmesinde kullanılan {@code decodeBody=false} yoluna DOKUNMAZ. */
    private static final int MAX_DISPLAY_BODY = 8 * 1024 * 1024;

    /** @param decodeBody yanıt gösteriminde gzip/deflate gövdeyi açar (yalnızca görüntü için) */
    public static View toView(byte[] wire, boolean decodeBody) {
        // Recorded responses are the target's own bytes, so the lines of the head can end with a bare LF.
        int blank = blankLine(wire);
        int split = blank > 0 && wire[blank - 1] == '\r' ? blank - 1 : blank;
        String head = new String(wire, 0, split < 0 ? wire.length : split, StandardCharsets.ISO_8859_1);
        byte[] body = split < 0 ? new byte[0]
                : Arrays.copyOfRange(wire, blank + (wire[blank + 1] == '\r' ? 3 : 2), wire.length);
        String decoding = null;
        if (decodeBody) {
            Decoded d = decompress(head, body);
            body = d.body();
            decoding = d.note();
            if (body.length > MAX_DISPLAY_BODY) {
                body = cutForDisplay(body);
            }
        }
        Charset cs = isValidUtf8(body) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
        String text = head.replace("\r\n", "\n") + "\n\n" + new String(body, cs);
        return new View(text, cs, body, decoding);
    }

    /** Düzenlenmiş metni tekrar wire'a çevirir; Content-Length'i gövdeye göre düzeltir. */
    public static byte[] fromView(String text, Charset bodyCharset) {
        return fromView(text, bodyCharset, true);
    }

    /**
     * Düzenlenmiş metni tekrar wire'a çevirir.
     *
     * @param updateContentLength {@code false} ise mevcut Content-Length başlığına dokunulmaz
     *                            (ör. Fuzzer doğrudan Content-Length değerini fuzz ederken)
     */
    public static byte[] fromView(String text, Charset bodyCharset, boolean updateContentLength) {
        // Only the header lines are normalised: a CRLF in the body (multipart, binary) is content.
        Matcher blankLine = BLANK_LINE.matcher(text);
        boolean hasBody = blankLine.find();
        String head = hasBody ? text.substring(0, blankLine.start()) : text;
        byte[] body = (hasBody ? text.substring(blankLine.end()) : "").getBytes(bodyCharset);
        head = head.replace("\r\n", "\n").replace("\n", "\r\n");
        if (updateContentLength) {
            head = fixContentLength(head, body.length);
        }
        StringBuilder sb = new StringBuilder(head).append("\r\n\r\n");
        return join(sb, body);
    }

    private static final Pattern BLANK_LINE = Pattern.compile("\\r?\\n\\r?\\n");
    private static final Pattern CONTENT_LENGTH = Pattern.compile("(?im)^content-length:[ \\t]*([^\\r\\n]*)$");
    private static final Pattern CHUNKED = Pattern.compile("(?im)^transfer-encoding:.*chunked");

    private static String fixContentLength(String head, int length) {
        if (CHUNKED.matcher(head).find()) {
            return head;
        }
        String existing = declaredContentLength(head);
        if (existing != null) {
            if (!isDigitsOrEmpty(existing)) {
                // A non-numeric value or conflicting headers are deliberate: do not overwrite, do not add another one.
                return head;
            }
            return CONTENT_LENGTH.matcher(head).replaceAll("Content-Length: " + length);
        }
        return length > 0 ? head + "\r\nContent-Length: " + length : head;
    }

    private static boolean isDigitsOrEmpty(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    // ---- yardımcılar ----

    private static int headEnd(byte[] b) {
        for (int i = 0; i + 3 < b.length; i++) {
            if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
                return i;
            }
        }
        return -1;
    }

    /** The LF that ends the last header line (an empty line follows, with or without CR), or -1. */
    private static int blankLine(byte[] b) {
        for (int i = 0; i + 1 < b.length; i++) {
            if (b[i] == '\n' && (b[i + 1] == '\n' || (b[i + 1] == '\r' && i + 2 < b.length && b[i + 2] == '\n'))) {
                return i;
            }
        }
        return -1;
    }

    private static final Pattern ENCODING = Pattern.compile("(?im)^content-encoding:[ \\t]*([^\\r\\n]*)$");

    /** Display decoding result: the bytes to show and what happened, for the editor's indicator. */
    record Decoded(byte[] body, String note) { }

    /**
     * Decodes the Content-Encoding codings (all headers, comma-separated, last applied first) for display only.
     * Every step stops at {@link #MAX_DISPLAY_BODY} output bytes, so a decompression bomb can never allocate more
     * than that; a larger result is shown truncated and says so. An unknown coding or invalid data leaves the body
     * exactly as received. The stored and replayed bytes are never touched.
     */
    static Decoded decompress(String head, byte[] body) {
        java.util.List<String> codings = new java.util.ArrayList<>();
        Matcher m = ENCODING.matcher(head);
        while (m.find()) {
            for (String c : m.group(1).split(",")) {
                String coding = c.strip().toLowerCase(java.util.Locale.ROOT);
                if (!coding.isEmpty() && !coding.equals("identity")) codings.add(coding);
            }
        }
        if (codings.isEmpty() || body.length == 0) {
            return new Decoded(body, null);
        }
        String label = "Content-Encoding: " + String.join(", ", codings);
        byte[] current = body;
        boolean truncated = false;
        for (int i = codings.size() - 1; i >= 0; i--) {
            String coding = codings.get(i);
            byte[] next;
            try {
                next = switch (coding) {
                    case "gzip", "x-gzip" -> capped(new GZIPInputStream(new ByteArrayInputStream(current)));
                    case "deflate" -> inflate(current);
                    case "br" -> capped(new org.brotli.dec.BrotliInputStream(new ByteArrayInputStream(current)));
                    case "zstd" -> capped(new io.airlift.compress.v3.zstd.ZstdInputStream(new ByteArrayInputStream(current)));
                    default -> null;
                };
            } catch (IOException | RuntimeException e) {
                return new Decoded(body, label + " (not decoded: invalid " + coding + " data, shown as received)");
            }
            if (next == null) {
                return new Decoded(body, label + " (not decoded: unsupported coding " + coding + ")");
            }
            if (next.length > MAX_DISPLAY_BODY) {
                truncated = true;
                next = cutForDisplay(next);
            }
            current = next;
        }
        return new Decoded(current, label + (truncated ? " (decoded for display, stopped at 8 MiB)" : " (decoded for display)"));
    }

    /** The first {@code MAX_DISPLAY_BODY} bytes, without a UTF-8 character that the cut would split. */
    private static byte[] cutForDisplay(byte[] b) {
        int lead = MAX_DISPLAY_BODY - 1;
        while (lead > MAX_DISPLAY_BODY - 4 && (b[lead] & 0xC0) == 0x80) {
            lead--;
        }
        int v = b[lead] & 0xFF;
        int length = v >= 0xF0 ? 4 : v >= 0xE0 ? 3 : v >= 0xC0 ? 2 : 1;
        return Arrays.copyOf(b, lead + length > MAX_DISPLAY_BODY ? lead : MAX_DISPLAY_BODY);
    }

    /** At most {@code MAX_DISPLAY_BODY + 1} bytes: the extra byte only tells that the limit was reached. */
    private static byte[] capped(java.io.InputStream in) throws IOException {
        try (in) {
            return in.readNBytes(MAX_DISPLAY_BODY + 1);
        }
    }

    /** "deflate" is meant to be zlib-wrapped, but raw deflate is common in the wild: try both. */
    private static byte[] inflate(byte[] data) throws IOException {
        try {
            return capped(new InflaterInputStream(new ByteArrayInputStream(data)));
        } catch (java.util.zip.ZipException e) {
            java.util.zip.Inflater raw = new java.util.zip.Inflater(true);
            try {
                return capped(new InflaterInputStream(new ByteArrayInputStream(data), raw));
            } finally {
                raw.end();
            }
        }
    }

    static boolean isValidUtf8(byte[] b) {
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(b));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    /** Yanıtın durum kodunu wire'ı tam ayrıştırmadan okur (Fuzzer gibi yüksek hacimli akışlar için). */
    public static int responseStatus(byte[] wire) {
        String[] parts = firstLine(wire).split(" ");
        if (parts.length < 2) {
            return 0;
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** İstek satırından "METHOD URL" özeti (liste görünümü için). */
    public static String firstLine(byte[] wire) {
        int end = 0;
        while (end < wire.length && wire[end] != '\r' && wire[end] != '\n') {
            end++;
        }
        return new String(wire, 0, end, StandardCharsets.ISO_8859_1);
    }
}
