package com.harpoon.interop;

import com.harpoon.core.Entry;
import com.harpoon.core.Json;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/** HAR 1.2 interchange. Wire bodies are retained without passing through an HTTP encoder. */
public final class HarExporter {
    private HarExporter() { }

    public static String export(List<Entry> entries, boolean redact) {
        StringBuilder out = new StringBuilder();
        try { write(out, entries.iterator(), redact); }
        catch (java.io.IOException ex) { throw new IllegalArgumentException("Unable to encode JSON"); }
        return out.toString();
    }

    /**
     * Streaming export: the archive is written entry by entry, so only the entry in hand (and whatever page the
     * iterator keeps) is in memory. Redaction is the same as {@link #export}. Every entry is checked against the shared
     * JSON limits before it is written. Returns the number of entries written.
     */
    public static int write(Appendable out, Iterator<Entry> entries, boolean redact) throws java.io.IOException {
        return write(out, entries, redact, true);
    }

    /**
     * @param readableByHarpoon {@code true} checks every entry against the limits of Harpoon's own JSON reader (what
     *                          the in-memory export has always done); {@code false} writes entries of any size, for
     *                          the "export all" archive that other tools read
     */
    public static int write(Appendable out, Iterator<Entry> entries, boolean redact, boolean readableByHarpoon)
            throws java.io.IOException {
        out.append("{\n  \"log\" : {\n    \"version\" : \"1.2\",\n    \"creator\" : ")
                .append(Json.write(creator())).append(",\n    \"entries\" : [ ");
        int count = 0;
        while (entries.hasNext()) {
            String json = Json.writePretty(entry(entries.next(), redact));
            if (readableByHarpoon) Json.parse(json);
            if (count++ > 0) out.append(", ");
            out.append(json);
        }
        out.append(" ]\n  }\n}\n");
        return count;
    }

    private static Map<String, Object> creator() {
        Map<String, Object> creator = new LinkedHashMap<>();
        creator.put("name", "Harpoon"); creator.put("version", com.harpoon.HarpoonVersion.get());
        return creator;
    }

    private static Map<String, Object> entry(Entry e, boolean redact) {
        {
            Message req = message(e.request()), res = message(e.response());
            String url = e.url();
            if (redact && url.contains("?")) url = url.substring(0, url.indexOf('?')) + "?redacted";
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("method", e.method()); request.put("url", url);
            request.put("httpVersion", req.version(false));
            request.put("headers", req.headers(redact)); request.put("cookies", req.cookies(false, redact));
            request.put("queryString", query(url));
            request.put("headersSize", -1); request.put("bodySize", redact ? 0 : req.body.length);
            if (!redact && req.body.length > 0) {
                Map<String, Object> post = new LinkedHashMap<>();
                post.put("mimeType", req.header("Content-Type", "application/octet-stream"));
                post.put("text", new String(req.body, StandardCharsets.UTF_8));
                // HAR 1.2 has no binary request encoding. This private extension preserves bytes locally.
                post.put("_harpoonBodyBase64", Base64.getEncoder().encodeToString(req.body));
                request.put("postData", post);
            }
            Map<String, Object> response = new LinkedHashMap<>();
            String[] line = res.line.split(" ", 3);
            response.put("status", Math.max(0, e.status()));
            response.put("statusText", line.length == 3 ? line[2] : "");
            response.put("httpVersion", res.version(true)); response.put("headers", res.headers(redact));
            response.put("cookies", res.cookies(true, redact));
            response.put("redirectURL", redact ? "" : res.header("Location", ""));
            response.put("headersSize", -1); response.put("bodySize", redact ? 0 : res.body.length);
            byte[] decoded = redact ? new byte[0] : res.decodedBody();
            response.put("content", Map.of("size", decoded.length,
                    "mimeType", res.header("Content-Type", "application/octet-stream"),
                    "encoding", "base64", "text", Base64.getEncoder().encodeToString(decoded)));
            if (!redact) response.put("_harpoonWireBodyBase64", Base64.getEncoder().encodeToString(res.body));
            long duration = Math.max(0, e.durationMillis());
            return Map.of("startedDateTime", Instant.ofEpochMilli(e.timeMillis()).toString(), "time", duration,
                    "request", request, "response", response, "cache", Map.of(),
                    "timings", Map.of("send", 0, "wait", duration, "receive", 0));
        }
    }

    private static List<Map<String, String>> query(String url) {
        List<Map<String, String>> values = new ArrayList<>();
        String query;
        try { query = java.net.URI.create(url).getRawQuery(); }
        catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Cannot export an entry with an invalid HTTP URL"); }
        if (query != null) for (String pair : query.split("&")) {
            String[] p = pair.split("=", 2);
            values.add(Map.of("name", decode(p[0]), "value", p.length == 2 ? decode(p[1]) : ""));
        }
        return values;
    }
    private static String decode(String value) {
        try { return java.net.URLDecoder.decode(value, StandardCharsets.UTF_8); }
        catch (IllegalArgumentException ex) { return value; }
    }
    private static boolean secret(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.contains("authorization") || n.contains("cookie") || n.contains("token")
                || n.contains("key") || n.contains("secret") || n.contains("password");
    }
    private static Message message(byte[] bytes) {
        if (bytes == null) return new Message("", List.of(), new byte[0]);
        String wire = new String(bytes, StandardCharsets.ISO_8859_1);
        int end = wire.indexOf("\r\n\r\n");
        String[] lines = (end < 0 ? wire : wire.substring(0, end)).split("\r\n");
        List<Map<String, String>> headers = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) headers.add(Map.of("name", lines[i].substring(0, colon), "value", lines[i].substring(colon + 1).strip()));
        }
        return new Message(lines[0], headers, end < 0 ? new byte[0] : Arrays.copyOfRange(bytes, end + 4, bytes.length));
    }
    private record Message(String line, List<Map<String, String>> fields, byte[] body) {
        String version(boolean response) {
            String[] p = line.split(" ");
            return response ? (p.length > 0 && p[0].startsWith("HTTP/") ? p[0] : "HTTP/1.1")
                    : (p.length > 2 ? p[2] : "HTTP/1.1");
        }
        String header(String name, String fallback) {
            return fields.stream().filter(h -> h.get("name").equalsIgnoreCase(name)).map(h -> h.get("value")).findFirst().orElse(fallback);
        }
        List<Map<String, String>> headers(boolean redact) {
            return fields.stream().map(h -> redact && (secret(h.get("name")) || h.get("name").equalsIgnoreCase("Location")
                    || h.get("name").equalsIgnoreCase("Referer"))
                    ? Map.of("name", h.get("name"), "value", "[REDACTED]") : h).toList();
        }
        byte[] decodedBody() {
            byte[] decoded = body;
            try {
                if (header("Transfer-Encoding", "").equalsIgnoreCase("chunked")) {
                    var chunks = new java.io.ByteArrayOutputStream();
                    int offset = 0;
                    while (true) {
                        int end = offset;
                        while (end + 1 < decoded.length && !(decoded[end] == 13 && decoded[end + 1] == 10)) end++;
                        if (end + 1 >= decoded.length) throw new IllegalArgumentException();
                        String size = new String(decoded, offset, end - offset, StandardCharsets.US_ASCII).split(";", 2)[0];
                        int count = Integer.parseInt(size.strip(), 16); offset = end + 2;
                        if (count == 0) break;
                        if (count < 0 || count > decoded.length - offset - 2 || decoded[offset + count] != 13 || decoded[offset + count + 1] != 10) throw new IllegalArgumentException();
                        chunks.write(decoded, offset, count); offset += count + 2;
                    }
                    decoded = chunks.toByteArray();
                }
                String coding = header("Content-Encoding", "").toLowerCase(Locale.ROOT);
                if (!coding.isEmpty() && !coding.equals("identity")) {
                    java.io.InputStream input = switch (coding) {
                        case "gzip", "x-gzip" -> new java.util.zip.GZIPInputStream(new java.io.ByteArrayInputStream(decoded));
                        case "deflate" -> new java.util.zip.InflaterInputStream(new java.io.ByteArrayInputStream(decoded));
                        default -> throw new IllegalArgumentException();
                    };
                    try (input) { decoded = input.readNBytes(Json.MAX_BYTES + 1); }
                    if (decoded.length > Json.MAX_BYTES) throw new IllegalArgumentException();
                }
                return decoded;
            } catch (java.io.IOException | IllegalArgumentException ex) {
                throw new IllegalArgumentException("Cannot export undecodable response content as HAR");
            }
        }
        List<Map<String, String>> cookies(boolean response, boolean redact) {
            List<Map<String, String>> cookies = new ArrayList<>();
            for (var h : fields) if (h.get("name").equalsIgnoreCase(response ? "Set-Cookie" : "Cookie")) {
                String value = response ? h.get("value").split(";", 2)[0] : h.get("value");
                for (String part : value.split(";")) {
                    String[] p = part.strip().split("=", 2);
                    if (p.length == 2) cookies.add(Map.of("name", p[0], "value", redact ? "[REDACTED]" : p[1]));
                }
            }
            return cookies;
        }
    }
}
