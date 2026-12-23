package com.harpoon.interop;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Entry;
import com.harpoon.core.Json;
import java.nio.charset.*;
import java.nio.file.*;
import java.io.IOException;
import java.time.OffsetDateTime;
import java.util.*;
import java.util.regex.Pattern;

/** Validates the whole bounded archive before exposing any entries. No network or project settings access. */
public final class HarImporter {
    private HarImporter() { }
    public static List<Entry> read(Path file) throws IOException {
        if (Files.size(file) > Json.MAX_BYTES) throw new IllegalArgumentException("HAR exceeds the 8 MiB import limit");
        try (var in = Files.newInputStream(file)) {
            return parse(in.readNBytes(Json.MAX_BYTES + 1));
        }
    }
    public static List<Entry> parse(byte[] bytes) {
        JsonNode root = Json.parse(bytes);
        List<Entry> entries = new ArrayList<>();
        try {
            JsonNode log = object(root, "log");
            if (!string(log, "version").equals("1.2")) fail("log.version must be 1.2");
            identity(object(log, "creator"));
            if (log.has("browser")) identity(object(log, "browser"));
            if (log.has("pages")) for (JsonNode p : array(log, "pages")) {
                date(string(p, "startedDateTime")); string(p, "id"); string(p, "title"); object(p, "pageTimings");
            }
            for (JsonNode item : array(log, "entries")) {
                try { entries.add(entry(item)); }
                catch (RuntimeException ex) { throw new IllegalArgumentException("Invalid HAR entry " + (entries.size() + 1) + ": required field, URL, date or body is invalid"); }
            }
        } catch (IllegalArgumentException ex) { throw ex; }
        catch (RuntimeException ex) { throw new IllegalArgumentException("Invalid HAR structure"); }
        return List.copyOf(entries);
    }
    private static Entry entry(JsonNode item) {
        long time = date(string(item, "startedDateTime"));
        long duration = (long) number(item, "time", 0);
        JsonNode req = object(item, "request"), res = object(item, "response");
        object(item, "cache");
        JsonNode timings = object(item, "timings");
        for (String key : List.of("send", "wait", "receive")) number(timings, key, -1);
        for (String key : List.of("blocked", "dns", "connect", "ssl")) if (timings.has(key)) number(timings, key, -1);
        String method = string(req, "method"), url = string(req, "url");
        if (!method.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) fail("method");
        Target target = target(url);
        pairs(req, "queryString");
        for (JsonNode message : List.of(req, res)) {
            pairs(message, "headers"); pairs(message, "cookies");
            // unused sizes: Chrome subtracts the header size and can report less than -1
            integer(message, "headersSize", Integer.MIN_VALUE); integer(message, "bodySize", Integer.MIN_VALUE);
            string(message, "httpVersion");
        }
        int status = integer(res, "status", 0);
        if (status > 999 || (status > 0 && status < 100)) fail("status");
        String statusText = string(res, "statusText"); clean(statusText);
        string(res, "redirectURL");
        JsonNode content = object(res, "content");
        integer(content, "size", Integer.MIN_VALUE); string(content, "mimeType");
        byte[] responseBody = body(content, false);
        if (res.has("_harpoonWireBodyBase64")) responseBody = Base64.getDecoder().decode(string(res, "_harpoonWireBodyBase64"));
        byte[] requestBody = new byte[0];
        if (req.has("postData")) {
            JsonNode post = object(req, "postData");
            if (post.has("mimeType")) string(post, "mimeType");
            if (post.has("params")) {
                List<String> params = new ArrayList<>();
                for (JsonNode p : array(post, "params")) {
                    String name = string(p, "name");
                    if (p.has("fileName") && !post.has("text")) fail("File postData requires text");
                    params.add(java.net.URLEncoder.encode(name, StandardCharsets.UTF_8) + "="
                            + java.net.URLEncoder.encode(p.has("value") ? string(p, "value") : "", StandardCharsets.UTF_8));
                }
                if (!post.has("text")) {
                    if (!post.path("mimeType").asText().startsWith("application/x-www-form-urlencoded")) fail("postData requires text");
                    requestBody = String.join("&", params).getBytes(StandardCharsets.UTF_8);
                }
            } else if (!post.has("text")) fail("postData requires text or params");
            if (post.has("text")) requestBody = body(post, true);
        }
        String requestLine = method + " " + target.path() + " " + version(req);
        return new Entry(0, time, target.tls(), target.host(), target.port(), method, target.path(), status,
                wire(requestLine, req, requestBody, req.has("postData") && !req.get("postData").has("_harpoonBodyBase64"), multiplexed(req) ? target.authority() : null),
                wire(version(res) + " " + status + " " + statusText, res, responseBody, !res.has("_harpoonWireBodyBase64"), null), duration);
    }
    private record Target(boolean tls, String authority, String host, int port, String path) { }
    private static final Pattern URL = Pattern.compile("(?i)(https?|wss?)://([^/?#]*)([^#]*)(?:#.*)?");
    private static final Pattern AUTHORITY = Pattern.compile("(\\[[0-9A-Fa-f:.]+]|[^\\s:@\\[\\]\\\\]+)(?::([0-9]{0,5}))?");
    /**
     * Splits the URL without java.net.URI, which refuses characters browsers send unescaped (such as | { } ^) and host
     * names with an underscore. The path and query stay exactly as recorded; WebSocket handshakes are HTTP requests.
     */
    private static Target target(String url) {
        clean(url);
        var u = URL.matcher(url);
        if (!u.matches()) fail("HTTP URL required");
        var a = AUTHORITY.matcher(u.group(2));
        if (!a.matches()) fail("URL host");
        String scheme = u.group(1).toLowerCase(Locale.ROOT);
        boolean tls = scheme.equals("https") || scheme.equals("wss");
        int port = a.group(2) == null || a.group(2).isEmpty() ? (tls ? 443 : 80) : Integer.parseInt(a.group(2));
        if (port < 1 || port > 65535) fail("URL port");
        // a raw space would split the request line
        String path = u.group(3).replace(" ", "%20");
        return new Target(tls, u.group(2), a.group(1).replaceAll("[\\[\\]]", ""), port, path.startsWith("/") ? path : "/" + path);
    }
    private static byte[] body(JsonNode n, boolean request) {
        if (request && n.has("_harpoonBodyBase64")) return Base64.getDecoder().decode(string(n, "_harpoonBodyBase64"));
        String text = n.has("text") ? string(n, "text") : "";
        if (n.has("encoding")) {
            if (!string(n, "encoding").equals("base64")) fail("Unsupported content encoding");
            return Base64.getDecoder().decode(text);
        }
        Charset charset = StandardCharsets.UTF_8;
        String mime = n.path("mimeType").asText();
        var m = Pattern.compile("(?i)charset=\"?([^;\" ]+)").matcher(mime);
        if (m.find()) {
            // a name Java does not know is no reason to refuse the archive: the text is already decoded, UTF-8 keeps it
            try { charset = Charset.forName(m.group(1)); }
            catch (IllegalArgumentException ex) { charset = StandardCharsets.UTF_8; }
        }
        return text.getBytes(charset);
    }
    /** The version for the HTTP/1 wire form: HTTP/2 and HTTP/3 messages are kept as HTTP/1.1, like captured ones. */
    private static String version(JsonNode n) {
        String v = string(n, "httpVersion"); clean(v);
        if (v.isBlank() || v.equalsIgnoreCase("unknown")) return "HTTP/1.1";
        if (!v.matches("(?i)(HTTP/)?[123](\\.[01])?|h[23]")) fail("HTTP version");
        return v.matches("(?i)HTTP/1\\.[01]") ? v.toUpperCase(Locale.ROOT) : "HTTP/1.1";
    }
    /** An HTTP/2 or HTTP/3 message: its target is in pseudo-headers and its body length is not declared by a header. */
    private static boolean multiplexed(JsonNode n) {
        if (string(n, "httpVersion").matches("(?i)(HTTP/)?[23](\\.0)?|h[23]")) return true;
        for (JsonNode h : n.get("headers")) if (string(h, "name").startsWith(":")) return true;
        return false;
    }
    private static boolean hasHeader(JsonNode message, String name) {
        for (JsonNode h : message.get("headers")) if (string(h, "name").equalsIgnoreCase(name)) return true;
        return false;
    }
    /** @param authority for a multiplexed request, the host HTTP/1 needs in a Host header; {@code null} adds nothing */
    private static byte[] wire(String line, JsonNode message, byte[] body, boolean decoded, String authority) {
        StringBuilder head = new StringBuilder(line).append("\r\n");
        if (authority != null && !hasHeader(message, "Host")) {
            String host = authority;
            for (JsonNode h : message.get("headers")) if (string(h, "name").equals(":authority")) host = string(h, "value");
            clean(host); head.append("Host: ").append(host).append("\r\n");
        }
        for (JsonNode h : message.get("headers")) {
            String name = string(h, "name"), value = string(h, "value"); clean(name); clean(value);
            if (name.isEmpty()) fail("Header name");
            if (name.startsWith(":")) continue;
            if (decoded && (name.equalsIgnoreCase("Content-Encoding") || name.equalsIgnoreCase("Transfer-Encoding")
                    || name.equalsIgnoreCase("Content-Length"))) continue;
            head.append(name).append(": ").append(value).append("\r\n");
        }
        boolean undeclared = authority != null && body.length > 0
                && !hasHeader(message, "Content-Length") && !hasHeader(message, "Transfer-Encoding");
        if (decoded || undeclared) head.append("Content-Length: ").append(body.length).append("\r\n");
        var encoded = new java.io.ByteArrayOutputStream();
        // Latin-1 keeps recorded bytes; text beyond it (a Turkish header or URL) would become '?', so that is UTF-8.
        // Decided per line: a Unicode URL must not encode headers a second time that were exported byte by byte.
        for (String part : head.append("\r\n").toString().split("(?<=\n)")) {
            boolean latin1 = part.chars().allMatch(c -> c <= 0xFF);
            encoded.writeBytes(part.getBytes(latin1 ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8));
        }
        byte[] prefix = encoded.toByteArray();
        byte[] out = Arrays.copyOf(prefix, prefix.length + body.length);
        System.arraycopy(body, 0, out, prefix.length, body.length); return out;
    }
    /** Deduplication includes target and wire bytes, excluding timestamps and local ids. */
    public static List<Entry> deduplicate(List<Entry> incoming, Collection<Entry> existing) {
        Set<String> hashes = new HashSet<>(); existing.forEach(e -> hashes.add(hash(e)));
        return incoming.stream().filter(e -> hashes.add(hash(e))).toList();
    }
    private static String hash(Entry e) {
        try {
            var md = java.security.MessageDigest.getInstance("SHA-256");
            md.update((e.tls() + "\n" + e.host() + "\n" + e.port() + "\n" + e.method() + "\n" + e.path() + "\n" + e.status()).getBytes(StandardCharsets.UTF_8));
            for (byte[] b : new byte[][]{e.request(), e.response()}) {
                byte[] bytes = b == null ? new byte[0] : b;
                md.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array()); md.update(bytes);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (java.security.NoSuchAlgorithmException ex) { throw new AssertionError(ex); }
    }
    private static void identity(JsonNode n) { string(n, "name"); string(n, "version"); }
    private static long date(String s) {
        try { return OffsetDateTime.parse(s).toInstant().toEpochMilli(); }
        catch (RuntimeException ex) { throw new IllegalArgumentException("Invalid HAR date"); }
    }
    private static void pairs(JsonNode n, String key) {
        for (JsonNode p : array(n, key)) { string(p, "name"); string(p, "value"); }
    }
    private static JsonNode object(JsonNode n, String key) {
        JsonNode v = n.get(key); if (v == null || !v.isObject()) fail(key + " must be an object"); return v;
    }
    private static JsonNode array(JsonNode n, String key) {
        JsonNode v = n.get(key); if (v == null || !v.isArray()) fail(key + " must be an array"); return v;
    }
    private static String string(JsonNode n, String key) {
        JsonNode v = n.get(key); if (v == null || !v.isTextual()) fail(key + " must be a string"); return v.textValue();
    }
    private static double number(JsonNode n, String key, double min) {
        JsonNode v = n.get(key); if (v == null || !v.isNumber() || !Double.isFinite(v.doubleValue()) || v.doubleValue() < min) fail(key + " must be a number"); return v.doubleValue();
    }
    private static int integer(JsonNode n, String key, int min) {
        number(n, key, min); if (!n.get(key).isIntegralNumber() || !n.get(key).canConvertToInt()) fail(key + " must be an integer"); return n.get(key).intValue();
    }
    private static void clean(String s) { if (s.contains("\r") || s.contains("\n") || s.indexOf(0) >= 0) fail("Invalid line break"); }
    private static void fail(String message) { throw new IllegalArgumentException("Invalid HAR: " + message); }
}
