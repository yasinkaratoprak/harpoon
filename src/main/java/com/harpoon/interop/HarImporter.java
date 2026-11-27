package com.harpoon.interop;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Entry;
import com.harpoon.core.Json;
import java.net.URI;
import java.nio.charset.*;
import java.nio.file.*;
import java.io.IOException;
import java.time.OffsetDateTime;
import java.util.*;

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
        URI uri = URI.create(url);
        if (!("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                || uri.getHost() == null || uri.getRawUserInfo() != null || uri.getPort() > 65535) fail("HTTP URL required");
        boolean tls = uri.getScheme().equalsIgnoreCase("https");
        String path = uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
        pairs(req, "queryString");
        for (JsonNode message : List.of(req, res)) {
            pairs(message, "headers"); pairs(message, "cookies");
            integer(message, "headersSize", -1); integer(message, "bodySize", -1);
            string(message, "httpVersion");
        }
        int status = integer(res, "status", 0);
        if (status > 599 || (status > 0 && status < 100)) fail("status");
        String statusText = string(res, "statusText"); clean(statusText);
        string(res, "redirectURL");
        JsonNode content = object(res, "content");
        integer(content, "size", 0); string(content, "mimeType");
        byte[] responseBody = body(content, false);
        if (res.has("_harpoonWireBodyBase64")) responseBody = Base64.getDecoder().decode(string(res, "_harpoonWireBodyBase64"));
        byte[] requestBody = new byte[0];
        if (req.has("postData")) {
            JsonNode post = object(req, "postData"); string(post, "mimeType");
            if (post.has("params")) {
                List<String> params = new ArrayList<>();
                for (JsonNode p : array(post, "params")) {
                    String name = string(p, "name");
                    if (p.has("fileName")) fail("File postData requires text");
                    params.add(java.net.URLEncoder.encode(name, StandardCharsets.UTF_8) + "="
                            + java.net.URLEncoder.encode(string(p, "value"), StandardCharsets.UTF_8));
                }
                if (!post.has("text")) {
                    if (!post.path("mimeType").asText().startsWith("application/x-www-form-urlencoded")) fail("postData requires text");
                    requestBody = String.join("&", params).getBytes(StandardCharsets.UTF_8);
                }
            } else if (!post.has("text")) fail("postData requires text or params");
            if (post.has("text")) requestBody = body(post, true);
        }
        return new Entry(0, time, tls, uri.getHost(), uri.getPort() < 0 ? (tls ? 443 : 80) : uri.getPort(),
                method, path, status, wire(method + " " + path + " " + version(req), req, requestBody),
                wire(version(res) + " " + status + " " + statusText, res, responseBody, !res.has("_harpoonWireBodyBase64")), duration);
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
        var m = java.util.regex.Pattern.compile("(?i)charset=\"?([^;\" ]+)").matcher(mime);
        if (m.find()) charset = Charset.forName(m.group(1));
        return text.getBytes(charset);
    }
    private static String version(JsonNode n) {
        String v = string(n, "httpVersion"); clean(v);
        if (v.isBlank()) return "HTTP/1.1";
        if (!v.matches("(?i)(HTTP/)?[123](\\.[01])?|h[23]")) fail("HTTP version");
        return v;
    }
    private static byte[] wire(String line, JsonNode message, byte[] body) {
        return wire(line, message, body, false);
    }
    private static byte[] wire(String line, JsonNode message, byte[] body, boolean decoded) {
        StringBuilder head = new StringBuilder(line).append("\r\n");
        for (JsonNode h : message.get("headers")) {
            String name = string(h, "name"), value = string(h, "value"); clean(name); clean(value);
            if (name.isEmpty()) fail("Header name");
            if (decoded && (name.equalsIgnoreCase("Content-Encoding") || name.equalsIgnoreCase("Transfer-Encoding")
                    || name.equalsIgnoreCase("Content-Length"))) continue;
            head.append(name).append(": ").append(value).append("\r\n");
        }
        if (decoded) head.append("Content-Length: ").append(body.length).append("\r\n");
        byte[] prefix = head.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1);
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
