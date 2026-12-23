package com.harpoon;

import com.harpoon.core.*;
import com.harpoon.interop.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class HarInteropTest {
    @TempDir Path temp;
    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    private static Entry sample(int id) {
        return new Entry(id, 1735689600000L, true, "example.test", 8443, "POST", "/hello?a=secret", 201,
                bytes("POST /hello?a=secret HTTP/1.1\r\nHost: example.test:8443\r\nAuthorization: Bearer secret\r\nCookie: sid=secret\r\nContent-Type: application/octet-stream\r\n\r\n\u0000\u00ff"),
                bytes("HTTP/1.1 201 Created\r\nSet-Cookie: sid=secret; Secure\r\nContent-Type: application/octet-stream\r\n\r\n\u0001\u00fe"), 14);
    }
    @Test void roundTripIntoFreshProject() throws Exception {
        List<Entry> original = List.of(sample(1), sample(2));
        var parsed = HarImporter.parse(HarExporter.export(original, false).getBytes(StandardCharsets.UTF_8));
        try (HistoryStore store = new HistoryStore(temp.resolve("history.db"))) {
            parsed.forEach(e -> store.add(e, assigned -> { }));
            List<Entry> saved = store.loadAll(); assertEquals(2, saved.size());
            for (int i = 0; i < saved.size(); i++) {
                Entry a = original.get(i), b = saved.get(i);
                assertEquals(a.method(), b.method()); assertEquals(a.host(), b.host());
                assertEquals(a.path(), b.path()); assertEquals(a.status(), b.status());
                assertArrayEquals(a.request(), b.request()); assertArrayEquals(a.response(), b.response());
                assertEquals(a.durationMillis(), b.durationMillis()); assertEquals(a.timeMillis(), b.timeMillis());
            }
        }
    }
    @Test void compressedContentIsStandardHarAndWireStillRoundTrips() throws Exception {
        var compressed = new java.io.ByteArrayOutputStream();
        try (var gzip = new java.util.zip.GZIPOutputStream(compressed)) { gzip.write(bytes("hello")); }
        byte[] prefix = bytes("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n");
        byte[] wire = java.util.Arrays.copyOf(prefix, prefix.length + compressed.size());
        System.arraycopy(compressed.toByteArray(), 0, wire, prefix.length, compressed.size());
        Entry base = sample(1);
        Entry entry = new Entry(1, base.timeMillis(), true, base.host(), base.port(), base.method(), base.path(), 200, base.request(), wire, 10);
        String json = HarExporter.export(List.of(entry), false);
        assertArrayEquals(bytes("hello"), Base64.getDecoder().decode(Json.parse(json).path("log").path("entries").get(0).path("response").path("content").path("text").asText()));
        assertArrayEquals(wire, HarImporter.parse(json.getBytes(StandardCharsets.UTF_8)).getFirst().response());
    }
    @Test void redactionOmitsSecretsFromEveryRepresentation() {
        String json = HarExporter.export(List.of(sample(1)), true);
        assertFalse(json.contains("Bearer secret")); assertFalse(json.contains("sid=secret"));
        assertFalse(json.contains("a=secret")); assertFalse(json.contains("_harpoonBodyBase64"));
        var e = HarImporter.parse(json.getBytes(StandardCharsets.UTF_8)).getFirst();
        assertEquals(0, RawHttp.toView(e.response(), false).bodyBytes().length);
    }
    @Test void browserFixtureAndDedupe() throws Exception {
        byte[] fixture = getClass().getResourceAsStream("/interop/browser.har").readAllBytes();
        var entries = HarImporter.parse(fixture); assertEquals(1, entries.size());
        assertEquals("/hello?q=one", entries.getFirst().path());
        assertArrayEquals(bytes("hello"), RawHttp.toView(entries.getFirst().response(), false).bodyBytes());
        assertEquals(1, HarImporter.deduplicate(List.of(entries.getFirst(), entries.getFirst()), List.of()).size());
        assertTrue(HarImporter.deduplicate(entries, entries).isEmpty());
    }
    @Test void malformedArchiveNeverReturnsAPartialList() {
        String json = HarExporter.export(List.of(sample(1), sample(2)), false);
        var root = (com.fasterxml.jackson.databind.node.ObjectNode) Json.parse(json);
        ((com.fasterxml.jackson.databind.node.ObjectNode) root.path("log").path("entries").get(1).path("response")).remove("content");
        var ex = assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(Json.write(root).getBytes(StandardCharsets.UTF_8)));
        assertTrue(ex.getMessage().contains("entry 2"));
        assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(bytes("{}")));
        assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(bytes("{oops")));
    }
    @Test void invalidTypesEncodingAndHeaderInjectionAreRejected() {
        for (String field : List.of("headers", "cookies", "queryString", "httpVersion", "headersSize", "bodySize", "method", "url")) {
            var root = (com.fasterxml.jackson.databind.node.ObjectNode) Json.parse(HarExporter.export(List.of(sample(1)), false));
            ((com.fasterxml.jackson.databind.node.ObjectNode) root.path("log").path("entries").get(0).path("request")).remove(field);
            assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(Json.write(root).getBytes(StandardCharsets.UTF_8)), field);
        }
        String json = HarExporter.export(List.of(sample(1)), false);
        assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(json.replace("base64", "unknown").getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> HarImporter.parse(json.replace("Bearer secret", "bad\\r\\nInjected: yes").getBytes(StandardCharsets.UTF_8)));
    }

    // ---- archives as browsers really write them ----

    private static String browserEntry(String url, String version, String headers, String extra, String response) {
        return """
                {"startedDateTime":"2026-11-03T12:00:00.000+03:00","time":12.5,"cache":{},
                 "timings":{"blocked":-1,"dns":-1,"connect":-1,"ssl":-1,"send":0.1,"wait":10,"receive":2},
                 "request":{"method":"%s","url":"%s","httpVersion":"%s","headers":[%s],"queryString":[],"cookies":[],
                            "headersSize":-1,"bodySize":0%s},
                 "response":%s}""".formatted(extra.isEmpty() ? "GET" : "POST", url, version, headers, extra, response);
    }
    private static String browserResponse(String version, int status, int bodySize) {
        return """
                {"status":%d,"statusText":"","httpVersion":"%s","headers":[{"name":"content-type","value":"text/plain"}],
                 "cookies":[],"content":{"size":2,"mimeType":"text/plain","text":"ok"},"redirectURL":"",
                 "headersSize":-1,"bodySize":%d}""".formatted(status, version, bodySize);
    }
    private static List<Entry> importEntries(String... entries) {
        return HarImporter.parse(("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"WebInspector\",\"version\":\"537.36\"},"
                + "\"entries\":[" + String.join(",", entries) + "]}}").getBytes(StandardCharsets.UTF_8));
    }
    private static String head(byte[] wire) {
        String text = new String(wire, StandardCharsets.UTF_8);
        return text.substring(0, text.indexOf("\r\n\r\n") + 2);
    }

    @Test void http2EntriesBecomeRequestsThatCanBeSentAgain() {
        String pseudo = "{\"name\":\":authority\",\"value\":\"app.test\"},{\"name\":\":method\",\"value\":\"POST\"},"
                + "{\"name\":\":path\",\"value\":\"/a?x=1\"},{\"name\":\":scheme\",\"value\":\"https\"},"
                + "{\"name\":\"accept\",\"value\":\"*/*\"}";
        String post = ",\"postData\":{\"mimeType\":\"text/plain\",\"text\":\"hi\"}";
        for (String version : List.of("h2", "h3", "http/2.0", "HTTP/2", "HTTP/3")) {
            Entry e = importEntries(browserEntry("https://app.test/a?x=1", version, pseudo, post,
                    browserResponse(version, 200, 2))).getFirst();
            assertEquals("POST /a?x=1 HTTP/1.1\r\nHost: app.test\r\naccept: */*\r\nContent-Length: 2\r\n", head(e.request()), version);
            assertEquals("app.test", RawHttp.parseRequest(e.request()).headers().get("Host"));
            assertEquals(200, RawHttp.parseResponse(e.response()).status().code());
        }
        // Firefox lists Host itself; it must not be doubled
        Entry firefox = importEntries(browserEntry("https://app.test:8443/", "HTTP/2",
                "{\"name\":\"Host\",\"value\":\"app.test:8443\"}", "", browserResponse("HTTP/2", 200, 2))).getFirst();
        assertEquals("GET / HTTP/1.1\r\nHost: app.test:8443\r\n", head(firefox.request()));
    }
    @Test void anHttp1RequestWithoutHostStaysAsRecorded() {
        Entry e = importEntries(browserEntry("http://app.test/", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 200, 2))).getFirst();
        assertEquals("GET / HTTP/1.1\r\n", head(e.request()));
    }
    @Test void urlsThatBrowsersLeaveUnescapedAreImportedAsSent() {
        var entries = importEntries(
                browserEntry("https://app.test/f?family=A|B&q={id}^`#top", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 200, 2)),
                browserEntry("https://my_app.test:8443?x=[1]", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 200, 2)),
                browserEntry("wss://app.test/socket", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 101, 0)),
                browserEntry("ws://[::1]:9000/socket", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 101, 0)));
        assertEquals("/f?family=A|B&q={id}^`", entries.get(0).path());
        assertEquals("my_app.test", entries.get(1).host()); assertEquals(8443, entries.get(1).port());
        assertEquals("/?x=[1]", entries.get(1).path());
        assertTrue(entries.get(2).tls()); assertEquals(443, entries.get(2).port()); assertEquals(101, entries.get(2).status());
        assertFalse(entries.get(3).tls()); assertEquals("::1", entries.get(3).host(), "without brackets, like recorded entries"); assertEquals(9000, entries.get(3).port());
        for (String bad : List.of("https://", "https://user:pw@app.test/", "https://app.test:70000/", "https://app.test:x/", "file:///etc/hosts",
                "https://a b/", "data:text/plain,x"))
            assertThrows(IllegalArgumentException.class, () -> importEntries(
                    browserEntry(bad, "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 200, 2))), bad);
    }
    @Test void harmlessBrowserQuirksDoNotRejectTheArchive() {
        String upload = ",\"postData\":{\"mimeType\":\"multipart/form-data; boundary=x\",\"text\":\"--x--\","
                + "\"params\":[{\"name\":\"f\",\"fileName\":\"a.txt\"}]}";
        String noMime = ",\"postData\":{\"params\":[],\"text\":\"raw\"}";
        String oddCharset = ",\"postData\":{\"mimeType\":\"text/plain; charset=utf-8-sig\",\"text\":\"\u015fifre\"}";
        var entries = importEntries(
                browserEntry("https://app.test/a", "HTTP/1.1", "", "", browserResponse("HTTP/1.1", 200, -312)),
                browserEntry("https://app.test/b", "HTTP/1.1", "", upload, browserResponse("HTTP/1.1", 200, 2)),
                browserEntry("https://app.test/c", "HTTP/1.1", "", noMime, browserResponse("HTTP/1.1", 200, 2)),
                browserEntry("https://app.test/d", "HTTP/1.1", "", oddCharset, browserResponse("HTTP/1.1", 999, 2)));
        assertEquals("--x--", new String(RawHttp.toView(entries.get(1).request(), false).bodyBytes(), StandardCharsets.UTF_8));
        assertEquals("raw", new String(RawHttp.toView(entries.get(2).request(), false).bodyBytes(), StandardCharsets.UTF_8));
        assertEquals("\u015fifre", new String(RawHttp.toView(entries.get(3).request(), false).bodyBytes(), StandardCharsets.UTF_8));
        assertEquals(999, entries.get(3).status());
    }
    @Test void turkishTextInUrlAndHeadersIsNotReplacedByQuestionMarks() {
        Entry e = importEntries(browserEntry("https://app.test/\u015fehir?ad=\u0130zmir", "HTTP/1.1",
                "{\"name\":\"X-Ad\",\"value\":\"I\u015f\u0131k\"}", "", browserResponse("HTTP/1.1", 200, 2))).getFirst();
        assertEquals("GET /\u015fehir?ad=\u0130zmir HTTP/1.1\r\nX-Ad: I\u015f\u0131k\r\n", head(e.request()));
    }

    // ---- export must not be stopped by one odd entry ----

    private static Entry exchange(String path, String responseHead, byte[] body) {
        byte[] prefix = bytes(responseHead + "\r\n\r\n");
        byte[] wire = Arrays.copyOf(prefix, prefix.length + body.length);
        System.arraycopy(body, 0, wire, prefix.length, body.length);
        return new Entry(1, 1735689600000L, true, "example.test", 443, "GET", path, 200,
                bytes("GET " + path + " HTTP/1.1\r\nHost: example.test\r\n\r\n"), wire, 3);
    }
    private static byte[] exportedText(String json, int index) {
        return Base64.getDecoder().decode(Json.parse(json).path("log").path("entries").get(index)
                .path("response").path("content").path("text").asText());
    }

    @Test void compressedEmptyAndDamagedBodiesAreExported() throws Exception {
        byte[] brotliHello = HexFormat.of().parseHex("0b028068656c6c6f03");
        var raw = new java.io.ByteArrayOutputStream();
        try (var out = new java.util.zip.DeflaterOutputStream(raw, new java.util.zip.Deflater(-1, true))) { out.write(bytes("hello")); }
        var list = List.of(
                exchange("/br", "HTTP/1.1 200 OK\r\nContent-Encoding: br", brotliHello),
                exchange("/head", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip", new byte[0]),
                exchange("/raw-deflate", "HTTP/1.1 200 OK\r\nContent-Encoding: deflate", raw.toByteArray()),
                exchange("/damaged", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip", bytes("not gzip")),
                exchange("/chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", bytes("zz")));
        String json = HarExporter.export(list, false);
        List<String> expected = List.of("hello", "", "hello", "not gzip", "zz");
        for (int i = 0; i < list.size(); i++) assertArrayEquals(bytes(expected.get(i)), exportedText(json, i), list.get(i).path());
        var back = HarImporter.parse(json.getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < list.size(); i++) assertArrayEquals(list.get(i).response(), back.get(i).response(), list.get(i).path());
    }
    @Test void payloadUrlsAreExportedAndComeBack() {
        String path = "/s?q=<script>alert(1)</script>&t={{7*7}}|id&bad=%zz";
        String json = HarExporter.export(List.of(exchange(path, "HTTP/1.1 200 OK", bytes("ok"))), false);
        var query = Json.parse(json).path("log").path("entries").get(0).path("request").path("queryString");
        assertEquals("<script>alert(1)</script>", query.get(0).path("value").asText());
        assertEquals("%zz", query.get(2).path("value").asText());
        assertEquals(path, HarImporter.parse(json.getBytes(StandardCharsets.UTF_8)).getFirst().path());
    }

    @Test void headersKeepTheirBytesWhenANonAsciiUrlGoesThroughExportAndImport() throws Exception {
        Entry first = importEntries(browserEntry("https://app.test/\u015fehir", "HTTP/1.1",
                "{\"name\":\"X-Ad\",\"value\":\"I\u015f\u0131k\"}", "", browserResponse("HTTP/1.1", 200, 2))).getFirst();
        Entry again = HarImporter.parse(HarExporter.export(List.of(first), false).getBytes(StandardCharsets.UTF_8)).getFirst();
        assertArrayEquals(first.request(), again.request());
    }
}
