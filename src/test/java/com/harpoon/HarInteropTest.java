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
}
