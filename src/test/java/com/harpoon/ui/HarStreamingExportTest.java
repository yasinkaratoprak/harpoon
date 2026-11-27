package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Json;
import com.harpoon.interop.HarExporter;
import com.harpoon.interop.HarImporter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** "Export as HAR (all)": the store is read in pages and the archive is written entry by entry. No JavaFX needed. */
class HarStreamingExportTest {

    private static final int ROWS = 2_000;

    @TempDir
    Path tmp;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] request(int i) {
        return b("POST /e/" + i + "?t=tok" + i + " HTTP/1.1\r\nHost: x.test\r\nCookie: sid=secret" + i + "\r\n\r\n\u0000ÿq" + i);
    }

    private static byte[] response(int i) {
        byte[] head = b("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n");
        int n = i % 500 == 0 ? 100 * 1024 : 16;          // a few larger, binary bodies among the small ones
        byte[] out = java.util.Arrays.copyOf(head, head.length + n);
        for (int k = 0; k < n; k++) {
            out[head.length + k] = (byte) (k * 13 + i);
        }
        return out;
    }

    private static void fill(HistoryStore store, int rows) throws Exception {
        CountDownLatch written = new CountDownLatch(rows);
        for (int i = 1; i <= rows; i++) {
            store.add(new Entry(0, 1_700_000_000_000L + i, true, "x.test", 443, "POST", "/e/" + i + "?t=tok" + i, 200,
                    request(i), response(i), i % 50), e -> written.countDown());
        }
        assertTrue(written.await(60, TimeUnit.SECONDS));
    }

    @Test
    void exportsTheWholeStoreThroughSmallPagesAsValidByteExactHar() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("history.db"))) {
            fill(store, ROWS);
            Path out = tmp.resolve("all.har");
            // Pages far smaller than the history: 2000 rows cross dozens of page boundaries.
            int count = HarDialogs.writeStreaming(out, store.iterateFull(64, 256 * 1024), false);
            assertEquals(ROWS, count);

            byte[] har = Files.readAllBytes(out);
            System.out.println("streamed HAR: " + ROWS + " entries, " + har.length / 1024 + " KiB");
            var log = Json.parse(har).path("log");
            assertEquals("1.2", log.path("version").asText());
            assertEquals("Harpoon", log.path("creator").path("name").asText());
            assertEquals(ROWS, log.path("entries").size());

            List<Entry> back = HarImporter.read(out);
            assertEquals(ROWS, back.size());
            for (int i : new int[] {1, 2, 64, 65, 500, 1000, 1999, ROWS}) {
                Entry e = back.get(i - 1);
                assertEquals("/e/" + i + "?t=tok" + i, e.path(), "id order");
                assertArrayEquals(request(i), e.request(), "request " + i);
                assertArrayEquals(response(i), e.response(), "response " + i);
            }
            // The streamed archive carries the same entries as the in-memory exporter.
            List<Entry> sample = new ArrayList<>();
            sample.add(store.get(1).get(10, TimeUnit.SECONDS));
            sample.add(store.get(500).get(10, TimeUnit.SECONDS));
            var expected = Json.parse(HarExporter.export(sample, false)).path("log").path("entries");
            assertEquals(expected.get(0), log.path("entries").get(0));
            assertEquals(expected.get(1), log.path("entries").get(499));

            try (var files = Files.list(tmp)) {
                assertTrue(files.noneMatch(f -> f.getFileName().toString().startsWith(".harpoon-")), "no temporary file is left");
            }
        }
    }

    @Test
    void maskingIsUnchangedInTheStreamedExport() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("history.db"))) {
            fill(store, 300);
            Path out = tmp.resolve("masked.har");
            assertEquals(300, HarDialogs.writeStreaming(out, store.iterateFull(50, 64 * 1024), true));
            String text = Files.readString(out);
            assertFalse(text.contains("sid=secret"), "cookies are masked");
            assertFalse(text.contains("tok17"), "query values are omitted");
            assertFalse(text.contains("_harpoonBodyBase64") || text.contains("_harpoonWireBodyBase64"), "bodies are omitted");
            var entries = Json.parse(text).path("log").path("entries");
            assertEquals(300, entries.size());
            List<Entry> all = store.loadAll();
            assertEquals(Json.parse(HarExporter.export(all, true)).path("log").path("entries"), entries,
                    "identical to the in-memory export of the same rows");
        }
    }

    @Test
    void anEmptyExportFailsWithoutAFileAndALargeOneIsWrittenWhole() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("history.db"))) {
            Path out = tmp.resolve("none.har");
            var empty = assertThrows(IllegalArgumentException.class,
                    () -> HarDialogs.writeStreaming(out, store.iterateFull(50, 64 * 1024), false));
            assertEquals("No entries selected", empty.getMessage());
            assertFalse(Files.exists(out));

            // 60 x 200 KiB bodies: larger than Harpoon's own JSON reader takes (Json.MAX_BYTES); the export has no such cap.
            CountDownLatch written = new CountDownLatch(60);
            for (int i = 1; i <= 60; i++) {
                byte[] res = java.util.Arrays.copyOf(b("HTTP/1.1 200 OK\r\n\r\n"), 200 * 1024);
                store.add(new Entry(0, i, false, "big.test", 80, "GET", "/" + i, 200, b("GET /" + i + " HTTP/1.1\r\n\r\n"), res, 1),
                        e -> written.countDown());
            }
            assertTrue(written.await(30, TimeUnit.SECONDS));
            Path big = tmp.resolve("big.har");
            assertEquals(60, HarDialogs.writeStreaming(big, store.iterateFull(50, 1024 * 1024), false));
            assertTrue(Files.size(big) > Json.MAX_BYTES, "the archive is larger than the old 8 MiB cap");
            // Read it with a plain streaming parser (no Harpoon limits): 60 entries, last body complete.
            try (var parser = new com.fasterxml.jackson.core.JsonFactory().createParser(big.toFile())) {
                int urls = 0;
                long longestText = 0;
                while (parser.nextToken() != null) {
                    if (parser.currentToken() == com.fasterxml.jackson.core.JsonToken.FIELD_NAME) {
                        String name = parser.currentName();
                        parser.nextToken();
                        if ("url".equals(name)) urls++;
                        if ("text".equals(name)) longestText = Math.max(longestText, parser.getTextLength());
                    }
                }
                assertEquals(60, urls);
                assertTrue(longestText >= 200 * 1024, "bodies are written whole: " + longestText);
            }
            try (var files = Files.list(tmp)) {
                assertTrue(files.noneMatch(f -> f.getFileName().toString().startsWith(".harpoon-")), "no temporary file is left");
            }
        }
    }
}
