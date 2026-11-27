package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Kod tabanı denetiminde (20 maddelik rapor) bulunan hataların düzeltmeleri için regresyon testleri. */
class LastReportFixesTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    // HATA-01 / HATA-02 (RawHttp.refreshStaleContentLength; canlı proxy testleri ProxyBehaviorTest'te)
    @Test
    void refreshUpdatesStaleContentLengthWhenOnlyTheBodyChanged() {
        byte[] original = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        byte[] modified = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello world");
        String out = new String(RawHttp.refreshStaleContentLength(original, modified), StandardCharsets.ISO_8859_1);
        assertTrue(out.contains("Content-Length: 11\r\n"), out);
        assertTrue(out.endsWith("\r\n\r\nhello world"), out);
    }

    @Test
    void refreshRespectsAContentLengthTheRulesChangedThemselves() {
        byte[] original = bytes("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
        byte[] modified = bytes("POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\nhello world");
        assertArrayEquals(modified, RawHttp.refreshStaleContentLength(original, modified));
    }

    @Test
    void refreshDoesNotTouchMessagesThatWereAlreadyInconsistentOrBodyless() {
        // kullanıcının bilerek yanlış yazdığı Content-Length
        byte[] crafted = bytes("POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\nhello");
        byte[] craftedMod = bytes("POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\nhello world");
        assertArrayEquals(craftedMod, RawHttp.refreshStaleContentLength(crafted, craftedMod));
        // HEAD yanıtı: gövde yok, orijinal Content-Length korunmalı (yalnızca başlık değişti)
        byte[] head = bytes("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n");
        byte[] headMod = bytes("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nX-A: b\r\n\r\n");
        assertArrayEquals(headMod, RawHttp.refreshStaleContentLength(head, headMod));
        // chunked mesaj
        byte[] chunked = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
        byte[] chunkedMod = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n");
        assertArrayEquals(chunkedMod, RawHttp.refreshStaleContentLength(chunked, chunkedMod));
        // kurallar hiçbir şey değiştirmediyse aynı dizi döner
        byte[] same = bytes("GET / HTTP/1.1\r\n\r\n");
        assertSame(same, RawHttp.refreshStaleContentLength(same, same));
    }

    // HATA-09
    @Test
    void fuzzerCancelStopsLoopAndReportsDone() throws Exception {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /§a§ HTTP/1.1\r\nHost: x\r\n\r\n");
        List<List<String>> combos = new ArrayList<>();
        for (int i = 0; i < 200_000; i++) {
            combos.add(List.of(Integer.toString(i)));
        }
        AtomicInteger sent = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(1);
        FuzzerEngine.Handle[] h = new FuzzerEngine.Handle[1];
        CountDownLatch handleReady = new CountDownLatch(1);
        h[0] = FuzzerEngine.run((host, port, tls, wire) -> {
            sent.incrementAndGet();
            return CompletableFuture.completedFuture(bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
        }, "x", 80, false, t, StandardCharsets.ISO_8859_1, combos, 1, result -> {
            try {
                handleReady.await();
            } catch (InterruptedException ignored) {
            }
            h[0].cancel();
        }, done::countDown);
        handleReady.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS), "onDone must fire after cancel");
        assertTrue(sent.get() < combos.size(), "cancel must stop sending");
    }

    // HATA-14
    @Test
    void historyClearShrinksDatabaseFile(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(db);
        byte[] big = new byte[200_000];
        CountDownLatch latch = new CountDownLatch(20);
        for (int i = 0; i < 20; i++) {
            store.add(new Entry(0, System.currentTimeMillis(), false, "h", 80, "GET", "/" + i, 200,
                    big, big, 1), e -> latch.countDown());
        }
        assertTrue(latch.await(10, TimeUnit.SECONDS));
        long before = Files.size(db);
        store.clear();
        store.loadAll(); // yazma kuyruğunun boşalmasını bekler
        long after = Files.size(db);
        assertTrue(after < before / 2, "db file should shrink after clear: " + before + " -> " + after);
        store.close();
    }

    // HATA-16
    @Test
    void issueExportEscapesJsonAndCsv() {
        List<Issue> issues = List.of(new Issue(Severity.HIGH, "Title \"q\"", "line1\nline2", "h", "=cmd"));
        String json = IssueExport.toJson(issues);
        assertTrue(json.contains("\\\"q\\\""), json);
        assertTrue(json.contains("line1\\nline2"), json);
        String csv = IssueExport.toCsv(issues);
        assertTrue(csv.startsWith("Severity,Title,Host,Path,Detail,CvssVector,CvssScore,CweId,CweEdition,OwaspId,OwaspEdition\r\n"), csv);
        assertTrue(csv.contains("\"'=cmd\""), "formula cells must be neutralised: " + csv);
        assertEquals("[]\n", IssueExport.toJson(List.of()));
    }

    // HATA-20
    @Test
    void scopeRuleValidation() {
        assertTrue(Scope.isValidRule("example.com"));
        assertTrue(Scope.isValidRule("*.example.com"));
        assertTrue(Scope.isValidRule(".example.com"));
        assertTrue(Scope.isValidRule("10.0.0.0/24"));
        assertTrue(Scope.isValidRule("10.0.0.5"));
        assertFalse(Scope.isValidRule(""));
        assertFalse(Scope.isValidRule("exa mple.com"));
        assertFalse(Scope.isValidRule("10.0.0.0/33"));
        assertFalse(Scope.isValidRule("999.0.0.0/8"));
        assertFalse(Scope.isValidRule("a..b"));
    }
}
