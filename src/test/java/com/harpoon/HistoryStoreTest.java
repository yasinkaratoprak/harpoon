package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HistoryStoreTest {

    @Test
    void addAndLoadRoundTrip(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        Entry original = new Entry(0, System.currentTimeMillis(), true, "example.com", 443,
                "GET", "/api/test", 200, "request bytes".getBytes(), "response bytes".getBytes(), 100);

        CountDownLatch latch = new CountDownLatch(1);
        store.add(original, e -> latch.countDown());
        assertTrue(latch.await(5, TimeUnit.SECONDS), "add callback not called");

        List<Entry> loaded = store.loadAll();
        store.close();

        assertFalse(loaded.isEmpty());
        Entry found = loaded.get(0);
        assertEquals("example.com", found.host());
        assertEquals(443, found.port());
        assertEquals("GET", found.method());
        assertEquals("/api/test", found.path());
        assertEquals(200, found.status());
    }

    @Test
    void multipleEntriesPreserveSeparately(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        Entry e1 = new Entry(0, System.currentTimeMillis(), true, "host1.com", 443,
                "GET", "/path1", 200, "req1".getBytes(), "resp1".getBytes(), 100);
        Entry e2 = new Entry(0, System.currentTimeMillis() + 1000, false, "host2.com", 80,
                "POST", "/path2", 404, "req2".getBytes(), "resp2".getBytes(), 200);

        CountDownLatch latch = new CountDownLatch(2);
        store.add(e1, e -> latch.countDown());
        store.add(e2, e -> latch.countDown());
        assertTrue(latch.await(5, TimeUnit.SECONDS));

        List<Entry> loaded = store.loadAll();
        store.close();

        assertEquals(2, loaded.size());
        assertEquals("host1.com", loaded.get(0).host());
        assertEquals("host2.com", loaded.get(1).host());
    }

    @Test
    void clearRemovesAllEntries(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        Entry e = new Entry(0, System.currentTimeMillis(), true, "example.com", 443,
                "GET", "/test", 200, "req".getBytes(), "resp".getBytes(), 100);

        CountDownLatch latch = new CountDownLatch(1);
        store.add(e, done -> latch.countDown());
        assertTrue(latch.await(5, TimeUnit.SECONDS));

        List<Entry> before = store.loadAll();
        assertEquals(1, before.size());

        store.clear();
        Thread.sleep(200);

        List<Entry> after = store.loadAll();
        store.close();

        assertEquals(0, after.size());
    }

    @Test
    void entryWithNullResponseFieldIsPreserved(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        Entry original = new Entry(0, System.currentTimeMillis(), true, "example.com", 443,
                "POST", "/api", 500, "request bytes".getBytes(), null, 50);

        CountDownLatch latch = new CountDownLatch(1);
        store.add(original, e -> latch.countDown());
        assertTrue(latch.await(5, TimeUnit.SECONDS));

        List<Entry> loaded = store.loadAll();
        store.close();

        Entry found = loaded.get(0);
        assertNotNull(found);
    }

    @Test
    void loadAllReturnsEmptyListWhenNoEntries(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        List<Entry> loaded = store.loadAll();
        store.close();

        assertTrue(loaded.isEmpty());
    }

    @Test
    void loadAllPreservesEntryFields(@TempDir Path dir) throws Exception {
        Path dbFile = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(dbFile);

        long time = System.currentTimeMillis();
        byte[] reqBytes = {0x01, 0x02, 0x03};
        byte[] respBytes = {(byte) 0xff, (byte) 0xfe};

        Entry original = new Entry(0, time, false, "test.local", 8080,
                "DELETE", "/resource/123", 204, reqBytes, respBytes, 250);

        CountDownLatch latch = new CountDownLatch(1);
        store.add(original, e -> latch.countDown());
        assertTrue(latch.await(5, TimeUnit.SECONDS));

        List<Entry> loaded = store.loadAll();
        store.close();

        Entry found = loaded.get(0);
        assertEquals(false, found.tls());
        assertEquals("test.local", found.host());
        assertEquals(8080, found.port());
        assertEquals("DELETE", found.method());
        assertEquals("/resource/123", found.path());
        assertEquals(204, found.status());
        assertEquals(250, found.durationMillis());
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** {@code add} arka planda çalıştığı için id atanana kadar bekler. */
    private static Entry addAndAwait(HistoryStore store, Entry e) throws InterruptedException {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Entry> result = new AtomicReference<>();
        store.add(e, saved -> {
            result.set(saved);
            latch.countDown();
        });
        assertTrue(latch.await(5, TimeUnit.SECONDS), "add() tamamlanmadı");
        return result.get();
    }

    @Test
    void droppedRequestIsPersistedAndRoundTripsAsDropped(@TempDir Path dir) throws Exception {
        try (HistoryStore store = new HistoryStore(dir.resolve("history.db"))) {
            // ProxyServer.recordDropped'ın ürettiği şekille aynı: yanıt yok, status == STATUS_DROPPED.
            Entry dropped = new Entry(0, 2000L, false, "dropped.test", 80, "POST", "/login",
                    Entry.STATUS_DROPPED, bytes("POST /login HTTP/1.1\r\n\r\nuser=a"), null, 5L);
            Entry saved = addAndAwait(store, dropped);
            assertTrue(saved.dropped());
            assertNull(saved.response());

            List<Entry> loaded = store.loadAll();
            assertEquals(1, loaded.size());
            Entry back = loaded.get(0);
            assertTrue(back.dropped());
            assertEquals(Entry.STATUS_DROPPED, back.status());
            assertNull(back.response());
            assertEquals("POST", back.method());
        }
    }

    @Test
    void droppedEntryIsDistinctFromNetworkErrorEntry(@TempDir Path dir) throws Exception {
        try (HistoryStore store = new HistoryStore(dir.resolve("history.db"))) {
            // Ağ hatası: ProxyServer.record(..., res=null, ...) ile status 0 kalır (mevcut davranış).
            Entry networkError = new Entry(0, 1000L, false, "down.test", 80, "GET", "/",
                    0, bytes("GET / HTTP/1.1\r\n\r\n"), null, 1L);
            Entry dropped = new Entry(0, 2000L, false, "dropped.test", 80, "GET", "/",
                    Entry.STATUS_DROPPED, bytes("GET / HTTP/1.1\r\n\r\n"), null, 1L);

            addAndAwait(store, networkError);
            addAndAwait(store, dropped);

            List<Entry> loaded = store.loadAll();
            assertEquals(2, loaded.size());
            assertFalse(loaded.get(0).dropped());
            assertTrue(loaded.get(1).dropped());
        }
    }

    @Test
    void batchedWritesAndClearMaintainStrictCausalOrdering(@TempDir Path dir) throws Exception {
        try (HistoryStore store = new HistoryStore(dir.resolve("history.db"))) {
            for (int i = 0; i < 300; i++) {
                store.add(new Entry(0, i, false, "before.test", 80, "GET", "/b" + i,
                        200, bytes("GET / HTTP/1.1\r\n\r\n"), bytes("HTTP/1.1 200 OK\r\n\r\n"), 1L), e -> { });
            }
            store.clear();
            CountDownLatch afterLatch = new CountDownLatch(150);
            for (int i = 0; i < 150; i++) {
                store.add(new Entry(0, 1000L + i, false, "after.test", 80, "GET", "/a" + i,
                        200, bytes("GET / HTTP/1.1\r\n\r\n"), bytes("HTTP/1.1 200 OK\r\n\r\n"), 1L),
                        e -> afterLatch.countDown());
            }
            assertTrue(afterLatch.await(10, TimeUnit.SECONDS));
            List<Entry> loaded = store.loadAll();
            assertEquals(150, loaded.size());
            assertTrue(loaded.stream().allMatch(e -> "after.test".equals(e.host())));
        }
    }

    /** One entry that cannot be stored must not take the up to 499 others of its transaction with it. */
    @Test
    void oneBadEntryDoesNotDropTheRestOfItsBatch(@TempDir Path dir) throws Exception {
        try (HistoryStore store = new HistoryStore(dir.resolve("history.db"))) {
            store.bodies.configure(64 * 1024, 64 * 1024);
            CountDownLatch queued = new CountDownLatch(1);
            CountDownLatch called = new CountDownLatch(4);
            // holds the writer thread until everything below is queued, so it becomes one batch
            store.add(simple("first", bytes("HTTP/1.1 200 OK\r\n\r\n")), e -> {
                called.countDown();
                try {
                    queued.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            });
            store.add(simple("before", bytes("HTTP/1.1 200 OK\r\n\r\n")), e -> called.countDown());
            byte[] big = java.util.Arrays.copyOf(bytes("HTTP/1.1 200 OK\r\n\r\n"), 200 * 1024);   // over the disk limit
            store.add(simple("big", big), e -> called.countDown());
            store.add(simple(null, null), e -> { });   // violates NOT NULL
            store.add(simple("after", bytes("HTTP/1.1 200 OK\r\n\r\n")), e -> called.countDown());
            queued.countDown();

            List<Entry> loaded = store.loadAll();
            assertEquals(List.of("first", "before", "big", "after"), loaded.stream().map(Entry::host).toList());
            assertTrue(called.await(10, TimeUnit.SECONDS), "every stored entry must be announced");
            String kept = new String(loaded.get(2).response(), java.nio.charset.StandardCharsets.ISO_8859_1);
            assertTrue(kept.startsWith("HTTP/1.1 200 OK\r\n" + com.harpoon.core.BodyStore.INCOMPLETE_HEADER), kept.substring(0, 200));
        }
    }

    private static Entry simple(String host, byte[] response) {
        return new Entry(0, 1, false, host, 80, "GET", "/", 200, bytes("GET / HTTP/1.1\r\n\r\n"), response, 1L);
    }

    @Test
    void aBacklogOfLargeEntriesIsWrittenInSeveralTransactions(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("history.db");
        int queued = 48;
        try (HistoryStore store = new HistoryStore(file)) {
            var backlogReady = new java.util.concurrent.CountDownLatch(1);
            store.setBeforeClear(() -> assertTrue(backlogReady.await(30, java.util.concurrent.TimeUnit.SECONDS)));
            store.clear();      // holds the writer until every entry is queued
            var committed = new java.util.concurrent.CompletableFuture<Integer>();
            byte[] response = new byte[1_000_000];
            for (int i = 0; i < queued; i++) {
                store.add(new Entry(0, i, false, "h", 80, "GET", "/" + i, 200, new byte[]{1}, response, 1), first -> {
                    if (committed.isDone()) {
                        return;
                    }
                    try (var db = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file); var s = db.createStatement();
                         var rows = s.executeQuery("SELECT COUNT(*) FROM messages")) {
                        committed.complete(rows.getInt(1));
                    } catch (java.sql.SQLException e) {
                        committed.completeExceptionally(e);
                    }
                });
            }
            backlogReady.countDown();
            int first = committed.get(30, java.util.concurrent.TimeUnit.SECONDS);
            assertTrue(first > 1 && first < queued, "entries in the first transaction: " + first);
            assertEquals(queued, store.count(null).get(30, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals("/47", store.pageNewest(Long.MAX_VALUE, 1, null, false).join().getFirst().path());
        }
    }

    @Test
    void anErrorInOneOperationDoesNotStopTheOnesBehindIt(@TempDir Path dir) throws Exception {
        try (HistoryStore store = new HistoryStore(dir.resolve("history.db"))) {
            var queued = new java.util.concurrent.CountDownLatch(1);
            store.setBeforeClear(() -> assertTrue(queued.await(30, java.util.concurrent.TimeUnit.SECONDS)));
            store.clear();      // holds the writer until both operations are queued
            store.add(new Entry(0, 1, false, "h", 80, "GET", "/", 200, new byte[]{1}, null, 1), e -> {
                throw new StackOverflowError("listener");
            });
            var count = store.count(null);
            queued.countDown();
            assertEquals(1, count.get(10, java.util.concurrent.TimeUnit.SECONDS));
        }
    }

    @Test
    void closingWaitsForAWriterThatIsBusyForLongerThanAMoment(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("history.db");
        var mayGoOn = new java.util.concurrent.CountDownLatch(1);
        HistoryStore store = new HistoryStore(file);
        store.setBeforeClear(() -> assertTrue(mayGoOn.await(60, java.util.concurrent.TimeUnit.SECONDS)));
        store.clear();
        store.add(new Entry(0, 1, false, "h", 80, "GET", "/kept", 200, new byte[]{1}, null, 1), null);
        try (var pool = java.util.concurrent.Executors.newSingleThreadExecutor()) {
            var closing = pool.submit(() -> {
                store.close();
                return null;
            });
            // Longer than the grace period of a normal close.
            assertThrows(java.util.concurrent.TimeoutException.class, () -> closing.get(7, java.util.concurrent.TimeUnit.SECONDS));
            mayGoOn.countDown();
            closing.get(30, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            mayGoOn.countDown();
        }
        try (HistoryStore again = new HistoryStore(file)) {
            assertEquals("/kept", again.pageNewest(Long.MAX_VALUE, 1, null, false).join().getFirst().path());
        }
    }
}
