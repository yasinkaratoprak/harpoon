package com.harpoon;

import com.harpoon.core.BodyStore;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import com.harpoon.core.HistoryStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The History window is bounded in bytes, not only in rows: a project whose responses are large (but under the spool
 * threshold, so they sit whole in the database) must not be pulled into memory row-count-wise.
 */
class HistoryWindowBytesTest {

    private static final int ROWS = 300;
    private static final int BODY = 900 * 1024;

    @TempDir
    Path tmp;

    private static byte[] request(int i) {
        return ("GET /big/" + i + " HTTP/1.1\r\nHost: big.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    /** A ~900 KiB response whose bytes depend on the row, including every byte value. */
    private static byte[] response(int i) {
        byte[] head = ("HTTP/1.1 200 OK\r\nContent-Length: " + BODY + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[head.length + BODY];
        System.arraycopy(head, 0, out, 0, head.length);
        for (int k = 0; k < BODY; k++) {
            out[head.length + k] = (byte) (k * 31 + i * 7 + (k >>> 9));
        }
        return out;
    }

    private static void fill(HistoryStore store) throws Exception {
        assertTrue(BODY < BodyStore.DEFAULT_THRESHOLD, "the bodies stay in the database, not in the spool");
        CountDownLatch written = new CountDownLatch(ROWS);
        for (int i = 1; i <= ROWS; i++) {
            store.add(new Entry(0, 1_700_000_000_000L + i, true, "big.test", 443, "GET", "/big/" + i, 200,
                    request(i), response(i), 3), e -> written.countDown());
            if (i % 20 == 0) {
                store.barrier().get(60, TimeUnit.SECONDS);     // keep the pending queue (and the test heap) small
            }
        }
        assertTrue(written.await(120, TimeUnit.SECONDS));
    }

    private static long bytesOf(Entry e) {
        byte[] req = e.request();
        byte[] res = e.response();
        return (req == null ? 0 : req.length) + (res == null ? 0 : res.length);
    }

    private static HistoryLoader.Handle load(HistoryStore store, int window, long maxBytes, long before,
                                             List<Entry> into) throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        HistoryLoader.Handle h = HistoryLoader.start(store, window, maxBytes, HistoryStore.Filter.ALL, before, batch -> {
            synchronized (into) {
                into.addAll(HistoryLoader.previews(batch));   // what the views keep
            }
        }, x -> done.countDown());
        assertTrue(done.await(120, TimeUnit.SECONDS));
        return h;
    }

    @Test
    void aWindowOfLargeBodiesIsBoundedInBytesAndEveryRowStaysReachableAndByteExact() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("history.db"))) {
            fill(store);
            long row = request(1).length + HistoryLoader.PREVIEW_BYTES;   // what one row keeps in memory
            long budget = 8L * 1024 * 1024;

            // Complete rows would be ~264 MiB for 300 rows; the views keep 64 KiB previews and the budget stops the window.
            List<Entry> window = new ArrayList<>();
            HistoryLoader.Handle h = load(store, HistoryLoader.DEFAULT_WINDOW, budget, Long.MAX_VALUE, window);
            long retained = window.stream().mapToLong(HistoryWindowBytesTest::bytesOf).sum();
            assertTrue(retained <= budget + (long) HistoryLoader.BATCH * row, "window retains " + retained + " bytes for a budget of " + budget);
            assertTrue(retained >= budget, "the budget is used, not a fraction of it: " + retained);
            assertEquals(retained, h.loadedBytes());
            assertTrue(window.size() > 100 && window.size() < ROWS, window.size() + " of " + ROWS + " rows fit");
            assertFalse(h.exhausted(), "older rows remain");
            assertEquals(ROWS, window.get(0).id(), "newest first");
            for (int k = 0; k < window.size(); k++) {
                assertEquals(ROWS - k, window.get(k).id(), "contiguous, newest first");
            }
            // A window row is a marked preview that knows the real size; it is never mistaken for the whole message.
            Entry newest = window.get(0);
            assertNull(newest.responseBody());
            assertTrue(newest.trimmed() && newest.partial());
            assertEquals(HistoryLoader.PREVIEW_BYTES, newest.response().length);
            assertEquals(response(ROWS).length, newest.responseSize());
            assertArrayEquals(java.util.Arrays.copyOf(response(ROWS), HistoryLoader.PREVIEW_BYTES), newest.response());
            assertArrayEquals(request(ROWS), newest.request(), "a small request is kept whole");
            System.out.println("large-body window: " + window.size() + " rows, " + retained / (1024 * 1024)
                    + " MiB retained for a " + budget / (1024 * 1024) + " MiB budget");

            // The production default keeps all 300 rows here (~19 MiB of previews instead of ~264 MiB).
            AtomicLong defaultBytes = new AtomicLong();
            CountDownLatch done = new CountDownLatch(1);
            HistoryLoader.Handle d = HistoryLoader.start(store, HistoryLoader.DEFAULT_WINDOW, HistoryStore.Filter.ALL,
                    Long.MAX_VALUE, batch -> HistoryLoader.previews(batch).forEach(e -> defaultBytes.addAndGet(bytesOf(e))), x -> done.countDown());
            assertTrue(done.await(120, TimeUnit.SECONDS));
            assertEquals(ROWS, d.loaded());
            assertTrue(defaultBytes.get() <= ROWS * (row + 64), "default window: " + defaultBytes.get());   // request lines differ by a few bytes
            assertTrue(defaultBytes.get() < HistoryLoader.DEFAULT_WINDOW_BYTES);

            // "Load older" continues below the window: every row is reached exactly once, each step bounded.
            List<Long> ids = new ArrayList<>(window.stream().map(Entry::id).toList());
            long before = h.oldestLoadedId();
            window.clear();
            int steps = 0;
            while (true) {
                List<Entry> step = new ArrayList<>();
                HistoryLoader.Handle next = load(store, HistoryLoader.DEFAULT_WINDOW, budget, before, step);
                long stepBytes = step.stream().mapToLong(HistoryWindowBytesTest::bytesOf).sum();
                assertTrue(stepBytes <= budget + (long) HistoryLoader.BATCH * row, "step retains " + stepBytes);
                step.forEach(e -> ids.add(e.id()));
                steps++;
                if (next.exhausted() || step.isEmpty()) {
                    break;
                }
                before = next.oldestLoadedId();
                assertTrue(steps < 100, "the paging must terminate");
            }
            List<Long> expected = new ArrayList<>();
            for (long id = ROWS; id >= 1; id--) {
                expected.add(id);
            }
            assertEquals(expected, ids, "no row is skipped or loaded twice across the steps");

            // Fetching a row by id (what selecting it / sending it somewhere does) yields the exact stored bytes.
            for (int id : new int[] {1, 137, ROWS}) {
                Entry full = store.getFull(id).get(30, TimeUnit.SECONDS);
                assertArrayEquals(request(id), full.request());
                assertArrayEquals(response(id), full.response(), "row " + id);
            }
        }
    }

    @Test
    void aBoundedPageStopsAtTheByteLimitWithoutReadingTheRest() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("h.db"))) {
            CountDownLatch written = new CountDownLatch(40);
            for (int i = 1; i <= 40; i++) {
                byte[] res = new byte[100_000];
                java.util.Arrays.fill(res, (byte) i);
                store.add(new Entry(0, i, false, "p.test", 80, "GET", "/" + i, 200, request(i), res, 1), e -> written.countDown());
            }
            assertTrue(written.await(30, TimeUnit.SECONDS));

            HistoryStore.Page page = store.pageNewestBounded(Long.MAX_VALUE, 250, HistoryStore.Filter.ALL, 350_000).get(10, TimeUnit.SECONDS);
            assertEquals(List.of(40L, 39L, 38L, 37L), page.entries().stream().map(Entry::id).toList());
            assertEquals(page.entries().stream().mapToLong(HistoryWindowBytesTest::bytesOf).sum(), page.bytes());
            assertEquals(1, store.pageNewestBounded(37, 250, HistoryStore.Filter.ALL, 1).get(10, TimeUnit.SECONDS).entries().size(),
                    "at least one row, however small the limit");

            HistoryStore.Page asc = store.pageOldestBounded(10, 3, HistoryStore.Filter.ALL, Long.MAX_VALUE).get(10, TimeUnit.SECONDS);
            assertEquals(List.of(11L, 12L, 13L), asc.entries().stream().map(Entry::id).toList());

            HistoryStore.Snapshot snapshot = store.snapshot().get(10, TimeUnit.SECONDS);
            assertEquals(40, snapshot.count());
            assertEquals(40, snapshot.maxId());

            // The export iterator walks everything in id order through small pages.
            List<Long> seen = new ArrayList<>();
            var it = store.iterateFull(7, 250_000);
            while (it.hasNext()) {
                Entry e = it.next();
                seen.add(e.id());
                assertEquals((byte) e.id(), e.response()[99_999]);
            }
            List<Long> sorted = new ArrayList<>(seen);
            Collections.sort(sorted);
            assertEquals(sorted, seen);
            assertEquals(40, seen.size());
        }
    }
}
