package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import javafx.application.Platform;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * "Load older" keeps the loaded window contiguous whatever the filter box holds, live traffic that arrives between
 * the open-time load and "Load older" is neither doubled nor skipped, and the "newest N of M" line stays truthful.
 */
@Tag("ui")
class HistoryLoadOlderUiTest {

    @TempDir
    Path tmp;

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS));
        Platform.setImplicitExit(false);
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(60, TimeUnit.SECONDS);
    }

    private static void fxRun(Runnable task) throws Exception {
        fx(() -> {
            task.run();
            return null;
        });
    }

    private static Entry entry(int i) {
        // Odd rows on a.test, even rows on b.test: a plain-text filter "a.test" matches every second row.
        String host = i % 2 == 1 ? "a.test" : "b.test";
        return new Entry(0, 1_700_000_000_000L + i, false, host, 80, "GET", "/r/" + i, 200,
                ("GET /r/" + i + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1),
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1), 1);
    }

    private static List<Entry> store(Engine engine, int from, int to) throws Exception {
        List<Entry> assigned = java.util.Collections.synchronizedList(new ArrayList<>());
        CountDownLatch written = new CountDownLatch(to - from + 1);
        for (int i = from; i <= to; i++) {
            engine.history.add(entry(i), e -> {
                assigned.add(e);
                written.countDown();
            });
        }
        assertTrue(written.await(30, TimeUnit.SECONDS));
        return assigned;
    }

    private static void awaitIdle(HistoryTab tab) throws Exception {
        long end = System.currentTimeMillis() + 30_000;
        while (fx(tab::loadingOlder)) {
            assertTrue(System.currentTimeMillis() < end, "the load did not finish");
            Thread.sleep(20);
        }
    }

    private static List<Long> range(long from, long to) {
        List<Long> ids = new ArrayList<>();
        for (long id = from; id <= to; id++) {
            ids.add(id);
        }
        return ids;
    }

    @Test
    void loadOlderUnderAFilterLeavesNoGapAndLiveTrafficIsNeitherDoubledNorSkipped() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            store(engine, 1, 100);
            HistoryTab history = fx(() -> new HistoryTab(engine, e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { },
                    e -> { }, e -> { }, e -> { }, () -> { }));
            SiteMapTab siteMap = fx(() -> new SiteMapTab(e -> { }, e -> { }, e -> { }, e -> { }, engine.scope, () -> { }));
            LoggerTab logger = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("a.txt")), e -> { }, e -> { }));
            fxRun(() -> history.setLoadOlderWindow(20, HistoryLoader.DEFAULT_WINDOW_BYTES));

            // Open: the newest 20 of 100.
            var opening = fx(() -> HistoryOpen.start(engine.history, 20, history, siteMap::add, logger::addAll,
                    (found, e) -> { }, () -> { }));
            assertTrue(opening.get(30, TimeUnit.SECONDS) != null);
            fxRun(() -> { });                       // beginStoredWindow has run
            awaitIdle(history);
            assertEquals(range(81, 100), fx(history::loadedIds));
            assertEquals("Showing the newest 20 of 100 requests; older ones stay in the project file.", fx(history::windowInfoText));

            // Live traffic arrives between the open-time load and "Load older" (ids 101..103).
            for (Entry live : store(engine, 101, 103)) {
                fxRun(() -> history.add(live));
            }
            // A late live callback for a row the open-time load already covers must not add a second copy.
            Entry covered = engine.history.get(90).get(10, TimeUnit.SECONDS);
            fxRun(() -> history.add(covered));
            assertEquals(range(81, 103), fx(history::loadedIds).stream().sorted().toList());
            assertEquals("Showing the newest 23 of 103 requests; older ones stay in the project file.", fx(history::windowInfoText));

            // Filter set -> load older (twice): only a.test rows are shown, but the window stays contiguous.
            fxRun(() -> history.setFilterText("a.test"));
            fxRun(history::loadOlderPage);
            awaitIdle(history);
            fxRun(history::loadOlderPage);
            awaitIdle(history);
            assertEquals(range(41, 103), fx(history::loadedIds), "the loaded range is contiguous and in order under the filter");
            assertEquals(32, (int) fx(history::shownCount), "the filter hides the b.test rows (odd ids 41..103)");
            assertEquals("Showing the newest 63 of 103 requests; older ones stay in the project file.", fx(history::windowInfoText));

            // Clear the filter: nothing in between is missing.
            fxRun(() -> history.setFilterText(""));
            assertEquals(63, (int) fx(history::shownCount));
            List<Long> ids = fx(history::loadedIds);
            for (int k = 1; k < ids.size(); k++) {
                assertEquals(ids.get(k - 1) + 1, (long) ids.get(k), "gap or duplicate after id " + ids.get(k - 1));
            }

            // More live traffic, then load to the end: every stored row exactly once, and the hint goes away.
            for (Entry live : store(engine, 104, 105)) {
                fxRun(() -> history.add(live));
            }
            for (int step = 0; step < 5 && !fx(history::windowInfoText).isEmpty(); step++) {
                fxRun(history::loadOlderPage);
                awaitIdle(history);
            }
            assertEquals(range(1, 105), fx(history::loadedIds));
            assertEquals("", fx(history::windowInfoText), "everything is loaded: no 'newest N of M' line, no Load older");
            assertEquals(105L, engine.history.count(com.harpoon.core.HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
            // Nothing left: another click is a no-op.
            fxRun(history::loadOlderPage);
            assertFalse(fx(history::loadingOlder));
            assertEquals(105, (int) fx(history::loadedCount));
        } finally {
            engine.close();
        }
    }
}
