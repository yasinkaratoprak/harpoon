package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import javafx.application.Platform;
import javafx.scene.control.MenuItem;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The History window keeps 64 KiB previews of stored exchanges. This proves the preview never leaks out as if it
 * were the message: Send-to receivers, copy/export helpers and header/body filters all work on the complete bytes
 * read from the project file, and the table still shows the real size.
 */
@Tag("ui")
class HistoryPreviewWindowUiTest {

    private static final int BODY = 300 * 1024;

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

    /** A ~300 KiB response whose only distinguishing text is at the very end, far beyond the preview. */
    private static byte[] response(int i) {
        StringBuilder sb = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + BODY + "\r\n\r\n");
        String tail = "NEEDLE-" + i;
        sb.append("x".repeat(BODY - tail.length())).append(tail);
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] request(int i) {
        return ("POST /big/" + i + " HTTP/1.1\r\nHost: big.test\r\nContent-Length: 4\r\n\r\nabcd").getBytes(StandardCharsets.ISO_8859_1);
    }

    private static void await(Callable<Boolean> condition, String what) throws Exception {
        long end = System.currentTimeMillis() + 30_000;
        while (!condition.call()) {
            assertTrue(System.currentTimeMillis() < end, what);
            Thread.sleep(20);
        }
    }

    @Test
    void previewsStayInTheViewsAndEveryConsumerGetsTheCompleteMessage() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        FullEntries.use(engine.history);
        try {
            CountDownLatch written = new CountDownLatch(5);
            for (int i = 1; i <= 5; i++) {
                engine.history.add(new Entry(0, 1_700_000_000_000L + i, false, "big.test", 80, "POST", "/big/" + i, 200,
                        request(i), response(i), 1), e -> written.countDown());
            }
            assertTrue(written.await(30, TimeUnit.SECONDS));

            List<Entry> toRequester = new CopyOnWriteArrayList<>();
            List<Entry> toSiteMap = new CopyOnWriteArrayList<>();
            HistoryTab history = fx(() -> new HistoryTab(engine, toRequester::add, e -> { }, s -> { }, s -> { }, s -> { }, e -> { },
                    e -> { }, e -> { }, e -> { }, () -> { }));
            LoggerTab logger = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("a.txt")), e -> { }, e -> { }));
            var opening = fx(() -> HistoryOpen.start(engine.history, HistoryLoader.DEFAULT_WINDOW, history, toSiteMap::add,
                    logger::addAll, (found, e) -> { }, () -> { }));
            assertTrue(opening.get(30, TimeUnit.SECONDS) != null);
            await(() -> fx(history::loadedCount) == 5 && !fx(history::loadingOlder), "the window did not load");

            // What the views hold: a marked 64 KiB preview that still knows the real size.
            fxRun(() -> history.selectEntryById(3));
            Entry row = fx(history::selectedEntry);
            assertTrue(row.trimmed() && row.partial());
            assertEquals(HistoryLoader.PREVIEW_BYTES, row.response().length);
            assertEquals(response(3).length, row.responseSize());
            assertArrayEquals(request(3), row.request(), "small messages are kept whole");
            assertEquals(5, toSiteMap.size());
            assertTrue(toSiteMap.stream().allMatch(Entry::trimmed), "Site Map shares the previews");

            // Send-to (context menu path): the receiver gets the complete, byte-exact exchange.
            List<Entry> received = new CopyOnWriteArrayList<>();
            MenuItem item = fx(() -> SendToMenu.forEntry(null, () -> row)
                    .entry(SendToMenu.Destination.REQUESTER, received::add).build().getItems().get(0));
            fxRun(item::fire);
            await(() -> !received.isEmpty(), "Send to Requester never delivered");
            assertFalse(received.get(0).partial());
            assertArrayEquals(response(3), received.get(0).response());
            assertArrayEquals(request(3), received.get(0).request());

            // The shared wrapper used by keyboard shortcuts / MainApp callbacks, and the background variant for exports.
            List<Entry> wrapped = new CopyOnWriteArrayList<>();
            fxRun(() -> FullEntries.wrap(wrapped::add).accept(row));
            await(() -> !wrapped.isEmpty(), "wrap never delivered");
            assertArrayEquals(response(3), wrapped.get(0).response());
            assertArrayEquals(response(3), FullEntries.fullNow(row).response());

            // A body filter finds text that lies beyond the preview (searched in full, off the FX thread).
            fxRun(() -> history.setFilterText("body:NEEDLE-4"));
            await(() -> fx(history::shownCount) == 1, "the body filter did not narrow to the one matching row");
            fxRun(() -> history.setFilterText(""));
            await(() -> fx(history::shownCount) == 5, "clearing the filter shows everything again");

            // A complete entry (live capture, id 0) is passed straight through, synchronously.
            Entry live = new Entry(0, 1, false, "live.test", 80, "GET", "/", 200, request(9), response(9), 1);
            assertFalse(live.trimmedTo(HistoryLoader.PREVIEW_BYTES).partial(), "an unstored entry is never trimmed");
            List<Entry> direct = new CopyOnWriteArrayList<>();
            FullEntries.withFull(live, direct::add);
            assertEquals(1, direct.size());
        } finally {
            FullEntries.use(null);
            engine.close();
        }
    }
}
