package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import javafx.application.Platform;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Opening a generated 200k-row project (the pre-versioning v1 file, so the schema migration runs too): the JavaFX
 * thread must keep answering within about 100 ms the whole time, and the views hold only the newest window.
 */
@Tag("ui")
class HistoryOpenBenchmarkTest {

    private static final int ROWS = 200_000;

    @TempDir
    static Path tmp;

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

    @AfterAll
    static void done() {
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(60, TimeUnit.SECONDS);
    }

    private static void generate(Path file) throws Exception {
        Files.createDirectories(file.getParent());
        byte[] res = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 64\r\n\r\n<html>0123456789012345678901234567890123456789012345678901</html>"
                .getBytes(StandardCharsets.ISO_8859_1);
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            s.execute("""
                    CREATE TABLE IF NOT EXISTS messages (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      ts INTEGER NOT NULL, tls INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                      method TEXT, path TEXT, status INTEGER, request BLOB, response BLOB, duration INTEGER)""");
            c.setAutoCommit(false);
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO messages(ts,tls,host,port,method,path,status,request,response,duration) VALUES (?,?,?,?,?,?,?,?,?,?)")) {
                for (int i = 1; i <= ROWS; i++) {
                    String host = "h" + (i % 40) + ".bench.test";
                    ps.setLong(1, 1_700_000_000_000L + i);
                    ps.setInt(2, 1);
                    ps.setString(3, host);
                    ps.setInt(4, 443);
                    ps.setString(5, "GET");
                    ps.setString(6, "/p/" + (i % 500) + "/" + i);
                    ps.setInt(7, 200);
                    ps.setBytes(8, ("GET /p/" + i + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    ps.setBytes(9, res);
                    ps.setLong(10, 5);
                    ps.addBatch();
                    if (i % 10_000 == 0) {
                        ps.executeBatch();
                    }
                }
                ps.executeBatch();
            }
            c.commit();
        }
    }

    @Test
    void openingA200kProjectNeverStallsTheUiAndKeepsOnlyTheWindow() throws Exception {
        Path project = tmp.resolve("project");
        generate(project.resolve("history.db"));
        Runtime rt = Runtime.getRuntime();
        System.gc();
        long heapBefore = rt.totalMemory() - rt.freeMemory();

        Engine engine = new Engine(tmp.resolve("global"), project, e -> { });
        try {
            HistoryTab history = fx(() -> new HistoryTab(engine, e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { },
                    e -> { }, e -> { }, e -> { }, () -> { }));
            SiteMapTab siteMap = fx(() -> new SiteMapTab(e -> { }, e -> { }, e -> { }, e -> { }, engine.scope, () -> { }));
            LoggerTab logger = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("a.txt")), e -> { }, e -> { }));

            // FX "pulse" probe: a task is posted every 5 ms; the largest delay before it runs is the worst stall.
            AtomicLong worst = new AtomicLong();
            AtomicBoolean probing = new AtomicBoolean(true);
            Thread probe = new Thread(() -> {
                while (probing.get()) {
                    long posted = System.nanoTime();
                    CountDownLatch ran = new CountDownLatch(1);
                    Platform.runLater(() -> {
                        worst.accumulateAndGet((System.nanoTime() - posted) / 1_000_000, Math::max);
                        ran.countDown();
                    });
                    try {
                        ran.await(5, TimeUnit.SECONDS);
                        Thread.sleep(5);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }, "fx-pulse-probe");
            probe.setDaemon(true);
            probe.start();

            long t0 = System.nanoTime();
            CountDownLatch finished = new CountDownLatch(1);
            var handle = fx(() -> HistoryOpen.start(engine.history, HistoryLoader.DEFAULT_WINDOW, history, siteMap::add,
                    logger::addAll, (found, e) -> { }, finished::countDown));
            HistoryLoader.Handle h = handle.get(120, TimeUnit.SECONDS);
            long end = System.currentTimeMillis() + 120_000;
            while (System.currentTimeMillis() < end && fx(history::loadedCount) < HistoryLoader.DEFAULT_WINDOW) {
                Thread.sleep(50);
            }
            long openMs = (System.nanoTime() - t0) / 1_000_000;
            probing.set(false);
            probe.join(5000);

            assertTrue(h != null, "the project is not empty");
            assertEquals(HistoryLoader.DEFAULT_WINDOW, (int) fx(history::loadedCount), "History holds only the newest window");
            assertEquals((long) ROWS, engine.history.count(com.harpoon.core.HistoryStore.Filter.ALL).get(30, TimeUnit.SECONDS));
            List<Entry> newest = engine.history.pageNewest(Long.MAX_VALUE, 1, com.harpoon.core.HistoryStore.Filter.ALL, false).get();
            assertEquals(ROWS, newest.get(0).id());

            System.gc();
            long heapAfter = rt.totalMemory() - rt.freeMemory();
            long growthMb = (heapAfter - heapBefore) / (1024 * 1024);
            System.out.println("200k open: " + openMs + " ms, worst FX stall " + worst.get() + " ms, heap growth ~" + growthMb + " MiB");
            assertTrue(worst.get() < 150, "the UI thread stalled for " + worst.get() + " ms during open");
            assertTrue(growthMb < 200, "heap grew by " + growthMb + " MiB for a window of " + HistoryLoader.DEFAULT_WINDOW);
        } finally {
            engine.close();
        }
    }
}
