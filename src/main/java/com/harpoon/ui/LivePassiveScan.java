package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.SecretScanner;
import javafx.application.Platform;

import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Runs the passive and secret scanners over live traffic on one background thread, in arrival order: their patterns
 * read whole bodies, which on the JavaFX thread froze the window for as long as a large response took. Findings are
 * handed over on the JavaFX thread.
 */
final class LivePassiveScan implements AutoCloseable {

    private static final Logger LOG = Logger.getLogger(LivePassiveScan.class.getName());

    private static final long CLOSE_SECONDS = 10;

    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "passive-scan");
        t.setDaemon(true);
        return t;
    });
    private final BiConsumer<List<Issue>, Entry> findings;
    private final Queue<Result> results = new ConcurrentLinkedQueue<>();
    private volatile int generation;

    private record Result(int generation, List<Issue> issues, Entry source) {
    }

    /** @param findings receives the non-empty results of one entry, on the JavaFX thread */
    LivePassiveScan(BiConsumer<List<Issue>, Entry> findings) {
        this.findings = findings;
    }

    void submit(Entry e) {
        if (worker.isShutdown()) {
            return;     // the application is closing; stored entries are scanned again when the project is opened
        }
        int submitted = generation;
        worker.execute(() -> {
            if (submitted != generation) {
                return;
            }
            try {
                List<Issue> issues = new ArrayList<>(PassiveScanner.scan(e));
                issues.addAll(SecretScanner.scan(e));
                if (!issues.isEmpty()) {
                    results.add(new Result(submitted, issues, e));
                    Platform.runLater(this::deliver);
                }
            } catch (RuntimeException ex) {
                LOG.log(Level.WARNING, "Passive scan of entry #" + e.id() + " failed", ex);
            }
        });
    }

    private void deliver() {
        for (Result r = results.poll(); r != null; r = results.poll()) {
            if (r.generation() == generation) {
                findings.accept(r.issues(), r.source());
            }
        }
    }

    /** Findings were cleared: traffic submitted before that must not bring them back. JavaFX thread only. */
    void discardPending() {
        generation++;
    }

    /** Finishes the queued scans and, on the JavaFX thread, delivers their findings before returning. */
    @Override
    public void close() {
        worker.shutdown();
        try {
            if (!worker.awaitTermination(CLOSE_SECONDS, TimeUnit.SECONDS)) {
                LOG.warning("Closed before all traffic was scanned; " + worker.shutdownNow().size() + " entries skipped");
            }
        } catch (InterruptedException ex) {
            worker.shutdownNow();
            Thread.currentThread().interrupt();
        }
        if (Platform.isFxApplicationThread()) {
            deliver();
        }
    }
}
