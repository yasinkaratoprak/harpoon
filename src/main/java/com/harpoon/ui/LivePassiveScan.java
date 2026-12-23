package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.SecretScanner;
import javafx.application.Platform;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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

    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "passive-scan");
        t.setDaemon(true);
        return t;
    });
    private final BiConsumer<List<Issue>, Entry> findings;

    /** @param findings receives the non-empty results of one entry, on the JavaFX thread */
    LivePassiveScan(BiConsumer<List<Issue>, Entry> findings) {
        this.findings = findings;
    }

    void submit(Entry e) {
        if (worker.isShutdown()) {
            return;     // the application is closing; stored entries are scanned again when the project is opened
        }
        worker.execute(() -> {
            try {
                List<Issue> issues = new ArrayList<>(PassiveScanner.scan(e));
                issues.addAll(SecretScanner.scan(e));
                if (!issues.isEmpty()) {
                    Platform.runLater(() -> findings.accept(issues, e));
                }
            } catch (RuntimeException ex) {
                LOG.log(Level.WARNING, "Passive scan of entry #" + e.id() + " failed", ex);
            }
        });
    }

    @Override
    public void close() {
        worker.shutdownNow();
    }
}
