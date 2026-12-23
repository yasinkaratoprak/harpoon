package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.SecretScanner;
import javafx.application.Platform;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Opening a project's History without blocking the UI: the row count and the newest window are read on background
 * threads, each batch is passive/secret re-scanned off the FX thread, and History, Site Map, Logger and Issues get the
 * batch in one short {@code Platform.runLater}. Older entries are paged in from the History tab on demand. The window
 * is bounded in rows and in bytes ({@link HistoryLoader#DEFAULT_WINDOW_BYTES}), so large bodies cannot fill the heap.
 */
final class HistoryOpen {

    private HistoryOpen() {
    }

    /**
     * @param onEmpty runs on the FX thread when the project has no history (the app shows sample data then)
     * @return the running loader (cancellable), or {@code null} until the count is known
     */
    static java.util.concurrent.CompletableFuture<HistoryLoader.Handle> start(HistoryStore store, int window, HistoryTab history,
                                                                              Consumer<Entry> siteMap, Consumer<List<Entry>> logger,
                                                                              BiConsumer<List<Issue>, Entry> issues, Runnable onEmpty) {
        return start(store, window, HistoryLoader.DEFAULT_WINDOW_BYTES, history, siteMap, logger, issues, onEmpty);
    }

    /** @param maxBytes request/response bytes the opened window may hold (see {@link HistoryLoader}) */
    static java.util.concurrent.CompletableFuture<HistoryLoader.Handle> start(HistoryStore store, int window, long maxBytes,
                                                                              HistoryTab history,
                                                                              Consumer<Entry> siteMap, Consumer<List<Entry>> logger,
                                                                              BiConsumer<List<Issue>, Entry> issues, Runnable onEmpty) {
        // Sayı ve en yeni id tek okumada alınır: yükleme bu id'den aşağı iner, daha yeni (canlı) kayıtlar yalnızca
        // canlı yoldan gelir; böylece araya giren trafik ne iki kez yüklenir ne de atlanır.
        return store.snapshot().thenApply(snapshot -> {
            long total = snapshot.count();
            if (total == 0) {
                Platform.runLater(onEmpty);
                return null;
            }
            Platform.runLater(() -> history.beginStoredWindow(total, snapshot.maxId()));
            // Logger yalnızca en yeni ~2000 kaydı tutar: o kadarı toplanınca kronolojik sırayla bir kez verilir.
            List<Entry> forLogger = new ArrayList<>();
            boolean[] loggerFed = {false};
            Runnable feedLogger = () -> {
                if (loggerFed[0]) {
                    return;
                }
                loggerFed[0] = true;
                List<Entry> asc = new ArrayList<>(forLogger);
                Collections.reverse(asc);
                Platform.runLater(() -> logger.accept(asc));
            };
            return HistoryLoader.start(store, window, maxBytes, HistoryStore.Filter.ALL, snapshot.maxId() + 1, batch -> {
                // Bu iş parçacığında: pasif/secret tarama (bulgular findings.db'de tekilleşir).
                Map<Entry, List<Issue>> found = new LinkedHashMap<>();
                for (Entry e : batch) {
                    List<Issue> list = new ArrayList<>(PassiveScanner.scan(e));
                    list.addAll(SecretScanner.scan(e));
                    if (!list.isEmpty()) {
                        found.put(e, list);
                    }
                }
                // Tarama tam mesajlarla yapıldı; görünümler yalnızca sınırlı önizlemeyi tutar (tamamı seçimde okunur).
                List<Entry> previews = HistoryLoader.previews(batch);
                List<Entry> asc = new ArrayList<>(previews);
                Collections.reverse(asc);
                if (!loggerFed[0]) {
                    forLogger.addAll(previews);
                    if (forLogger.size() >= LoggerTab.MAX_ENTRIES) {
                        feedLogger.run();
                    }
                }
                Platform.runLater(() -> {
                    if (history.storedWindowCleared()) {
                        return;
                    }
                    history.prependOlder(asc);
                    asc.forEach(siteMap);
                    found.forEach((e, list) -> issues.accept(list, e));
                });
            }, h -> {
                feedLogger.run();
                Platform.runLater(() -> history.endStoredWindow(h));
            });
        });
    }
}
