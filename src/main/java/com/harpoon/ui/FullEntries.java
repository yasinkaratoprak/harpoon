package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import javafx.application.Platform;

import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/**
 * The views (History, Site Map, Logger, Issues) keep only a bounded preview of each stored exchange in memory
 * ({@link Entry#partial()}). Anything that needs the real bytes - sending to a tool, copying as code, the detail
 * panes, header/body filters - gets them here, read from the project file off the JavaFX thread.
 *
 * <p>The store is set once by the application; without one (unit tests, sample data) entries are used as they are,
 * which is correct because nothing was trimmed.
 */
final class FullEntries {

    private static volatile HistoryStore store;

    private FullEntries() {
    }

    static void use(HistoryStore history) {
        store = history;
    }

    /**
     * Calls {@code target} on the FX thread with the complete exchange (spooled bodies included). A complete entry is
     * passed straight through on the calling thread. A partial entry that cannot be read is never passed on: the
     * user is told instead, so a cut-off message is not sent or copied as if it were whole.
     */
    static void withFull(Entry e, Consumer<Entry> target) {
        HistoryStore s = store;
        if (e == null || !e.partial() || e.id() <= 0 || s == null) {
            target.accept(e);
            return;
        }
        s.getFull(e.id()).whenComplete((full, error) -> Platform.runLater(() -> {
            if (error != null || full == null) {
                Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                        "Unable to load the full message from the project file"
                                + (error == null ? " (it is no longer in History)." : "; use Save full message for very large bodies."));
            } else {
                target.accept(full);
            }
        }));
    }

    /** A receiver that always gets the complete exchange (see {@link #withFull}). */
    static Consumer<Entry> wrap(Consumer<Entry> target) {
        return e -> withFull(e, target);
    }

    /**
     * The complete exchange, waiting for the project file: background threads only (exports, check runners), never
     * the FX thread. Returns {@code e} itself when it is already complete; throws when a partial entry cannot be read.
     */
    static Entry fullNow(Entry e) {
        HistoryStore s = store;
        if (e == null || !e.partial() || e.id() <= 0 || s == null) {
            return e;
        }
        Entry full = s.getFull(e.id()).join();
        if (full == null) {
            throw new IllegalStateException("The message is no longer in History");
        }
        return full;
    }

    /**
     * The messages as stored in the History table: complete for a trimmed preview, still the preview for a body that
     * was spooled to disk. For the detail panes and for filters; completes with {@code e} itself when nothing was
     * trimmed or the row is gone.
     */
    static CompletableFuture<Entry> stored(Entry e) {
        HistoryStore s = store;
        if (e == null || !e.trimmed() || e.id() <= 0 || s == null) {
            return CompletableFuture.completedFuture(e);
        }
        return s.getPreview(e.id()).handle((found, error) -> found == null ? e : found);
    }

    /** {@link #stored} for a detail pane: {@code show} runs on the FX thread, only while {@code stillWanted}. */
    static void showStored(Entry e, java.util.function.BooleanSupplier stillWanted, Consumer<Entry> show) {
        if (e == null || !e.trimmed()) {
            return;
        }
        stored(e).thenAccept(found -> Platform.runLater(() -> {
            if (found != e && stillWanted.getAsBoolean()) {
                show.accept(found);
            }
        }));
    }
}
