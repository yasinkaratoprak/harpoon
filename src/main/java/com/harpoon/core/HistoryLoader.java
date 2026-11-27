package com.harpoon.core;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Loads a window of History in the background, newest first, in small batches, so opening a large project never
 * waits for the database on the JavaFX thread. The window is bounded twice: at most {@code window} entries, and at
 * most {@code maxBytes} of preview bytes (each message counts with at most {@link #PREVIEW_BYTES}), so a project
 * with large bodies cannot fill the heap. Batches are delivered complete, {@link #BATCH_BYTES} at a time, so the
 * caller can scan them; the views keep only {@link #previews} and read the complete exchange from the project file
 * when a row is selected, sent to a tool or exported. Older entries stay on disk; the History tab pages them in on demand ("Load older"),
 * continuing below {@link Handle#oldestLoadedId()}.
 *
 * <p>{@code onBatch} is called on the loader's daemon thread with each batch, newest first; the caller hops to the UI
 * thread itself (and can run passive checks on the batch before it does). Cancelling stops after the current batch.
 */
public final class HistoryLoader {

    /** Entries the views keep after opening a project. */
    public static final int DEFAULT_WINDOW = 5_000;
    public static final int BATCH = 250;
    /** Bytes of each message the views keep in memory; the complete message stays in the project file. */
    public static final int PREVIEW_BYTES = BodyStore.PREVIEW_BYTES;
    /** Preview bytes one window may hold in memory (the row limit applies as well). */
    public static final long DEFAULT_WINDOW_BYTES = 96L * 1024 * 1024;
    /** Bytes read per batch, so one batch of large rows is never materialised at once. */
    static final long BATCH_BYTES = 8L * 1024 * 1024;

    /** A running load; {@link #cancel()} stops it between batches. */
    public static final class Handle {
        private final AtomicBoolean cancelled = new AtomicBoolean();
        private volatile long oldestLoadedId = Long.MAX_VALUE;
        private volatile int loaded;
        private volatile long loadedBytes;
        private volatile boolean exhausted;

        public void cancel() {
            cancelled.set(true);
        }

        public boolean isCancelled() {
            return cancelled.get();
        }

        /** The smallest id delivered so far ({@code Long.MAX_VALUE} when none). */
        public long oldestLoadedId() {
            return oldestLoadedId;
        }

        public int loaded() {
            return loaded;
        }

        /** Request/response bytes held by the entries delivered so far. */
        public long loadedBytes() {
            return loadedBytes;
        }

        /** True when the load stopped because there is nothing older left (not at a row/byte limit or a cancel). */
        public boolean exhausted() {
            return exhausted;
        }
    }

    private HistoryLoader() {
    }

    /**
     * What the views keep of a loaded batch: each message cut to {@link #PREVIEW_BYTES} ({@link Entry#trimmedTo}).
     * Batches are delivered complete so the caller can scan them first; it must keep only these previews.
     */
    public static List<Entry> previews(List<Entry> batch) {
        List<Entry> out = new java.util.ArrayList<>(batch.size());
        for (Entry e : batch) {
            out.add(e.trimmedTo(PREVIEW_BYTES));
        }
        return out;
    }

    private static long previewBytes(List<Entry> batch) {
        long n = 0;
        for (Entry e : batch) {
            byte[] req = e.request(), res = e.response();
            n += Math.min(req == null ? 0 : req.length, PREVIEW_BYTES) + Math.min(res == null ? 0 : res.length, PREVIEW_BYTES);
        }
        return n;
    }

    /**
     * @param beforeId load entries with an id below this ({@code Long.MAX_VALUE} = from the newest)
     * @param onDone   called once on the loader thread when the window is full, history is exhausted, the load was
     *                 cancelled or failed
     */
    public static Handle start(HistoryStore store, int window, HistoryStore.Filter filter, long beforeId,
                               Consumer<List<Entry>> onBatch, Consumer<Handle> onDone) {
        return start(store, window, DEFAULT_WINDOW_BYTES, filter, beforeId, onBatch, onDone);
    }

    /** @param maxBytes the window stops after the entry with which its previews hold this many bytes */
    public static Handle start(HistoryStore store, int window, long maxBytes, HistoryStore.Filter filter, long beforeId,
                               Consumer<List<Entry>> onBatch, Consumer<Handle> onDone) {
        Handle h = new Handle();
        Thread t = new Thread(() -> {
            long before = beforeId;
            try {
                while (!h.isCancelled() && h.loaded < window && h.loadedBytes < maxBytes) {
                    int n = Math.min(BATCH, window - h.loaded);
                    long cap = BATCH_BYTES;
                    HistoryStore.Page page = store.pageNewestBounded(before, n, filter, cap).join();
                    List<Entry> batch = page.entries();
                    if (batch.isEmpty()) {
                        h.exhausted = true;
                        break;
                    }
                    if (h.isCancelled()) {
                        break;
                    }
                    before = batch.get(batch.size() - 1).id();
                    h.loadedBytes += previewBytes(batch);
                    h.loaded += batch.size();
                    h.oldestLoadedId = before;
                    onBatch.accept(batch);
                    if (batch.size() < n && page.bytes() < cap) {
                        h.exhausted = true;     // kısa sayfa bayt sınırından değil, geçmişin sonundan
                        break;
                    }
                }
            } catch (RuntimeException e) {
                // veritabanı okunamadı: o ana kadar yüklenen kalır
            } finally {
                onDone.accept(h);
            }
        }, "harpoon-history-loader");
        t.setDaemon(true);
        t.start();
        return h;
    }
}
