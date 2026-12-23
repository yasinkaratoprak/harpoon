package com.harpoon.core;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Runs the tabs of a Requester collection: one after another (the default, and what pressing Send on each tab in
 * turn does) or with a bounded number in flight at once. Every request goes through the {@link RequestSender}
 * the caller chooses per tab, exactly the path a single Requester send uses: the saved wire bytes are sent as they
 * are, nothing is re-framed or rewritten. Targets outside scope are skipped, never sent, and a run can be
 * cancelled while requests are in flight.
 */
public final class CollectionRunner {

    public static final int MAX_CONCURRENCY = 10;

    public enum Mode { SEQUENTIAL, PARALLEL }

    public enum State { OK, ERROR, SKIPPED, CANCELLED }

    /** @param index position of the tab in the collection */
    public record Result(int index, String name, State state, int status, int length, long millis,
                         byte[] response, String message) {
    }

    /** Handle to a run in progress. */
    public static final class Handle {
        private volatile boolean cancelled;
        private final List<CompletableFuture<?>> inFlight = new ArrayList<>();
        private final CompletableFuture<Void> done = new CompletableFuture<>();

        public void cancel() {
            cancelled = true;
            List<CompletableFuture<?>> copy;
            synchronized (inFlight) {
                copy = new ArrayList<>(inFlight);
            }
            copy.forEach(f -> f.cancel(true));   // outside the lock: completion callbacks edit the list
        }

        public boolean isCancelled() {
            return cancelled;
        }

        /** Completes when every tab has produced a result (sent, skipped or cancelled). */
        public CompletableFuture<Void> done() {
            return done;
        }
    }

    private CollectionRunner() {
    }

    /**
     * @param senderFor        the sender for a tab (session-aware or plain, as that tab's toggle says)
     * @param inScope          host check; out-of-scope tabs are skipped
     * @param onResult         called once per tab, from a worker thread, in completion order
     * @param maxConcurrency   clamped to 1..{@link #MAX_CONCURRENCY}; ignored (1) for {@link Mode#SEQUENTIAL}
     */
    public static Handle run(List<RequesterCollections.Tab> tabs, Mode mode, int maxConcurrency,
                             Function<RequesterCollections.Tab, RequestSender> senderFor, Predicate<String> inScope,
                             Consumer<Result> onResult) {
        Handle handle = new Handle();
        int permits = mode == Mode.SEQUENTIAL ? 1 : Math.max(1, Math.min(MAX_CONCURRENCY, maxConcurrency));
        Semaphore slots = new Semaphore(permits);
        AtomicInteger remaining = new AtomicInteger(tabs.size());
        if (tabs.isEmpty()) {
            handle.done.complete(null);
            return handle;
        }
        Thread.startVirtualThread(() -> {
            for (int i = 0; i < tabs.size(); i++) {
                RequesterCollections.Tab tab = tabs.get(i);
                int index = i;
                try {
                    slots.acquire();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    handle.cancel();
                }
                if (handle.isCancelled()) {
                    slots.release();
                    finish(handle, remaining, onResult, new Result(index, tab.name(), State.CANCELLED, 0, 0, 0, null,
                            "cancelled before it was sent"));
                    continue;
                }
                if (!inScope.test(tab.host())) {
                    slots.release();
                    finish(handle, remaining, onResult, new Result(index, tab.name(), State.SKIPPED, 0, 0, 0, null,
                            "skipped: " + tab.host() + " is not in scope"));
                    continue;
                }
                long t0 = System.currentTimeMillis();
                CompletableFuture<byte[]> f;
                try {
                    f = senderFor.apply(tab).send(tab.host(), tab.port(), tab.tls(), tab.request());
                } catch (RuntimeException e) {
                    slots.release();
                    finish(handle, remaining, onResult, new Result(index, tab.name(), State.ERROR, 0, 0, 0, null, String.valueOf(e.getMessage())));
                    continue;
                }
                synchronized (handle.inFlight) {
                    handle.inFlight.add(f);
                }
                if (handle.isCancelled()) {
                    f.cancel(true);   // cancel() may have copied the list before this request was in it
                }
                f.whenComplete((res, err) -> {
                    slots.release();
                    synchronized (handle.inFlight) {
                        handle.inFlight.remove(f);
                    }
                    long ms = System.currentTimeMillis() - t0;
                    Result r;
                    if (f.isCancelled() || handle.isCancelled() && err != null) {
                        r = new Result(index, tab.name(), State.CANCELLED, 0, 0, ms, null, "cancelled");
                    } else if (err != null) {
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        r = new Result(index, tab.name(), State.ERROR, 0, 0, ms, null, String.valueOf(cause.getMessage()));
                    } else {
                        r = new Result(index, tab.name(), State.OK, RawHttp.responseStatus(res), res.length, ms, res, null);
                    }
                    finish(handle, remaining, onResult, r);
                });
            }
        });
        return handle;
    }

    private static void finish(Handle handle, AtomicInteger remaining, Consumer<Result> onResult, Result r) {
        try {
            onResult.accept(r);
        } finally {
            if (remaining.decrementAndGet() == 0) {
                handle.done.complete(null);
            }
        }
    }
}
