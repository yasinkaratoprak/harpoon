package com.harpoon.core.scan;

import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * The gate every request of a scan engine goes through. ActiveScanner and CrawlerEngine call it
 * instead of sleeping between requests, so the same engine code runs either stand-alone ({@link #politeDelay}, the
 * behaviour they always had) or as a {@link ScanScheduler} job (pause, resume, cancel, per-host rate and
 * concurrency, request budget, scope re-check).
 *
 * <p>Engines call these methods from their own worker thread, never from the JavaFX thread or a Netty event loop:
 * {@link #send} and {@link #sleep} block while the job is paused or rate-limited.
 *
 * @see com.harpoon.core.ActiveScanner
 * @see com.harpoon.core.CrawlerEngine
 */
public interface ScanControl {

    /**
     * Waits until one request to {@code host} may go, then calls {@code request} on the calling thread and returns
     * its future. Time spent waiting here is not part of the request, so a caller that measures response time
     * starts its clock inside {@code request}. When the job is cancelled while the request is on the wire, the
     * returned future fails with {@link CancellationException} at once (the response is ignored).
     *
     * @throws CancellationException  the job was cancelled (or its request budget is used up,
     *                                {@link BudgetExhaustedException}); nothing was sent
     * @throws IllegalStateException  {@code host} is not in scope (any more); nothing was sent
     */
    <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request);

    /** Waits {@code millis} (OOB callbacks); returns early when the job is cancelled. */
    void sleep(long millis);

    boolean isCancelled();

    /** Whether the profile lets the engine request {@code method path} at all (e.g. no logout URLs). */
    default boolean allows(String method, String path) {
        return true;
    }

    /** Thrown by {@link #send} once the job's request budget is used up. */
    final class BudgetExhaustedException extends CancellationException {
        private static final long serialVersionUID = 1L;

        public BudgetExhaustedException(int budget) {
            super("Request budget reached (" + budget + " requests)");
        }
    }

    /** The stand-alone behaviour: a fixed courtesy delay before every request, no budget, never paused. */
    static ScanControl politeDelay(long millis) {
        return politeDelay(millis, () -> false);
    }

    /** {@link #politeDelay(long)} with a cancel flag that is checked after the delay. */
    static ScanControl politeDelay(long millis, BooleanSupplier cancelled) {
        return new ScanControl() {
            @Override
            public <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request) {
                sleep(millis);
                if (cancelled.getAsBoolean()) {
                    throw new CancellationException("Cancelled");
                }
                return request.get();
            }

            @Override
            public void sleep(long ms) {
                try {
                    Thread.sleep(ms);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override
            public boolean isCancelled() {
                return cancelled.getAsBoolean();
            }
        };
    }
}
