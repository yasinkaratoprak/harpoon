package com.harpoon.core;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Runs one extension's hooks on its own small, bounded pool of worker threads, with a deadline per call. Network
 * event-loop threads only hand the work over; they never execute extension code. A call that misses its deadline
 * is reported as {@link Kind#TIMEOUT} and its worker is interrupted; when the queue is full a call is
 * {@link Kind#REJECTED} at once instead of piling up. Either way the caller falls back to the original bytes.
 *
 * <p>Per extension (not shared) so that one slow or hung extension cannot starve the others.
 */
public final class HookExecutor implements AutoCloseable {

    public static final long DEFAULT_DEADLINE_MS = 250;
    public static final int THREADS = 2;
    public static final int QUEUE_CAPACITY = 128;

    private static final ScheduledExecutorService DEADLINES = deadlineTimer();

    private static ScheduledExecutorService deadlineTimer() {
        var timer = new java.util.concurrent.ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "harpoon-ext-deadline");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
        return timer;
    }

    /**
     * Completes timed-out calls. The single deadline timer thread only hands over to this pool, so whatever the
     * caller chained on the result (the rest of the proxy pipeline) can never delay another extension's deadline.
     */
    private static final ExecutorService COMPLETIONS = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "harpoon-ext-timeout");
        t.setDaemon(true);
        return t;
    });

    public enum Kind { OK, TIMEOUT, REJECTED, FAILED }

    /**
     * How a call ended; {@code millis} is the time from submission to completion (or to the deadline). {@code crowded}
     * marks a call that was rejected, or lost most of its deadline waiting for a worker, while other calls did finish:
     * the extension works but got more traffic than its workers can take, which is not a failure of its code.
     */
    public record Outcome<T>(Kind kind, T value, Throwable error, long millis, boolean crowded) {
    }

    /** Point-in-time counters for the Extensions tab. */
    public record Metrics(long calls, long completed, long failures, long timeouts, long rejected, int queued,
                          int active, long lastMillis, long maxMillis) {
        public static Metrics empty() {
            return new Metrics(0, 0, 0, 0, 0, 0, 0, 0, 0);
        }
    }

    private final ThreadPoolExecutor pool;
    private final AtomicLong calls = new AtomicLong();
    private final AtomicLong completed = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();
    private final AtomicLong timeouts = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();
    private final AtomicLong lastMillis = new AtomicLong();
    private final AtomicLong maxMillis = new AtomicLong();
    /** When a call last finished in time (nanoTime), or null: with no recent one the workers are stuck, not busy. */
    private final AtomicReference<Long> lastFinished = new AtomicReference<>();

    public HookExecutor(String name) {
        AtomicInteger n = new AtomicInteger();
        String safe = name == null ? "extension" : name.replaceAll("[^A-Za-z0-9_.-]", "_");
        pool = new ThreadPoolExecutor(THREADS, THREADS, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(QUEUE_CAPACITY),
                r -> {
                    Thread t = new Thread(r, "harpoon-ext-" + safe + "-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                }, new ThreadPoolExecutor.AbortPolicy());
        pool.allowCoreThreadTimeOut(true);
    }

    /** Runs {@code task} on a worker; the future always completes, at the latest when {@code deadlineMs} passes. */
    public <T> CompletableFuture<Outcome<T>> submit(Callable<T> task, long deadlineMs) {
        calls.incrementAndGet();
        long start = System.nanoTime();
        CompletableFuture<Outcome<T>> out = new CompletableFuture<>();
        AtomicBoolean settled = new AtomicBoolean();   // whoever wins this decides the outcome
        AtomicReference<Long> started = new AtomicReference<>();
        Future<?> running;
        try {
            running = pool.submit(() -> {
                started.set(System.nanoTime());
                try {
                    T value = task.call();
                    long ms = elapsed(start);
                    if (settled.compareAndSet(false, true)) {
                        completed.incrementAndGet();
                        lastFinished.set(System.nanoTime());
                        timing(ms);
                        out.complete(new Outcome<>(Kind.OK, value, null, ms, false));
                    }
                } catch (Throwable t) {
                    long ms = elapsed(start);
                    if (settled.compareAndSet(false, true)) {
                        failures.incrementAndGet();
                        timing(ms);
                        out.complete(new Outcome<>(Kind.FAILED, null, t, ms, false));
                    }
                }
            });
        } catch (RejectedExecutionException e) {
            rejected.incrementAndGet();
            out.complete(new Outcome<>(Kind.REJECTED, null, e, elapsed(start), finishedWithin(deadlineMs)));
            return out;
        }
        var deadline = DEADLINES.schedule(() -> {
            if (settled.compareAndSet(false, true)) {
                timeouts.incrementAndGet();
                timing(deadlineMs);
                Long began = started.get();
                boolean waited = began == null || began - start > TimeUnit.MILLISECONDS.toNanos(deadlineMs) / 2;
                boolean crowded = waited && finishedWithin(deadlineMs);
                running.cancel(true);   // interrupt the worker: a sleeping or waiting hook gets its thread back
                Outcome<T> timedOut = new Outcome<>(Kind.TIMEOUT, null, null, deadlineMs, crowded);
                try {
                    COMPLETIONS.execute(() -> out.complete(timedOut));   // never run the caller's code on the timer
                } catch (RejectedExecutionException e) {
                    out.complete(timedOut);
                }
            }
        }, Math.max(1, deadlineMs), TimeUnit.MILLISECONDS);
        // A waiting timer would keep the result, often a whole message, in memory until the deadline.
        out.whenComplete((outcome, error) -> deadline.cancel(false));
        return out;
    }

    public Metrics metrics() {
        return new Metrics(calls.get(), completed.get(), failures.get(), timeouts.get(), rejected.get(),
                pool.getQueue().size(), pool.getActiveCount(), lastMillis.get(), maxMillis.get());
    }

    private boolean finishedWithin(long millis) {
        Long last = lastFinished.get();
        return last != null && System.nanoTime() - last <= TimeUnit.MILLISECONDS.toNanos(millis);
    }

    private void timing(long ms) {
        lastMillis.set(ms);
        maxMillis.accumulateAndGet(ms, Math::max);
    }

    private static long elapsed(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    @Override
    public void close() {
        pool.shutdownNow();
    }
}
