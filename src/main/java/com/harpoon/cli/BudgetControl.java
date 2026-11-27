package com.harpoon.cli;

import com.harpoon.core.scan.ScanControl;

import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * The {@link ScanControl} the whole CLI run shares: one global request budget across crawl and active scan, a polite
 * fixed delay between requests, and three independent stop signals that all surface at the next request boundary:
 *
 * <ul>
 *   <li><b>cancel</b> — global and permanent, set by the shutdown hook on SIGINT/SIGTERM. Once set, every remaining
 *       traffic step stops quickly; non-traffic steps (passive-scan, export) still run so partial artifacts are
 *       written.</li>
 *   <li><b>step timeout</b> — step-scoped: {@link #timeoutStep()} stops only the current step, and
 *       {@link #beginStep()} clears it before the next step, so a single slow step no longer poisons the whole run.</li>
 *   <li><b>budget exhausted</b> — global and permanent once the shared request budget is spent; it is reported (so the
 *       run is not silently truncated) but, unlike cancel, it is not an error.</li>
 * </ul>
 */
final class BudgetControl implements ScanControl {

    private final long delayMs;
    private final int budget;
    private final AtomicInteger remaining;
    private final AtomicInteger used = new AtomicInteger();
    /** Global, permanent: the shutdown hook asked the run to stop (SIGINT/SIGTERM). */
    private final AtomicBoolean cancelled = new AtomicBoolean();
    /** Global, permanent: the shared request budget was spent at least once during the run. */
    private final AtomicBoolean budgetExhausted = new AtomicBoolean();
    /** Step-scoped: the current step outlived its {@code timeoutMs}; cleared by {@link #beginStep()}. */
    private final AtomicBoolean stepTimedOut = new AtomicBoolean();
    /** Step-scoped: the current step hit the budget wall; cleared by {@link #beginStep()}. */
    private final AtomicBoolean stepBudgetHit = new AtomicBoolean();

    BudgetControl(long delayMs, int budget) {
        this.delayMs = Math.max(0, delayMs);
        this.budget = budget;
        this.remaining = new AtomicInteger(budget <= 0 ? Integer.MAX_VALUE : budget);
    }

    @Override
    public <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request) {
        sleep(delayMs);
        if (cancelled.get()) {
            throw new CancellationException("run cancelled");
        }
        if (stepTimedOut.get()) {
            throw new CancellationException("step timed out");
        }
        if (remaining.decrementAndGet() < 0) {
            budgetExhausted.set(true);
            stepBudgetHit.set(true);
            throw new BudgetExhaustedException(budget);
        }
        used.incrementAndGet();
        return request.get();
    }

    @Override
    public void sleep(long millis) {
        if (millis <= 0) {
            return;
        }
        long deadline = System.nanoTime() + millis * 1_000_000L;
        try {
            // Sleep in small slices so a cancel or a step timeout wakes the run promptly instead of after `millis`.
            while (!isCancelled()) {
                long remainingMs = (deadline - System.nanoTime()) / 1_000_000L;
                if (remainingMs <= 0) {
                    return;
                }
                Thread.sleep(Math.min(remainingMs, 50));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancelled.set(true);
        }
    }

    @Override
    public boolean isCancelled() {
        // A step timeout stops the running engine the same way a cancel does, but only until the next step begins.
        return cancelled.get() || stepTimedOut.get();
    }

    /** Clears the step-scoped flags; call it before arming the next step's timeout. */
    void beginStep() {
        stepTimedOut.set(false);
        stepBudgetHit.set(false);
    }

    /** The per-step watchdog fires this: stops the current step only (see {@link #beginStep()}). */
    void timeoutStep() {
        stepTimedOut.set(true);
    }

    /** The shutdown hook fires this: stops the whole run, permanently. */
    void cancel() {
        cancelled.set(true);
    }

    /** Whether the run was cancelled (SIGINT/SIGTERM), as opposed to a step-scoped timeout. */
    boolean isCancelledGlobally() {
        return cancelled.get();
    }

    /** Whether the current step outlived its {@code timeoutMs}. */
    boolean stepTimedOut() {
        return stepTimedOut.get();
    }

    /** Whether the current step hit the shared request budget. */
    boolean stepBudgetHit() {
        return stepBudgetHit.get();
    }

    /** Whether the shared request budget was ever spent during the run (reported on {@code plan.end}). */
    boolean budgetExhausted() {
        return budgetExhausted.get();
    }

    int used() {
        return used.get();
    }
}
