package com.harpoon.core.scan;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * The one gate every active check sends a request through. It sits on top of the existing {@link ScanControl}
 * (which already enforces per-host rate, pause/resume/cancel and the job's request budget) and adds the two things
 * the differential framework needs on top of it:
 *
 * <ul>
 *   <li><b>A hard request counter.</b> A differential check sends several requests per parameter (a baseline, then
 *       shuffled control/treatment pairs). {@link #send} counts every request and throws
 *       {@link ScanControl.BudgetExhaustedException} once {@code maxRequests} is reached, so a probe can never grow
 *       without bound no matter how many checks or parameters run. The count is observable ({@link #count()}) so
 *       tests can assert the documented budget.</li>
 *   <li><b>Jitter.</b> An optional random delay before each request breaks the lockstep timing pattern that makes a
 *       scanner easy to rate-limit, and keeps repeated timing samples from lining up on the same tick.</li>
 * </ul>
 *
 * <p>Timing is measured <em>inside</em> the gate, after any wait, so pauses, rate limiting and jitter never count
 * towards a request's measured response time — that is what keeps the time-based check honest.
 *
 * <p>Engines call {@link #send} from their own worker thread, never the JavaFX thread or a Netty event loop.
 */
public final class ScanSafety {

    /** A single request's response bytes together with how long the request itself took. */
    public record Timed(byte[] response, long millis) {
        public Timed {
            response = response == null ? null : response.clone();
        }

        @Override
        public byte[] response() {
            return response == null ? null : response.clone();
        }
    }

    private final ScanControl control;
    private final int maxRequests;
    private final long maxJitterMillis;
    private final AtomicInteger sent = new AtomicInteger();

    public ScanSafety(ScanControl control, int maxRequests, long maxJitterMillis) {
        this.control = control;
        this.maxRequests = Math.max(1, maxRequests);
        this.maxJitterMillis = Math.max(0, maxJitterMillis);
    }

    /** No jitter; a generous cap. Convenience for the stand-alone (single-entry) scan path. */
    public static ScanSafety of(ScanControl control, int maxRequests) {
        return new ScanSafety(control, maxRequests, 0);
    }

    /**
     * Waits until the gate lets the request go (rate, concurrency, jitter), then sends it on the calling thread and
     * returns its response with the measured duration.
     *
     * @throws ScanControl.BudgetExhaustedException the request budget is used up; nothing was sent
     * @throws java.util.concurrent.CancellationException the job was cancelled; nothing was sent
     * @throws IllegalStateException the host is no longer in scope; nothing was sent
     */
    public Timed send(String host, Supplier<CompletableFuture<byte[]>> call) {
        if (sent.incrementAndGet() > maxRequests) {
            sent.decrementAndGet();          // refused, not sent: count() reports real requests only
            throw new ScanControl.BudgetExhaustedException(maxRequests);
        }
        if (maxJitterMillis > 0) {
            control.sleep(ThreadLocalRandom.current().nextLong(maxJitterMillis + 1));
        }
        long[] t0 = new long[1];
        boolean[] started = new boolean[1];
        byte[] resp;
        try {
            resp = control.send(host, () -> {
                started[0] = true;
                t0[0] = System.nanoTime();
                return call.get();
            }).join();
        } catch (RuntimeException e) {
            if (!started[0]) {
                sent.decrementAndGet();      // the gate refused it (cancelled, out of scope, job budget): not sent
            }
            throw e;
        }
        long millis = (System.nanoTime() - t0[0]) / 1_000_000L;
        return new Timed(resp, millis);
    }

    /** Sleeps (OOB callbacks); returns early when the job is cancelled. Does not count against the request budget. */
    public void sleep(long millis) {
        control.sleep(millis);
    }

    public boolean isCancelled() {
        return control.isCancelled();
    }

    /** Requests sent so far through this gate (for budget assertions and reporting). */
    public int count() {
        return sent.get();
    }

    public int maxRequests() {
        return maxRequests;
    }

    /** Whether at least one more request may be sent before the budget is hit. */
    public boolean hasBudget() {
        return sent.get() < maxRequests;
    }
}
