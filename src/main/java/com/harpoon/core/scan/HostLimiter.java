package com.harpoon.core.scan;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Per-host token bucket and in-flight counter shared by every scan job, so two jobs against the same host share
 * its rate instead of adding up. The bucket is kept as a GCRA "theoretical arrival time": each request reserves
 * {@code 1/rps} of the host's time, and up to {@code burst} requests may be reserved ahead of now. The rate a
 * request pays is the one of the job that sends it, so a slower job never speeds a host up.
 */
final class HostLimiter {

    private static final class Host {
        long tat;
        int inFlight;

        Host(long now) {
            tat = now;
        }
    }

    /** Poll interval while the host is at its concurrency limit. */
    static final long CONCURRENCY_POLL_NANOS = 10_000_000L;

    private final Map<String, Host> hosts = new HashMap<>();
    private final LongSupplier clock;

    HostLimiter() {
        this(System::nanoTime);
    }

    HostLimiter(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * Reserves one request to {@code host} when the rate and the concurrency limit allow it.
     *
     * @return 0 when reserved (the caller must {@link #release} it once the response is in), otherwise the
     *         nanoseconds to wait before trying again
     */
    synchronized long tryReserve(String host, double rps, int burst, int maxConcurrent) {
        long now = clock.getAsLong();
        Host h = hosts.computeIfAbsent(key(host), k -> new Host(now));
        if (h.inFlight >= maxConcurrent) {
            return CONCURRENCY_POLL_NANOS;
        }
        long interval = (long) (1_000_000_000L / rps);
        long earliest = h.tat - interval * (Math.max(1, burst) - 1L);
        if (now - earliest < 0) {
            return earliest - now;
        }
        h.tat = Math.max(h.tat - now, 0) + now + interval;
        h.inFlight++;
        return 0;
    }

    synchronized void release(String host) {
        Host h = hosts.get(key(host));
        if (h != null && h.inFlight > 0) {
            h.inFlight--;
        }
    }

    synchronized int inFlight(String host) {
        Host h = hosts.get(key(host));
        return h == null ? 0 : h.inFlight;
    }

    private static String key(String host) {
        return host == null ? "" : host.toLowerCase(Locale.ROOT);
    }
}
