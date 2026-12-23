package com.harpoon.core.check;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.RawHttp;
import com.harpoon.core.insert.InsertionPoint;
import com.harpoon.core.insert.InsertionPoints;
import com.harpoon.core.scan.ScanControl;
import com.harpoon.core.scan.ScanSafety;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Runs {@link HCheck}s. A passive check is evaluated against a response already captured; an active check injects its
 * mutation at each query/form insertion point and compares the response to the baseline and to a benign control,
 * raising a finding only when the condition holds for the mutation but <em>not</em> the control (so a condition that
 * is always true cannot produce a finding). Every request goes through a per-target {@link ScanSafety} built from the
 * check's own rate limit and request budget, both of which have hard ceilings a file cannot raise, so a custom check
 * can never flood a target.
 *
 * <p>No check can escape this: there is no file, browser or code path here, only HTTP requests built from the request
 * under test with one value swapped. Anything that could change state is opt-in: a check whose {@code safe} flag is
 * false, and any request whose method is not GET or HEAD (re-sending a POST or DELETE repeats its effect), run only
 * when the caller explicitly allows it. A run can be cancelled at any time and every request has a time limit.
 */
public final class CheckEngine {

    private static final int MAX_POINTS = 20;
    private static final int DEFAULT_MAX_REQUESTS = 60;
    private static final double DEFAULT_RPS = 5;
    /** One request may take this long in total; a target that trickles bytes cannot hold a run open. */
    static final long REQUEST_TIMEOUT_MS = 30_000;
    /** How long one mutation waits for its out-of-band callback, and the most a whole run spends waiting. */
    static final long OOB_WAIT_PER_PROBE_MS = 3_000;
    static final long OOB_WAIT_TOTAL_MS = 30_000;

    /** Puts one request on the wire for a target. */
    @FunctionalInterface
    public interface Sender {
        CompletableFuture<byte[]> send(byte[] requestWire);
    }

    /** The out-of-band listener, as much of it as a check needs: a fresh URL per probe and whether it was hit. */
    public interface Oob {
        String newToken();

        String url(String token);

        boolean hit(String token);
    }

    /** What one active run did: its findings, how many requests it sent, and why it did nothing (or stopped early). */
    public record ActiveRun(List<Issue> issues, int requests, String skipped) {
        public ActiveRun {
            issues = List.copyOf(issues);
        }
    }

    private final Supplier<Oob> oob;
    private final long oobProbeMs;
    private final long oobTotalMs;

    public CheckEngine() {
        this(null);
    }

    /** {@code oob} supplies the running out-of-band listener for {{oob}}, or null when there is none. */
    public CheckEngine(Supplier<Oob> oob) {
        this(oob, OOB_WAIT_PER_PROBE_MS, OOB_WAIT_TOTAL_MS);
    }

    /** As above with explicit out-of-band waits (tests use short ones); both are capped at the defaults. */
    public CheckEngine(Supplier<Oob> oob, long oobProbeMs, long oobTotalMs) {
        this.oob = oob;
        this.oobProbeMs = Math.max(0, Math.min(oobProbeMs, OOB_WAIT_PER_PROBE_MS));
        this.oobTotalMs = Math.max(0, Math.min(oobTotalMs, OOB_WAIT_TOTAL_MS));
    }

    /**
     * Evaluates a passive check against the entry's response; empty when it does not match or there is no response.
     *
     * @throws Matcher.MatchAbortedException a regex of the check ran out of time or stack on this response
     */
    public static Optional<Issue> runPassive(HCheck check, Entry entry) {
        if (check == null || check.type() != HCheck.Type.PASSIVE || entry.response() == null) {
            return Optional.empty();
        }
        Matcher.Context ctx = Matcher.Context.of(entry.response());
        if (check.passive().condition().matches(ctx)) {
            return Optional.of(finding(check, entry, List.of(
                    new Issue.Evidence("response", entry.request(), entry.response(), entry.durationMillis()))));
        }
        return Optional.empty();
    }

    /** {@link #run} without a cancel flag, returning only the findings. */
    public List<Issue> runActive(HCheck check, Entry entry, Sender sender, boolean allowUnsafe) {
        return run(check, entry, sender, allowUnsafe, () -> false).issues();
    }

    /**
     * Runs an active check against {@code entry}'s target on the calling (worker) thread. {@code allowUnsafe} must be
     * true to run a check whose {@code safe} flag is false, or to re-send a request that is not GET/HEAD; the default
     * profile passes false and such a run is skipped with the reason in {@link ActiveRun#skipped()}. A single failed
     * request only ends the probe of that insertion point; findings already made are kept. The run stops cleanly when
     * {@code cancelled} turns true or the check's request budget is spent.
     */
    public ActiveRun run(HCheck check, Entry entry, Sender sender, boolean allowUnsafe, BooleanSupplier cancelled) {
        BooleanSupplier stop = () -> cancelled.getAsBoolean() || Thread.currentThread().isInterrupted();
        return run(check, entry, sender, allowUnsafe, ScanControl.politeDelay(0, stop));
    }

    /**
     * As above inside a scan job: every request also passes {@code control}, so the job's rate, request budget, scope
     * re-check, pause and cancel hold in addition to the check's own rate and request limit.
     */
    public ActiveRun run(HCheck check, Entry recorded, Sender sender, boolean allowUnsafe, ScanControl control) {
        List<Issue> issues = new ArrayList<>();
        if (check == null || check.type() != HCheck.Type.ACTIVE || recorded.request() == null) {
            return new ActiveRun(issues, 0, "not an active check or no request");
        }
        Entry entry = ActiveScanner.withoutCacheValidators(recorded);
        if (!check.safe() && !allowUnsafe) {
            return new ActiveRun(issues, 0, "check is not marked safe");
        }
        String method = entry.method() == null ? "" : entry.method().toUpperCase(Locale.ROOT);
        if (!allowUnsafe && !method.equals("GET") && !method.equals("HEAD")) {
            return new ActiveRun(issues, 0, "re-sending a " + (method.isEmpty() ? "non-GET" : method)
                    + " request may change state");
        }
        HCheck.Active spec = check.active();
        boolean wantsOob = spec.matcher().usesOob();
        Oob listener = wantsOob && oob != null ? oob.get() : null;
        if (wantsOob && listener == null) {
            return new ActiveRun(issues, 0, "no out-of-band listener is running");
        }
        ScanSafety safety = safetyFor(check, control);
        Run run = new Run(spec, entry, sender, safety, listener, oobTotalMs * 1_000_000L);
        String stopped = null;
        try {
            ScanSafety.Timed baseline = send(run, entry.request());
            if (baseline == null || baseline.response() == null) {
                return new ActiveRun(issues, safety.count(), "the baseline request failed");
            }
            run.baseLen = bodyLength(baseline.response());
            run.baseMs = baseline.millis();
            Issue.Evidence baseEvidence =
                    new Issue.Evidence("baseline", entry.request(), baseline.response(), baseline.millis());

            int used = 0;
            for (InsertionPoint point : InsertionPoints.enumerate(entry.request(), InsertionPoints.Profile.LEGACY)) {
                if (!point.mutable()) {
                    continue;   // CSRF tokens and the like are left alone, as their safety flag asks
                }
                if (used++ >= MAX_POINTS) {
                    break;
                }
                Issue.Evidence hit = probePoint(run, point);
                if (hit != null) {
                    issues.add(finding(check, entry, List.of(baseEvidence, hit)));
                }
            }
        } catch (ScanControl.BudgetExhaustedException budgetSpent) {
            stopped = "request budget of " + safety.maxRequests() + " reached";
        } catch (CancellationException stop) {
            stopped = "cancelled";
        } catch (Matcher.MatchAbortedException slowRegex) {
            stopped = slowRegex.getMessage();
        }
        return new ActiveRun(issues, safety.count(), stopped);
    }

    /** The mutable state of one run, so the probe methods do not need ten parameters. */
    private static final class Run {
        final HCheck.Active spec;
        final Entry entry;
        final Sender sender;
        final ScanSafety safety;
        final Oob oob;
        /** What is left of the time this run may wait for callbacks; sending and rate limits do not count. */
        long oobWaitNanos;
        int baseLen;
        long baseMs;

        Run(HCheck.Active spec, Entry entry, Sender sender, ScanSafety safety, Oob oob, long oobWaitNanos) {
            this.spec = spec;
            this.entry = entry;
            this.sender = sender;
            this.safety = safety;
            this.oob = oob;
            this.oobWaitNanos = oobWaitNanos;
        }
    }

    /**
     * The evidence of the mutation that matched, when the mutation matches and the control does not in every round;
     * otherwise null. The evidence is the request that really went out and the response it got.
     */
    private Issue.Evidence probePoint(Run run, InsertionPoint point) {
        String original = point.originalValue();
        Issue.Evidence evidence = null;
        for (int round = 0; round < run.spec.repeat(); round++) {
            String token = run.oob == null ? null : run.oob.newToken();
            String oobUrl = token == null ? "" : run.oob.url(token);
            byte[] mutReq = mutate(run.entry.request(), point, expand(run.spec.mutation(), original, oobUrl));
            byte[] ctrlReq = mutate(run.entry.request(), point, expand(run.spec.control(), original, ""));
            if (mutReq == null || ctrlReq == null) {
                return null;
            }
            ScanSafety.Timed mut = send(run, mutReq);
            ScanSafety.Timed ctrl = send(run, ctrlReq);
            if (mut == null || ctrl == null || mut.response() == null || ctrl.response() == null) {
                return null;   // this point could not be probed; the others still are
            }
            Matcher.Context mutCtx = Matcher.Context.of(mut.response(), mut.millis(), run.baseLen, run.baseMs)
                    .withOobHit(token != null && awaitOob(run, token));
            Matcher.Context ctrlCtx = Matcher.Context.of(ctrl.response(), ctrl.millis(), run.baseLen, run.baseMs);
            if (!(run.spec.matcher().matches(mutCtx) && !run.spec.matcher().matches(ctrlCtx))) {
                return null;
            }
            evidence = new Issue.Evidence("mutation (" + point.name() + ")", mutReq, mut.response(), mut.millis());
        }
        return evidence;
    }

    /**
     * Polls for the callback to {@code token} for at most the per-probe wait, and never past the run's total: the
     * waiting a whole run does for out-of-band callbacks is bounded no matter how many points it probes.
     */
    private boolean awaitOob(Run run, String token) {
        long limit = Math.min(oobProbeMs * 1_000_000L, run.oobWaitNanos);
        long start = System.nanoTime();
        long before = run.oobWaitNanos;
        while (true) {
            long waited = System.nanoTime() - start;
            run.oobWaitNanos = Math.max(0, before - waited);
            if (run.oob.hit(token)) {
                return true;
            }
            long leftMs = (limit - waited) / 1_000_000L;
            if (leftMs <= 0) {
                return false;
            }
            if (run.safety.isCancelled()) {
                throw new CancellationException("Cancelled");
            }
            run.safety.sleep(Math.min(250, leftMs));
        }
    }

    /**
     * The request with {@code value} in {@code point}. Writing a value never fixes Content-Length, so a body edit
     * of another length is followed by the stale-length refresh (a length that was already wrong stays as it is).
     */
    public static byte[] mutate(byte[] request, InsertionPoint point, String value) {
        return RawHttp.refreshStaleContentLength(request, InsertionPoints.withValue(request, point, value));
    }

    /**
     * Sends one request through the gate, with a total time limit. Returns null when that one request failed (reset,
     * timeout, refused); a cancellation or a spent budget is rethrown because it ends the whole run.
     */
    private static ScanSafety.Timed send(Run run, byte[] request) {
        try {
            return run.safety.send(run.entry.host(), () -> {
                CompletableFuture<byte[]> sent = run.sender.send(request);
                if (sent == null) {
                    return CompletableFuture.failedFuture(new IllegalStateException("no sender"));
                }
                // A view, so the timeout fails our wait without touching the sender's own future.
                return sent.thenApply(b -> b).orTimeout(REQUEST_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            });
        } catch (CancellationException stop) {
            throw stop;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{(value|random|oob)}}");

    /**
     * Fills the placeholders in one pass, so text that arrives through {{value}} (the target's own parameter value)
     * is never itself read as a template.
     */
    static String expand(String template, String original, String oobUrl) {
        String random = "hc" + Long.toHexString(ThreadLocalRandom.current().nextLong() & 0xffffffffL);
        return PLACEHOLDER.matcher(template).replaceAll(m -> java.util.regex.Matcher.quoteReplacement(
                switch (m.group(1)) {
                    case "value" -> original == null ? "" : original;
                    case "random" -> random;
                    default -> oobUrl == null ? "" : oobUrl;
                }));
    }

    private static ScanSafety safetyFor(HCheck check, ScanControl control) {
        // The loader already refuses out-of-range values; the clamp keeps a hand-built HCheck inside them too.
        double rps = check.rate().requestsPerSecond() > 0 ? check.rate().requestsPerSecond() : DEFAULT_RPS;
        rps = Math.max(CheckLoader.MIN_RPS, Math.min(CheckLoader.MAX_RPS, rps));
        int max = check.rate().maxRequests() > 0 ? check.rate().maxRequests() : DEFAULT_MAX_REQUESTS;
        max = Math.min(max, CheckLoader.MAX_REQUESTS);
        long intervalMs = (long) Math.ceil(1000.0 / rps);
        return new ScanSafety(new ScanControl() {
            @Override
            public <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request) {
                control.sleep(intervalMs);
                return control.send(host, request);
            }

            @Override
            public void sleep(long millis) {
                control.sleep(millis);
            }

            @Override
            public boolean isCancelled() {
                return control.isCancelled();
            }
        }, max, 0);
    }

    private static Issue finding(HCheck check, Entry entry, List<Issue.Evidence> evidence) {
        String detail = (check.evidence().isBlank() ? check.name() : check.evidence())
                + "  [custom check: " + check.id() + "]";
        return new Issue(check.severity(), check.name(), detail, entry.host(), entry.path()).withEvidence(evidence);
    }

    private static int bodyLength(byte[] response) {
        if (response == null) {
            return 0;
        }
        try {
            String text = RawHttp.toView(response, true).text();
            int split = text.indexOf("\n\n");
            return split < 0 ? 0 : text.length() - split - 2;
        } catch (RuntimeException e) {
            return 0;
        }
    }
}
