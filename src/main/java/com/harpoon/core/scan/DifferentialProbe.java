package com.harpoon.core.scan;

import com.harpoon.core.Issue;
import com.harpoon.core.RawHttp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BooleanSupplier;

/**
 * Evidence-first active probing. Instead of acting on a single observation, a probe compares a <em>treatment</em>
 * (the mutated request) against a <em>control</em> (a benign request that should behave like the baseline) over
 * several rounds whose order is shuffled, then lets a small {@link Analyzer} decide the verdict from the collected
 * samples and the robust timing statistics.
 *
 * <p>Why this shape. A single sample is false-positive prone:
 * <ul>
 *   <li>A WAF or framework that delays or rewrites <em>every</em> request makes both the control and the treatment
 *       change together — so a difference that also shows up in the control is not evidence of anything.</li>
 *   <li>Background load makes one timing sample meaningless; median + MAD over several rounds separates a real,
 *       consistent delay from jitter.</li>
 *   <li>Shuffling control/treatment order per round removes first-request bias (cold caches, connection setup).</li>
 * </ul>
 *
 * <p><b>Confirmation is strict.</b> A probe is CONFIRMED only when the signal showed in <em>every</em> completed
 * treatment, never in a control, and at least {@value #MIN_PAIRS} full control/treatment rounds completed (one, for a
 * probe explicitly built with a single round). A signal seen in only some rounds, or with too few completed rounds
 * (failed exchanges), is at most a CANDIDATE. The evidence attached is the exchange that carried the signal, not
 * merely the slowest one.
 *
 * <p><b>Request budget.</b> Every request goes through {@link ScanSafety}, which counts it and refuses once the cap
 * is reached. With a reused baseline, one probe sends at most {@code 2 · rounds} requests (one control and one
 * treatment per round); the default {@code rounds = 3} means at most six requests per check per parameter. Because
 * confirmation needs the signal in every round, the probe <b>stops early</b> as soon as the samples so far are
 * INCONCLUSIVE — the common "nothing here" case costs two requests, and only a signal that keeps reproducing pays
 * for all rounds. A probe that is asked to measure its own baseline sends one more.
 */
public final class DifferentialProbe {

    /** Default rounds of shuffled control/treatment pairs. Kept small so the request budget stays bounded. */
    public static final int DEFAULT_ROUNDS = 3;

    /** Full control/treatment rounds that must complete before a multi-round probe may say CONFIRMED. */
    static final int MIN_PAIRS = 2;

    /** How many MADs above the control median a treatment median must sit before a delay is called real. */
    private static final double TIMING_K = 3.0;

    private final ScanSafety safety;
    private final int rounds;
    /** Decides, per round, whether the control goes first; random unless a test pins the order. */
    private final BooleanSupplier controlFirst;

    public DifferentialProbe(ScanSafety safety) {
        this(safety, DEFAULT_ROUNDS);
    }

    public DifferentialProbe(ScanSafety safety, int rounds) {
        this(safety, rounds, () -> ThreadLocalRandom.current().nextBoolean());
    }

    /** As above with the per-round order supplied by the caller ({@code true} = control first); for tests. */
    public DifferentialProbe(ScanSafety safety, int rounds, BooleanSupplier controlFirst) {
        this.safety = safety;
        this.rounds = Math.max(1, rounds);
        this.controlFirst = controlFirst;
    }

    /** One request/response observation. {@code body} is the decoded response text (empty if it could not be read). */
    public record Sample(String label, byte[] request, byte[] response, int status, int length, long timingMs,
                         String body) {
        public Sample {
            label = label == null ? "" : label;
            request = request == null ? new byte[0] : request.clone();
            response = response == null ? null : response.clone();
            body = body == null ? "" : body;
        }

        @Override
        public byte[] request() {
            return request.clone();
        }

        @Override
        public byte[] response() {
            return response == null ? null : response.clone();
        }

        Issue.Evidence toEvidence() {
            return new Issue.Evidence(label, request, response, timingMs);
        }

        /** Decoded response body bytes (headers excluded, so a changing Date header is not a difference). */
        private byte[] bodyBytes() {
            if (response == null) {
                return new byte[0];
            }
            try {
                return RawHttp.toView(response, true).bodyBytes();
            } catch (RuntimeException e) {
                return new byte[0];
            }
        }

        /** Length of the decoded response body. */
        public int bodyLength() {
            return bodyBytes().length;
        }

        /** SHA-256 (hex) of the decoded response body. */
        public String bodyHash() {
            try {
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bodyBytes()));
            } catch (NoSuchAlgorithmException e) {
                return new String(bodyBytes(), StandardCharsets.ISO_8859_1);   // SHA-256 is always present
            }
        }
    }

    /** What the probe hands an analyzer: the baseline, the per-round control/treatment samples and robust timing. */
    public record Context(Sample baseline, List<Sample> controls, List<Sample> treatments,
                          ProbeResult.Stats controlTiming, ProbeResult.Stats treatmentTiming) {
    }

    /**
     * An analyzer's decision: a verdict, the human-readable reasons for it and, optionally, the control and treatment
     * samples that carried the signal (attached as evidence; {@code null} lets the probe pick).
     */
    public record Decision(ProbeResult.Verdict verdict, List<String> reasons, Sample control, Sample treatment) {
        public static Decision of(ProbeResult.Verdict v, String... reasons) {
            return new Decision(v, List.of(reasons), null, null);
        }

        /** The same decision, naming the exchanges that prove it. */
        public Decision withProof(Sample control, Sample treatment) {
            return new Decision(verdict, reasons, control, treatment);
        }
    }

    /** A check's decision rule. Pure: it reads the samples and returns a verdict; it never sends traffic itself. */
    @FunctionalInterface
    public interface Analyzer {
        Decision analyze(Context ctx);
    }

    /** How to turn a candidate value into the wire bytes to send; {@code null} means "skip this request". */
    @FunctionalInterface
    public interface RequestBuilder {
        byte[] build();
    }

    /**
     * Runs the probe. {@code baseline} may be a sample already measured by the caller (reused to save a request); if
     * {@code null}, the probe measures one from {@code baselineReq}. {@code control} and {@code treatment} are called
     * once per round, so a check that needs a fresh random value each round can supply it.
     *
     * @throws ScanControl.BudgetExhaustedException  the request budget ran out (propagated so the scan can stop)
     * @throws CancellationException                 the job was cancelled (propagated)
     */
    public ProbeResult run(String host, Sample baseline, byte[] baselineReq, RequestBuilder control,
                           RequestBuilder treatment, Analyzer analyzer) {
        Sample base = baseline;
        if (base == null && baselineReq != null) {
            base = send(host, "baseline", baselineReq);
        }
        if (base == null) {
            return inconclusive("no baseline could be measured");
        }

        List<Sample> controls = new ArrayList<>();
        List<Sample> treatments = new ArrayList<>();
        int pairs = 0;
        for (int round = 0; round < rounds; round++) {
            byte[] treatmentReq = safeBuild(treatment);
            if (treatmentReq == null) {
                break;      // the mutation cannot be applied here; a control on its own proves nothing
            }
            byte[] controlReq = safeBuild(control);
            Sample c = null;
            Sample t = null;
            if (controlFirst.getAsBoolean()) {
                c = send(host, "control", controlReq);
                t = send(host, "mutation", treatmentReq);
            } else {
                t = send(host, "mutation", treatmentReq);
                c = send(host, "control", controlReq);
            }
            if (c != null) {
                controls.add(c);
            }
            if (t != null) {
                treatments.add(t);
            }
            if (c != null && t != null) {
                pairs++;
            }
            // Confirmation needs the signal in every round, so once the samples so far are inconclusive no later
            // round can confirm: stop and save the requests.
            if (round < rounds - 1 && !treatments.isEmpty()
                    && analyzer.analyze(context(base, controls, treatments)).verdict()
                    == ProbeResult.Verdict.INCONCLUSIVE) {
                break;
            }
        }

        if (treatments.isEmpty()) {
            return inconclusive("the mutation could not be applied to this insertion point");
        }

        Context ctx = context(base, controls, treatments);
        Decision decision = analyzer.analyze(ctx);
        ProbeResult.Verdict verdict = decision.verdict();
        List<String> reasons = new ArrayList<>(decision.reasons());
        int needed = Math.min(rounds, MIN_PAIRS);
        if (verdict == ProbeResult.Verdict.CONFIRMED && pairs < needed) {
            verdict = ProbeResult.Verdict.CANDIDATE;
            reasons.add("only " + pairs + " of " + rounds + " control/treatment rounds completed — not enough to "
                    + "confirm");
        }

        List<Issue.Evidence> evidence = new ArrayList<>();
        evidence.add(base.toEvidence());
        Sample controlProof = decision.control() != null ? decision.control()
                : controls.isEmpty() ? null : controls.get(0);
        if (controlProof != null) {
            evidence.add(controlProof.toEvidence());
        }
        Sample treatmentProof = decision.treatment() != null ? decision.treatment() : strongestTreatment(treatments);
        evidence.add(treatmentProof.toEvidence());

        return new ProbeResult(verdict, reasons, ctx.controlTiming(), ctx.treatmentTiming(), evidence);
    }

    private static Context context(Sample base, List<Sample> controls, List<Sample> treatments) {
        return new Context(base, List.copyOf(controls), List.copyOf(treatments), stats(timings(controls)),
                stats(timings(treatments)));
    }

    /** Convenience: measure the baseline inside the probe. */
    public ProbeResult run(String host, byte[] baselineReq, RequestBuilder control, RequestBuilder treatment,
                           Analyzer analyzer) {
        return run(host, null, baselineReq, control, treatment, analyzer);
    }

    /** Builds a reusable baseline sample from bytes already on the wire (response + measured timing). */
    public static Sample baselineSample(byte[] request, byte[] response, long timingMs) {
        return new Sample("baseline", request, response, RawHttp.responseStatus(response),
                response == null ? 0 : response.length, timingMs, decode(response));
    }

    // ---- built-in analyzers for the two checks being rebuilt on the framework ----

    /**
     * A reflected marker. CONFIRMED when the unique marker comes back in the treatment response but is absent from
     * the baseline and every control — i.e. the reflection tracks the input, it is not a constant string.
     */
    public static Analyzer reflection(String marker) {
        String needle = marker.toLowerCase(Locale.ROOT);
        return ctx -> {
            boolean inBaseline = ctx.baseline().body().toLowerCase(Locale.ROOT).contains(needle);
            boolean inControl = ctx.controls().stream()
                    .anyMatch(s -> s.body().toLowerCase(Locale.ROOT).contains(needle));
            List<Sample> hits = ctx.treatments().stream()
                    .filter(s -> s.body().toLowerCase(Locale.ROOT).contains(needle)).toList();
            if (hits.isEmpty()) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE, "the marker was not reflected");
            }
            if (inBaseline || inControl) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "the marker also appeared without the injection (static content, not a controllable reflection)");
            }
            if (hits.size() < ctx.treatments().size()) {
                return Decision.of(ProbeResult.Verdict.CANDIDATE, "the injected marker was reflected in "
                        + hits.size() + " of " + ctx.treatments().size() + " rounds — not repeatable enough to confirm")
                        .withProof(null, hits.get(0));
            }
            return Decision.of(ProbeResult.Verdict.CONFIRMED,
                    "the injected marker was reflected in the response and absent from the control")
                    .withProof(null, hits.get(0));
        };
    }

    /**
     * Whether two responses differ beyond tolerance: a different status, or a different body hash whose length also
     * moved by more than {@code lengthTolerance} (a fraction of {@code a}'s body length). A body that merely carries a
     * fresh token or timestamp has a new hash but nearly the same length, and is treated as the same response.
     */
    public static boolean differs(Sample a, Sample b, double lengthTolerance) {
        if (a.status() != b.status()) {
            return true;
        }
        if (a.bodyHash().equals(b.bodyHash())) {
            return false;
        }
        int base = a.bodyLength();
        return Math.abs(b.bodyLength() - base) > lengthTolerance * Math.max(base, 1);
    }

    /**
     * A generic response-shape signal: status, body length (with a tolerance) and body hash. CONFIRMED when every
     * treatment {@linkplain #differs differs} from the baseline while every control still matches it; INCONCLUSIVE
     * when the controls drift too (the page changes on its own, so a changed treatment proves nothing).
     */
    public static Analyzer responseDiff(double lengthTolerance) {
        return ctx -> {
            List<Sample> changed = ctx.treatments().stream()
                    .filter(s -> differs(ctx.baseline(), s, lengthTolerance)).toList();
            if (changed.isEmpty()) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "the mutation did not change the response status, length or body beyond tolerance");
            }
            if (ctx.controls().stream().anyMatch(s -> differs(ctx.baseline(), s, lengthTolerance))) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "the response also changes without the mutation (dynamic content), so the difference proves "
                                + "nothing");
            }
            Sample proof = changed.get(0);
            String what = String.format(Locale.ROOT, "status %d → %d, body %d → %d bytes", ctx.baseline().status(),
                    proof.status(), ctx.baseline().bodyLength(), proof.bodyLength());
            if (changed.size() < ctx.treatments().size()) {
                return Decision.of(ProbeResult.Verdict.CANDIDATE, "the response changed (" + what + ") in "
                        + changed.size() + " of " + ctx.treatments().size() + " rounds").withProof(null, proof);
            }
            return Decision.of(ProbeResult.Verdict.CONFIRMED,
                    "the response changed under the mutation (" + what + ") and stayed stable under the control")
                    .withProof(null, proof);
        };
    }

    /**
     * A time-based signal. CONFIRMED only when the treatment timings sit, as a group, clearly above the control:
     * the treatment median must exceed the control median by at least {@code thresholdMs} AND clear the control's
     * median + {@value #TIMING_K}·MAD. The second test is what rejects a WAF that delays everything (control and
     * treatment rise together) and load-induced jitter (a large MAD lifts the bar out of reach).
     */
    public static Analyzer timing(long thresholdMs) {
        return ctx -> {
            if (ctx.controls().isEmpty()) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "no control request completed, so there is nothing to compare the timing against");
            }
            double control = ctx.controlTiming().median();
            double treatment = ctx.treatmentTiming().median();
            double treatmentSpread = ctx.treatmentTiming().mad();
            double delta = treatment - control;
            double robustBar = ctx.controlTiming().upperBound(TIMING_K);
            // The effect must (1) clear the absolute threshold, (2) sit above the control's own noise band, and
            // (3) be consistent — the within-treatment spread must be smaller than the effect, or a single slow
            // outlier among flaky samples would masquerade as an injectable delay.
            boolean big = delta >= thresholdMs;
            boolean aboveNoise = treatment >= robustBar && treatment > control;
            // Relative stability: a real injectable delay lands near the same value every time, so its spread is a
            // small fraction of its median. A flaky target swings wildly (spread comparable to the median) even when
            // the median happens to clear the threshold — reject that. (An absolute MAD ≤ delta test cannot tell them
            // apart when the control is near zero, because then delta ≈ median and MAD ≈ median by construction.)
            boolean consistent = big && treatmentSpread <= 0.5 * treatment;
            // A delay caused by the injection shows in every treatment and in no control. A burst of load (or a WAF
            // hiccup) that happened to land on the treatments of some rounds fails one of the two.
            boolean slowControl = ctx.controls().stream().anyMatch(s -> s.timingMs() - control >= thresholdMs);
            boolean everyTreatment = ctx.treatments().stream().allMatch(s -> s.timingMs() - control >= thresholdMs);
            if (big && aboveNoise && consistent && slowControl) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE, String.format(Locale.ROOT,
                        "a control request was delayed as much as the treatment (median %.0fms vs %.0fms) — load or "
                                + "a WAF, not an injectable delay", treatment, control));
            }
            if (big && aboveNoise && consistent && !everyTreatment) {
                return Decision.of(ProbeResult.Verdict.CANDIDATE, String.format(Locale.ROOT,
                        "treatment median %.0fms exceeds control median %.0fms, but not every round reproduced the "
                                + "delay", treatment, control));
            }
            if (big && aboveNoise && consistent) {
                return Decision.of(ProbeResult.Verdict.CONFIRMED, String.format(Locale.ROOT,
                        "treatment median %.0fms exceeds control median %.0fms by %.0fms, clears the robust bar %.0fms "
                                + "and is stable (spread %.0fms)", treatment, control, delta, robustBar, treatmentSpread));
            }
            if (big && !consistent) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE, String.format(Locale.ROOT,
                        "treatment timings were erratic (median %.0fms, spread %.0fms ≥ effect %.0fms) — flaky, not a "
                                + "reliable delay", treatment, treatmentSpread, delta));
            }
            if (big) {
                return Decision.of(ProbeResult.Verdict.INCONCLUSIVE, String.format(Locale.ROOT,
                        "treatment was slower (%.0fms vs %.0fms) but within the control's own variance — likely a WAF "
                                + "delay or background load, not an injectable delay", treatment, control));
            }
            return Decision.of(ProbeResult.Verdict.INCONCLUSIVE, String.format(Locale.ROOT,
                    "no consistent delay (treatment %.0fms vs control %.0fms)", treatment, control));
        };
    }

    // ---- mechanics ----

    private Sample send(String host, String label, byte[] request) {
        if (request == null) {
            return null;
        }
        try {
            ScanSafety.Timed t = safety.send(host, () -> upstreamSend(request));
            byte[] resp = t.response();
            return new Sample(label, request, resp, RawHttp.responseStatus(resp),
                    resp == null ? 0 : resp.length, t.millis(), decode(resp));
        } catch (CancellationException stop) {
            throw stop;   // budget exhausted or cancelled (BudgetExhaustedException is a CancellationException)
        } catch (RuntimeException e) {
            return null;  // a single failed exchange does not sink the probe
        }
    }

    /** Set by {@link #withSender}; the probe does not know how to reach the network on its own. */
    private Sender sender;

    /** The thing that actually puts bytes on the wire for a given target; injected by the caller via {@link #withSender}. */
    @FunctionalInterface
    public interface Sender {
        CompletableFuture<byte[]> send(byte[] requestWire);
    }

    public DifferentialProbe withSender(Sender sender) {
        this.sender = sender;
        return this;
    }

    private CompletableFuture<byte[]> upstreamSend(byte[] request) {
        if (sender == null) {
            throw new IllegalStateException("DifferentialProbe has no sender; call withSender(...) first");
        }
        return sender.send(request);
    }

    private static byte[] safeBuild(RequestBuilder b) {
        try {
            return b == null ? null : b.build();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Sample strongestTreatment(List<Sample> treatments) {
        Sample best = treatments.get(0);
        for (Sample s : treatments) {
            if (s.timingMs() > best.timingMs()) {
                best = s;
            }
        }
        return best;
    }

    private static List<Long> timings(List<Sample> samples) {
        List<Long> out = new ArrayList<>(samples.size());
        for (Sample s : samples) {
            out.add(s.timingMs());
        }
        return out;
    }

    /** Median and median absolute deviation of a sample set (robust to the odd slow request). */
    static ProbeResult.Stats stats(List<Long> values) {
        if (values.isEmpty()) {
            return ProbeResult.Stats.EMPTY;
        }
        double median = median(values);
        List<Long> deviations = new ArrayList<>(values.size());
        for (long v : values) {
            deviations.add((long) Math.abs(v - median));
        }
        double mad = median(deviations);
        return new ProbeResult.Stats(median, mad, values.size());
    }

    private static double median(List<Long> values) {
        List<Long> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        int n = sorted.size();
        if (n % 2 == 1) {
            return sorted.get(n / 2);
        }
        return (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2.0;
    }

    private static String decode(byte[] response) {
        if (response == null) {
            return "";
        }
        try {
            return RawHttp.toView(response, true).text();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static ProbeResult inconclusive(String reason) {
        return new ProbeResult(ProbeResult.Verdict.INCONCLUSIVE, List.of(reason),
                ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY, List.of());
    }
}
