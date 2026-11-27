package com.harpoon.core.scan;

import com.harpoon.core.Issue;

import java.util.List;

/**
 * The outcome of a {@link DifferentialProbe}: a verdict, the reasons behind it, the robust timing statistics it
 * computed and the raw baseline / control / treatment exchanges it collected (so they can be shown as evidence).
 *
 * <p>The verdict is deliberately cautious, because a single active observation is false-positive prone (a WAF that
 * delays every request, background load that skews timing, a value that is always reflected regardless of input):
 * <ul>
 *   <li>{@link Verdict#CONFIRMED}: the treatment changed the response in a way the control did not, repeatably.</li>
 *   <li>{@link Verdict#CANDIDATE}: a weaker or single-round signal worth a human look, not strong enough to confirm.</li>
 *   <li>{@link Verdict#INCONCLUSIVE}: no reliable difference (or the signal was equally present in the control, which
 *       is exactly how a WAF delay or a static reflection looks).</li>
 * </ul>
 */
public record ProbeResult(Verdict verdict, List<String> reasons, Stats controlTiming, Stats treatmentTiming,
                          List<Issue.Evidence> evidence) {

    public enum Verdict { CONFIRMED, CANDIDATE, INCONCLUSIVE }

    /** Robust location/spread of a set of timing samples: median and median absolute deviation (MAD). */
    public record Stats(double median, double mad, int samples) {
        public static final Stats EMPTY = new Stats(0, 0, 0);

        /** Median + {@code k}·MAD — a robust upper bound used to tell a real delay from jitter. */
        public double upperBound(double k) {
            return median + k * mad;
        }
    }

    public ProbeResult {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
        if (controlTiming == null) controlTiming = Stats.EMPTY;
        if (treatmentTiming == null) treatmentTiming = Stats.EMPTY;
    }

    public boolean confirmed() {
        return verdict == Verdict.CONFIRMED;
    }

    public boolean worthReporting() {
        return verdict == Verdict.CONFIRMED || verdict == Verdict.CANDIDATE;
    }
}
