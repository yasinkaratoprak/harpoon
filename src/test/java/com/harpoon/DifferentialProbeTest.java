package com.harpoon;

import com.harpoon.core.scan.DifferentialProbe;
import com.harpoon.core.scan.ProbeResult;
import com.harpoon.core.scan.ScanControl;
import com.harpoon.core.scan.ScanSafety;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The differential framework in isolation: the verdict rules are driven with hand-built samples (so timing cases are
 * deterministic, never dependent on a real clock), and the mechanics + request budget are driven with a fake sender.
 */
class DifferentialProbeTest {

    // ---- timing verdicts (analyzer, deterministic) ----

    @Test
    void consistentDelayAboveControlIsConfirmed() {
        // control ~10ms, treatment ~120ms, stable: a real injectable delay.
        ProbeResult.Stats control = new ProbeResult.Stats(10, 0, 2);
        ProbeResult.Stats treatment = new ProbeResult.Stats(120, 0, 2);
        DifferentialProbe.Decision d = DifferentialProbe.timing(50).analyze(
                ctx(sample(10), List.of(sample(10), sample(10)), List.of(sample(120), sample(120)), control, treatment));
        assertEquals(ProbeResult.Verdict.CONFIRMED, d.verdict(), d.reasons().toString());
    }

    @Test
    void wafThatDelaysEveryRequestIsInconclusive() {
        // Both control and treatment are slow by the same amount: a WAF/framework delay, not an injectable one.
        ProbeResult.Stats control = new ProbeResult.Stats(120, 1, 2);
        ProbeResult.Stats treatment = new ProbeResult.Stats(125, 1, 2);
        DifferentialProbe.Decision d = DifferentialProbe.timing(50).analyze(
                ctx(sample(120), List.of(sample(120), sample(120)), List.of(sample(125), sample(125)), control, treatment));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, d.verdict(), d.reasons().toString());
    }

    @Test
    void flakyTreatmentTimingIsInconclusive() {
        // treatment swings 10/60/500ms — median clears the threshold but the spread is huge: flaky, not a delay.
        ProbeResult.Stats control = new ProbeResult.Stats(10, 0, 3);
        ProbeResult.Stats treatment = new ProbeResult.Stats(60, 50, 3);
        DifferentialProbe.Decision d = DifferentialProbe.timing(50).analyze(
                ctx(sample(10), List.of(sample(10), sample(10), sample(10)),
                        List.of(sample(10), sample(60), sample(500)), control, treatment));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, d.verdict(), d.reasons().toString());
    }

    // ---- reflection verdicts (analyzer, deterministic) ----

    @Test
    void markerReflectedOnlyUnderTreatmentIsConfirmed() {
        DifferentialProbe.Decision d = DifferentialProbe.reflection("mk777").analyze(
                ctx(body("welcome home"), List.of(body("control ctl999")), List.of(body("echo: mk777 here")),
                        ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.CONFIRMED, d.verdict());
    }

    @Test
    void markerAlsoPresentWithoutInjectionIsInconclusive() {
        // The "marker" is part of the page regardless of input: a static string, not a controllable reflection.
        DifferentialProbe.Decision d = DifferentialProbe.reflection("mk777").analyze(
                ctx(body("mk777 is always here"), List.of(body("mk777 is always here")),
                        List.of(body("mk777 is always here")), ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, d.verdict());
    }

    // ---- mechanics + evidence (fake sender) ----

    @Test
    void runReflectionThroughFakeSenderConfirmsAndCollectsThreeEvidenceSnapshots() {
        AtomicInteger calls = new AtomicInteger();
        DifferentialProbe.Sender echo = wire -> {
            calls.incrementAndGet();
            return CompletableFuture.completedFuture(resp(new String(wire, StandardCharsets.ISO_8859_1)));
        };
        ScanSafety safety = ScanSafety.of(ScanControl.politeDelay(0), 50);
        DifferentialProbe probe = new DifferentialProbe(safety, 2).withSender(echo);

        DifferentialProbe.Sample baseline = DifferentialProbe.baselineSample(req("base"), resp("base"), 3);
        ProbeResult r = probe.run("h", baseline, null, () -> req("ctl999"), () -> req("mk777"),
                DifferentialProbe.reflection("mk777"));

        assertEquals(ProbeResult.Verdict.CONFIRMED, r.verdict(), r.reasons().toString());
        assertEquals(4, calls.get(), "2 rounds × (control + treatment); the baseline is reused, not re-sent");
        assertEquals(3, r.evidence().size(), "baseline + one control + the strongest treatment");
        assertEquals("baseline", r.evidence().get(0).label());
        assertTrue(r.evidence().stream().anyMatch(e -> e.label().equals("mutation")));
    }

    @Test
    void requestBudgetStopsTheProbeAtTheCap() {
        AtomicInteger calls = new AtomicInteger();
        DifferentialProbe.Sender echo = wire -> {
            calls.incrementAndGet();
            return CompletableFuture.completedFuture(resp(new String(wire, StandardCharsets.ISO_8859_1)));
        };
        ScanSafety safety = ScanSafety.of(ScanControl.politeDelay(0), 3);
        DifferentialProbe probe = new DifferentialProbe(safety, 5).withSender(echo);
        DifferentialProbe.Sample baseline = DifferentialProbe.baselineSample(req("b"), resp("b"), 1);

        // The marker keeps reflecting, so the probe wants all 5 rounds (10 requests); the gate stops it at 3.
        assertThrows(ScanControl.BudgetExhaustedException.class, () -> probe.run("h", baseline, null,
                () -> req("ctl999"), () -> req("mk777"), DifferentialProbe.reflection("mk777")));
        assertEquals(3, calls.get(), "the network is hit at most the budgeted number of times");
        assertEquals(3, safety.count(), "a refused request is not counted as sent");
        assertFalse(safety.hasBudget());
    }

    @Test
    void defaultIsThreeRoundsAndTheOrderWithinARoundIsShuffled() {
        assertEquals(3, DifferentialProbe.DEFAULT_ROUNDS);
        boolean controlLed = false;
        boolean treatmentLed = false;
        for (int i = 0; i < 40; i++) {
            List<String> order = new java.util.concurrent.CopyOnWriteArrayList<>();
            DifferentialProbe.Sender echo = wire -> {
                String text = new String(wire, StandardCharsets.ISO_8859_1);
                order.add(text.contains("mk777") ? "T" : "C");
                return CompletableFuture.completedFuture(resp(text));
            };
            ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50)).withSender(echo)
                    .run("h", DifferentialProbe.baselineSample(req("base"), resp("base"), 1), null,
                            () -> req("ctl999"), () -> req("mk777"), DifferentialProbe.reflection("mk777"));
            assertEquals(ProbeResult.Verdict.CONFIRMED, r.verdict());
            assertEquals(6, order.size(), "3 rounds × (control + treatment): " + order);
            for (int round = 0; round < 3; round++) {
                assertFalse(order.get(2 * round).equals(order.get(2 * round + 1)), "one of each per round: " + order);
                controlLed |= order.get(2 * round).equals("C");
                treatmentLed |= order.get(2 * round).equals("T");
            }
        }
        assertTrue(controlLed && treatmentLed, "the control/treatment order must vary between rounds");
    }

    @Test
    void probeStopsAfterTheFirstRoundWhenThereIsNoSignal() {
        AtomicInteger calls = new AtomicInteger();
        DifferentialProbe.Sender quiet = wire -> {
            calls.incrementAndGet();
            return CompletableFuture.completedFuture(resp("nothing to see"));
        };
        ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50)).withSender(quiet)
                .run("h", DifferentialProbe.baselineSample(req("base"), resp("nothing to see"), 1), null,
                        () -> req("ctl999"), () -> req("mk777"), DifferentialProbe.reflection("mk777"));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, r.verdict());
        assertEquals(2, calls.get(), "no signal in round one: later rounds cannot confirm, so they are not sent");
    }

    @Test
    void loadBurstThatHitsOnlySomeTreatmentsIsNotConfirmed() {
        // Requests 2 and 3 are slow whatever they carry (a burst of load). With the order C,T / T,C / C,T both slow
        // requests are treatments, so the treatment median is high and its spread zero — but round three is fast.
        AtomicInteger calls = new AtomicInteger();
        DifferentialProbe.Sender bursty = wire -> {
            int n = calls.incrementAndGet();
            if (n == 2 || n == 3) {
                pause(150);
            }
            return CompletableFuture.completedFuture(resp("constant response"));
        };
        boolean[] order = {true, false, true};
        AtomicInteger round = new AtomicInteger();
        ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50), 3,
                () -> order[round.getAndIncrement()]).withSender(bursty)
                .run("h", DifferentialProbe.baselineSample(req("base"), resp("constant response"), 1), null,
                        () -> req("ctl"), () -> req("treat"), DifferentialProbe.timing(50));
        assertEquals(6, calls.get());
        assertFalse(r.confirmed(), "a delay that not every treatment reproduced must not confirm: " + r.reasons());
    }

    @Test
    void failedRoundsCannotBecomeAConfirmedSingleSampleFinding() {
        // Every control fails and one treatment fails; the single surviving treatment is slow.
        AtomicInteger treatments = new AtomicInteger();
        DifferentialProbe.Sender flaky = wire -> {
            boolean control = new String(wire, StandardCharsets.ISO_8859_1).contains("ctl");
            if (control || treatments.incrementAndGet() == 1) {
                return CompletableFuture.failedFuture(new RuntimeException("simulated network failure"));
            }
            pause(150);
            return CompletableFuture.completedFuture(resp("base"));
        };
        ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50)).withSender(flaky)
                .run("h", DifferentialProbe.baselineSample(req("base"), resp("base"), 1), null,
                        () -> req("ctl"), () -> req("treat"), DifferentialProbe.timing(50));
        assertFalse(r.confirmed(), "no completed control/treatment pair: " + r.reasons());
    }

    @Test
    void confirmedVerdictNeedsTwoCompletedPairs() {
        // The marker reflects every time, but only the first control ever answers: one full pair is not enough.
        AtomicInteger controls = new AtomicInteger();
        DifferentialProbe.Sender sender = wire -> {
            String text = new String(wire, StandardCharsets.ISO_8859_1);
            if (text.contains("ctl999") && controls.incrementAndGet() > 1) {
                return CompletableFuture.failedFuture(new RuntimeException("simulated network failure"));
            }
            return CompletableFuture.completedFuture(resp(text));
        };
        ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50)).withSender(sender)
                .run("h", DifferentialProbe.baselineSample(req("base"), resp("base"), 1), null,
                        () -> req("ctl999"), () -> req("mk777"), DifferentialProbe.reflection("mk777"));
        assertEquals(ProbeResult.Verdict.CANDIDATE, r.verdict(), r.reasons().toString());
    }

    @Test
    void evidenceCarriesTheExchangeThatShowedTheSignal() {
        // Treatment one reflects the marker; the later ones are slower and do not. The proof must be the reflection.
        AtomicInteger treatments = new AtomicInteger();
        DifferentialProbe.Sender sender = wire -> {
            if (new String(wire, StandardCharsets.ISO_8859_1).contains("ctl999")) {
                return CompletableFuture.completedFuture(resp("base"));
            }
            if (treatments.incrementAndGet() == 1) {
                return CompletableFuture.completedFuture(resp("echo mk777"));
            }
            pause(60);
            return CompletableFuture.completedFuture(resp("no reflection"));
        };
        ProbeResult r = new DifferentialProbe(ScanSafety.of(ScanControl.politeDelay(0), 50)).withSender(sender)
                .run("h", DifferentialProbe.baselineSample(req("base"), resp("base"), 1), null,
                        () -> req("ctl999"), () -> req("mk777"), DifferentialProbe.reflection("mk777"));
        assertEquals(ProbeResult.Verdict.CANDIDATE, r.verdict(), "reflected in one of three rounds: " + r.reasons());
        String proof = new String(r.evidence().stream().filter(e -> e.label().equals("mutation")).findFirst()
                .orElseThrow().response(), StandardCharsets.ISO_8859_1);
        assertTrue(proof.contains("mk777"), "the attached mutation must be the one that reflected: " + proof);
    }

    // ---- status / length / body-hash comparison ----

    @Test
    void responseDiffConfirmsAChangeTheControlDoesNotShow() {
        DifferentialProbe.Decision d = DifferentialProbe.responseDiff(0.5).analyze(
                ctx(page(200, "hello"), List.of(page(200, "hello"), page(200, "hello")),
                        List.of(page(200, "x".repeat(400)), page(200, "x".repeat(400))),
                        ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.CONFIRMED, d.verdict(), d.reasons().toString());
        DifferentialProbe.Decision status = DifferentialProbe.responseDiff(0.5).analyze(
                ctx(page(200, "hello"), List.of(page(200, "hello")), List.of(page(500, "hello")),
                        ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.CONFIRMED, status.verdict(), "a status change is a difference");
    }

    @Test
    void responseDiffIgnoresChangesWithinToleranceAndDynamicPages() {
        // Same length, different bytes (a fresh token): a new hash but inside the length tolerance.
        DifferentialProbe.Decision token = DifferentialProbe.responseDiff(0.5).analyze(
                ctx(page(200, "token=aaaa"), List.of(page(200, "token=bbbb")), List.of(page(200, "token=cccc")),
                        ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, token.verdict(), token.reasons().toString());
        // The control changes as much as the treatment: the page is dynamic, the mutation proved nothing.
        DifferentialProbe.Decision dynamic = DifferentialProbe.responseDiff(0.5).analyze(
                ctx(page(200, "hello"), List.of(page(200, "y".repeat(300))), List.of(page(200, "x".repeat(400))),
                        ProbeResult.Stats.EMPTY, ProbeResult.Stats.EMPTY));
        assertEquals(ProbeResult.Verdict.INCONCLUSIVE, dynamic.verdict(), dynamic.reasons().toString());
    }

    @Test
    void scanSafetyCountsAndCapsDirectly() {
        ScanSafety safety = ScanSafety.of(ScanControl.politeDelay(0), 2);
        safety.send("h", () -> CompletableFuture.completedFuture(resp("1")));
        safety.send("h", () -> CompletableFuture.completedFuture(resp("2")));
        assertEquals(2, safety.count());
        assertThrows(ScanControl.BudgetExhaustedException.class,
                () -> safety.send("h", () -> CompletableFuture.completedFuture(resp("3"))));
        assertEquals(2, safety.count(), "a refused request does not inflate the sent count");
    }

    // ---- helpers ----

    private static DifferentialProbe.Context ctx(DifferentialProbe.Sample baseline, List<DifferentialProbe.Sample> c,
                                                 List<DifferentialProbe.Sample> t, ProbeResult.Stats cs,
                                                 ProbeResult.Stats ts) {
        return new DifferentialProbe.Context(baseline, c, t, cs, ts);
    }

    private static DifferentialProbe.Sample sample(long timingMs) {
        return new DifferentialProbe.Sample("s", new byte[0], null, 200, 0, timingMs, "");
    }

    private static DifferentialProbe.Sample body(String body) {
        return new DifferentialProbe.Sample("s", new byte[0], null, 200, body.length(), 1, body);
    }

    private static DifferentialProbe.Sample page(int status, String body) {
        byte[] wire = ("HTTP/1.1 " + status + " X\r\nContent-Length: " + body.length() + "\r\n\r\n" + body)
                .getBytes(StandardCharsets.ISO_8859_1);
        return new DifferentialProbe.Sample("s", new byte[0], wire, status, wire.length, 1, body);
    }

    private static void pause(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static byte[] req(String value) {
        return ("GET /?q=" + value + " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] resp(String body) {
        return ("HTTP/1.1 200 OK\r\nContent-Length: " + body.getBytes(StandardCharsets.UTF_8).length
                + "\r\nConnection: close\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1);
    }
}
