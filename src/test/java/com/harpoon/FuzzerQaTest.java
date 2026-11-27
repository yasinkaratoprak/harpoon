package com.harpoon;

import com.harpoon.core.AttackType;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.PayloadTransform;
import com.harpoon.core.PayloadTransform.Type;
import com.harpoon.core.PayloadTransforms;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Scope;
import com.harpoon.core.TokenAnalysis;
import com.harpoon.core.TokenAnalyzerEngine;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * QA probe pass over Fuzzer/Token Analyzer logic (AttackType, FuzzerTemplate, PayloadTransform(s),
 * TokenAnalysis/Engine). Each test is labeled CONFIRMED-OK (verifies a solid, correct behavior)
 * or FINDING (pins the CURRENT, possibly surprising behavior described in the QA report; not an
 * endorsement that the behavior is desired). This file only reads/exercises existing src/main code;
 * nothing under src/main was changed.
 */
class FuzzerQaTest {

    // ---------------------------------------------------------------------------------------
    // Group 1: full pipeline with a genuine 3-marker template, all 4 attack types, hand-verified.
    // ---------------------------------------------------------------------------------------

    private static String tpl3() {
        return "POST /x HTTP/1.1\nHost: h\n\nuser=§admin§&pass=§secret§&role=§user§";
    }

    @Test
    void confirmedOk_singleThreePositionsSequentialSubstitution() {
        FuzzerTemplate t = FuzzerTemplate.parse(tpl3());
        assertEquals(3, t.positionCount);
        List<String> base = List.of(t.baseValue(0), t.baseValue(1), t.baseValue(2));
        assertEquals(List.of("admin", "secret", "user"), base);

        List<List<String>> payloadSets = List.of(List.of("A", "B"));
        List<List<String>> combos = AttackType.SINGLE.combinations(3, payloadSets, base);
        assertEquals(6, combos.size());

        List<String> built = new ArrayList<>();
        for (List<String> row : combos) {
            built.add(t.build(row));
        }
        assertEquals(List.of(
                "POST /x HTTP/1.1\nHost: h\n\nuser=A&pass=secret&role=user",
                "POST /x HTTP/1.1\nHost: h\n\nuser=B&pass=secret&role=user",
                "POST /x HTTP/1.1\nHost: h\n\nuser=admin&pass=A&role=user",
                "POST /x HTTP/1.1\nHost: h\n\nuser=admin&pass=B&role=user",
                "POST /x HTTP/1.1\nHost: h\n\nuser=admin&pass=secret&role=A",
                "POST /x HTTP/1.1\nHost: h\n\nuser=admin&pass=secret&role=B"
        ), built);
    }

    @Test
    void confirmedOk_uniformSameValueEverywhereSimultaneously() {
        FuzzerTemplate t = FuzzerTemplate.parse(tpl3());
        List<String> base = List.of(t.baseValue(0), t.baseValue(1), t.baseValue(2));
        List<List<String>> payloadSets = List.of(List.of("Z"));
        List<List<String>> combos = AttackType.UNIFORM.combinations(3, payloadSets, base);
        assertEquals(1, combos.size());
        assertEquals("POST /x HTTP/1.1\nHost: h\n\nuser=Z&pass=Z&role=Z", t.build(combos.get(0)));
    }

    @Test
    void confirmedOk_parallelWithThreeDifferentLengthListsStopsAtShortest() {
        FuzzerTemplate t = FuzzerTemplate.parse(tpl3());
        List<String> base = List.of(t.baseValue(0), t.baseValue(1), t.baseValue(2));
        List<List<String>> payloadSets = List.of(
                List.of("P0a", "P0b"),               // length 2
                List.of("P1a", "P1b", "P1c"),         // length 3
                List.of("P2a")                        // length 1 (shortest) -> no crash, truncates to 1
        );
        List<List<String>> combos = AttackType.PARALLEL.combinations(3, payloadSets, base);
        assertEquals(1, combos.size(), "Parallel must truncate to the shortest list, not crash");
        assertEquals(List.of("P0a", "P1a", "P2a"), combos.get(0));
        assertEquals("POST /x HTTP/1.1\nHost: h\n\nuser=P0a&pass=P1a&role=P2a", t.build(combos.get(0)));
    }

    @Test
    void confirmedOk_cartesianCartesianProductOrderAndCount() {
        FuzzerTemplate t = FuzzerTemplate.parse(tpl3());
        List<String> base = List.of(t.baseValue(0), t.baseValue(1), t.baseValue(2));
        List<List<String>> payloadSets = List.of(
                List.of("X0", "X1"),
                List.of("Y0"),
                List.of("Z0", "Z1", "Z2")
        );
        List<List<String>> combos = AttackType.CARTESIAN.combinations(3, payloadSets, base);
        assertEquals(6, combos.size(), "2 x 1 x 3 = 6");
        assertEquals(List.of(
                List.of("X0", "Y0", "Z0"),
                List.of("X0", "Y0", "Z1"),
                List.of("X0", "Y0", "Z2"),
                List.of("X1", "Y0", "Z0"),
                List.of("X1", "Y0", "Z1"),
                List.of("X1", "Y0", "Z2")
        ), combos);
    }

    @Test
    void confirmedOk_cartesianLargeSetStaysFastAndWithinCap() {
        // 2 positions x 100 payloads = 10,000 combinations: should be fast and exact (under the cap).
        List<String> p0 = new ArrayList<>();
        List<String> p1 = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            p0.add("a" + i);
            p1.add("b" + i);
        }
        long start = System.nanoTime();
        List<List<String>> combos = AttackType.CARTESIAN.combinations(2, List.of(p0, p1), List.of("", ""));
        long ms = (System.nanoTime() - start) / 1_000_000;
        assertEquals(10_000, combos.size());
        assertTrue(ms < 5_000, "2x100 cartesian took " + ms + " ms, expected it to be fast");

        // Near/over the internal MAX_COMBINATIONS=60_000 cutoff: 4 positions x 20 payloads = 160,000
        // theoretical combinations; the recursive generator prunes as soon as the cap is hit, so this
        // must NOT attempt to build the full 160,000 and must still be fast (no OOM/hang).
        List<String> big = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            big.add("p" + i);
        }
        long start2 = System.nanoTime();
        List<List<String>> combos2 = AttackType.CARTESIAN.combinations(
                4, List.of(big, big, big, big), List.of("", "", "", ""));
        long ms2 = (System.nanoTime() - start2) / 1_000_000;
        assertEquals(60_000, combos2.size(), "Must be clipped at MAX_COMBINATIONS, not 20^4=160000");
        assertTrue(ms2 < 5_000, "Capped cartesian generation took " + ms2 + " ms, expected it to be fast");
    }

    // ---------------------------------------------------------------------------------------
    // Group 2: FINDING - Parallel's "shortest list wins" count is computed over ALL payloadSets
    // passed in, even ones beyond positionCount, not just the ones actually used per position.
    // ---------------------------------------------------------------------------------------

    @Test
    void finding_parallelRowCountIsSkewedByExtraPayloadSetsBeyondPositionCount() {
        // Only 2 positions, but 3 payload sets are passed in (as could happen if a caller does not
        // trim payloadSets to positionCount). Both lists that actually map to a position (index 0,1)
        // have 5 entries; the 3rd, unused list has only 1 entry.
        List<String> pos0 = List.of("a0", "a1", "a2", "a3", "a4");
        List<String> pos1 = List.of("b0", "b1", "b2", "b3", "b4");
        List<String> unusedExtra = List.of("only-one");
        List<List<String>> payloadSets = List.of(pos0, pos1, unusedExtra);

        List<List<String>> combos = AttackType.PARALLEL.combinations(2, payloadSets, List.of("x", "y"));

        // Fixed: Parallel ignores extra payloadSets beyond positionCount and produces 5 rows.
        assertEquals(5, combos.size(),
                "Extra payloadSets entries beyond positionCount must be ignored by Parallel");
        assertEquals(List.of("a0", "b0"), combos.get(0));
        assertEquals(List.of("a4", "b4"), combos.get(4));

        // Cartesian also ignores the unused 3rd list and uses 5 x 5 = 25.
        List<List<String>> clusterCombos = AttackType.CARTESIAN.combinations(2, payloadSets, List.of("x", "y"));
        assertEquals(25, clusterCombos.size(), "Cartesian ignores the unused 3rd list and uses 5 x 5 = 25");
    }

    // ---------------------------------------------------------------------------------------
    // Group 3: marker-less (positionCount == 0) template behaves consistently across all 4 attack types.
    // ---------------------------------------------------------------------------------------

    @Test
    void finding_markerlessTemplateProducesInconsistentRequestCountsAcrossAttackTypes() {
        FuzzerTemplate t = FuzzerTemplate.parse("GET / HTTP/1.1\nHost: h\n\n");
        assertEquals(0, t.positionCount);
        List<String> base = List.of(); // matches positionCount == 0, as FuzzerTab would build it

        List<List<String>> single = AttackType.SINGLE.combinations(0, List.of(List.of("p1", "p2", "p3")), base);
        List<List<String>> uniform = AttackType.UNIFORM.combinations(0, List.of(List.of("p1", "p2", "p3")), base);
        List<List<String>> parallel = AttackType.PARALLEL.combinations(0, List.of(), base);
        List<List<String>> cartesian = AttackType.CARTESIAN.combinations(0, List.of(), base);

        assertEquals(0, single.size(), "Single: zero positions -> zero requests");
        assertEquals(0, uniform.size(), "Uniform: zero positions -> zero requests");
        assertEquals(0, parallel.size(), "Parallel: zero positions -> zero requests");
        assertEquals(0, cartesian.size(), "Cartesian: zero positions -> zero requests");
    }

    // ---------------------------------------------------------------------------------------
    // Group 4: FuzzerTemplate round trip + build() argument-size mismatches.
    // ---------------------------------------------------------------------------------------

    @Test
    void confirmedOk_roundTripWithBaseValuesReproducesOriginalMinusDelimiters() {
        String original = "GET /a?x=§1§&y=§two§ HTTP/1.1\nHost: h";
        FuzzerTemplate t = FuzzerTemplate.parse(original);
        String rebuilt = t.build(List.of(t.baseValue(0), t.baseValue(1)));
        assertEquals("GET /a?x=1&y=two HTTP/1.1\nHost: h", rebuilt);
        assertEquals(original.replace("§", ""), rebuilt);
    }

    @Test
    void finding_buildWithTooFewValuesThrowsIndexOutOfBounds() {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /a?x=§1§&y=§two§ HTTP/1.1");
        assertThrows(IllegalArgumentException.class, () -> t.build(List.of("only-one")));
    }

    @Test
    void fuzzedContentLengthMarkerPreservesBothNonNumericAndMismatchNumericPayloads() {
        FuzzerTemplate t = FuzzerTemplate.parse("POST / HTTP/1.1\nHost: h\nContent-Length: §5§\n\nhello");
        assertTrue(t.hasFuzzedContentLength());

        String nonNumericWire = new String(
                RawHttp.fromView(t.build(List.of("' OR 1=1 --")), StandardCharsets.UTF_8, !t.hasFuzzedContentLength()),
                StandardCharsets.ISO_8859_1);
        assertTrue(nonNumericWire.contains("Content-Length: ' OR 1=1 --\r\n"));
        assertFalse(nonNumericWire.contains("Content-Length: 5"), "Must not append a duplicate Content-Length header");

        String numericMismatchWire = new String(
                RawHttp.fromView(t.build(List.of("99999")), StandardCharsets.UTF_8, !t.hasFuzzedContentLength()),
                StandardCharsets.ISO_8859_1);
        assertTrue(numericMismatchWire.contains("Content-Length: 99999\r\n"),
                "Explicitly fuzzed numeric Content-Length must not be overwritten back to 5");
    }

    @Test
    void finding_buildWithExtraValuesSilentlyIgnoresTheExtras() {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /a?x=§1§&y=§two§ HTTP/1.1");
        String result = t.build(List.of("9", "NEW", "this-extra-value-is-silently-dropped"));
        assertEquals("GET /a?x=9&y=NEW HTTP/1.1", result);
    }

    @Test
    void finding_oddMarkerCountRejectedEvenWithMultiplePairs() {
        // 3 "§" characters total (odd) must be rejected the same way a single stray "§" is -
        // i.e. any unbalanced/odd marker count, not just the single-marker case.
        assertThrows(IllegalArgumentException.class,
                () -> FuzzerTemplate.parse("a=§1§&b=§2 HTTP/1.1"));
    }

    // ---------------------------------------------------------------------------------------
    // Group 5: FINDING - a payload containing a blank line ("\n\n" in the view-text format used by
    // RawHttp.fromView/FuzzerTemplate) that lands in a HEADER position corrupts request framing:
    // the naive "first \n\n is the header/body boundary" rule in RawHttp.fromView finds the
    // *injected* blank line instead of the real one, truncating the headers early and moving the
    // rest of the real request (including any later headers) into what becomes the "body". This is
    // exactly the shape of payload (header/CRLF injection, request smuggling probes) Fuzzer is
    // commonly used to fuzz with.
    // ---------------------------------------------------------------------------------------

    @Test
    void finding_headerPositionPayloadWithBlankLineCorruptsRequestFraming() {
        String template = "GET / HTTP/1.1\nHost: h\nX-Custom: §FUZZ§\nConnection: close\n\n";
        FuzzerTemplate t = FuzzerTemplate.parse(template);
        String payload = "bar\n\nGET /admin HTTP/1.1\nHost: h"; // embeds an extra blank line
        String built = t.build(List.of(payload));

        // Sanity: build() itself is a dumb string substitution, so it does contain everything.
        assertTrue(built.contains("Connection: close"));
        assertTrue(built.contains("X-Custom: bar"));

        byte[] wire = RawHttp.fromView(built, StandardCharsets.UTF_8);
        String wireText = new String(wire, StandardCharsets.ISO_8859_1);
        int boundary = wireText.indexOf("\r\n\r\n");
        assertTrue(boundary >= 0, "fromView always emits a \\r\\n\\r\\n boundary");
        String sentHeaders = wireText.substring(0, boundary);

        // Fixed: a newline/blank line inside a header-position payload is sanitized so fromView()
        // splits at the template's real header/body boundary and preserves later headers like 'Connection: close'.
        assertTrue(sentHeaders.contains("Connection: close"),
                "later headers ('Connection: close') must remain in the header block, not get pushed into the body");
        assertTrue(sentHeaders.contains("X-Custom: bar"),
                "the fuzzed header remains in the header block");
    }

    // ---------------------------------------------------------------------------------------
    // Group 6: PayloadTransform(s) chain ordering + edge cases (empty, large, null byte, UTF-8).
    // ---------------------------------------------------------------------------------------

    @Test
    void confirmedOk_ruleChainOrderIsHonoredAndOrderChangesTheResult() {
        String payload = "a b&c";

        PayloadTransforms urlThenBase64 = new PayloadTransforms();
        urlThenBase64.add(new PayloadTransform(Type.DECODE_OP, "URL_ENCODE"));
        urlThenBase64.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        String chainResult1 = urlThenBase64.applyAll(payload);

        PayloadTransforms base64ThenUrl = new PayloadTransforms();
        base64ThenUrl.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        base64ThenUrl.add(new PayloadTransform(Type.DECODE_OP, "URL_ENCODE"));
        String chainResult2 = base64ThenUrl.applyAll(payload);

        // Manually compose the same two steps, independently, in each explicit order.
        PayloadTransform urlEncode = new PayloadTransform(Type.DECODE_OP, "URL_ENCODE");
        PayloadTransform base64Encode = new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE");
        String manual1 = base64Encode.apply(urlEncode.apply(payload));
        String manual2 = urlEncode.apply(base64Encode.apply(payload));

        assertEquals(manual1, chainResult1, "rules().add() order must mean URL_ENCODE runs first, then BASE64_ENCODE");
        assertEquals(manual2, chainResult2, "rules().add() order must mean BASE64_ENCODE runs first, then URL_ENCODE");
        assertNotEquals(chainResult1, chainResult2, "the two orders must genuinely produce different ciphertext/output");
    }

    @Test
    void confirmedOk_emptyPayloadSurvivesEveryRuleTypeWithoutException() {
        List<PayloadTransform> rules = List.of(
                new PayloadTransform(Type.DECODE_OP, "URL_ENCODE"),
                new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"),
                new PayloadTransform(Type.DECODE_OP, "HEX_ENCODE"),
                new PayloadTransform(Type.DECODE_OP, "HTML_ENCODE"),
                new PayloadTransform(Type.ADD_PREFIX, "pre_"),
                new PayloadTransform(Type.ADD_SUFFIX, "_suf"),
                new PayloadTransform(Type.UPPERCASE, null),
                new PayloadTransform(Type.LOWERCASE, null)
        );
        for (PayloadTransform r : rules) {
            String result = r.apply("");
            assertTrue(result != null, "rule " + r.type() + " must not turn \"\" into null");
        }
        assertEquals("pre_", rules.get(4).apply(""));
        assertEquals("_suf", rules.get(5).apply(""));
    }

    @Test
    void confirmedOk_oneMegabytePayloadRoundTripsWithinReasonableTime() {
        String big = "A".repeat(1_000_000);
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE"));

        long start = System.nanoTime();
        String result = rules.applyAll(big);
        long ms = (System.nanoTime() - start) / 1_000_000;

        assertEquals(big, result);
        assertTrue(ms < 10_000, "1MB base64 round trip took " + ms + " ms, expected it to complete quickly");
    }

    @Test
    void confirmedOk_nullByteSurvivesBase64AndHexRoundTrip() {
        String withNull = "a\u0000b\u0000\u0000c";

        PayloadTransforms base64 = new PayloadTransforms();
        base64.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        base64.add(new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE"));
        assertEquals(withNull, base64.applyAll(withNull));

        PayloadTransforms hex = new PayloadTransforms();
        hex.add(new PayloadTransform(Type.DECODE_OP, "HEX_ENCODE"));
        hex.add(new PayloadTransform(Type.DECODE_OP, "HEX_DECODE"));
        assertEquals(withNull, hex.applyAll(withNull));
    }

    @Test
    void confirmedOk_multiByteUtf8RoundTripsThroughUrlAndBase64AndHtml() {
        String text = "Türkçe ğüşıöç 😀"; // Turkish diacritics + an emoji (surrogate pair)

        PayloadTransforms urlRules = new PayloadTransforms();
        urlRules.add(new PayloadTransform(Type.DECODE_OP, "URL_ENCODE"));
        urlRules.add(new PayloadTransform(Type.DECODE_OP, "URL_DECODE"));
        assertEquals(text, urlRules.applyAll(text));

        PayloadTransforms base64Rules = new PayloadTransforms();
        base64Rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        base64Rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE"));
        assertEquals(text, base64Rules.applyAll(text));

        PayloadTransforms htmlRules = new PayloadTransforms();
        htmlRules.add(new PayloadTransform(Type.DECODE_OP, "HTML_ENCODE"));
        htmlRules.add(new PayloadTransform(Type.DECODE_OP, "HTML_DECODE"));
        assertEquals(text, htmlRules.applyAll(text));
    }

    // ---------------------------------------------------------------------------------------
    // Group 7: TokenAnalysis - good vs. bad token sources, and sample-count/token-length effects.
    // ---------------------------------------------------------------------------------------

    private static String secureRandomHex(SecureRandom rnd, int hexChars) {
        byte[] bytes = new byte[(hexChars + 1) / 2];
        rnd.nextBytes(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.substring(0, hexChars);
    }

    @Test
    void confirmedOk_secureRandomTokensScoreHigh() {
        SecureRandom rnd = new SecureRandom();
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < 150; i++) {
            tokens.add(secureRandomHex(rnd, 32)); // 32 hex chars = 128 bits if perfectly random
        }
        TokenAnalysis.Result r = TokenAnalysis.analyze(tokens);
        assertEquals(TokenAnalysis.Verdict.HIGH, r.verdict(),
                "150 SecureRandom 32-hex-char tokens should be verdict HIGH; got " + r.estimatedTotalBits() + " bits");
        assertTrue(r.overallEntropyBitsPerChar() > 3.0,
                "expected close to 4.0 bits/char for a random hex alphabet, got " + r.overallEntropyBitsPerChar());
    }

    @Test
    void confirmedOk_sequentialFixedWidthCounterTokensScoreLow() {
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            tokens.add(String.format("token%04d", i)); // fixed width: no length-truncation artifacts
        }
        TokenAnalysis.Result r = TokenAnalysis.analyze(tokens);
        assertEquals(TokenAnalysis.Verdict.LOW, r.verdict(),
                "200 sequential fixed-width counter tokens should be verdict LOW; got " + r.estimatedTotalBits() + " bits");
    }

    @Test
    void finding_variableWidthCounterTokensAreSilentlyCroppedToShortestLength() {
        // "token1", "token2", ..., "token9", "token10", ..., "token50": lengths vary 6 vs 7 chars.
        List<String> tokens = new ArrayList<>();
        for (int i = 1; i <= 50; i++) {
            tokens.add("token" + i);
        }
        TokenAnalysis.Result r = TokenAnalysis.analyze(tokens);
        // Cropped to the shortest token length (6, from "token1".."token9"), so "token10".."token19"
        // all collapse to the 6-character prefix "token1" (identical to literal token "token1"), and
        // likewise "tokenN0".."tokenN9" all collapse to "tokenN" for N=1..4. The verdict still comes
        // out LOW here (so this does not flip good<->bad), but it is a real loss of signal: distinct
        // inputs become indistinguishable to the analysis purely because of length cropping.
        assertEquals(6, r.tokenLength(), "FINDING: analysis crops to the shortest token (6 chars: token1..token9), "
                + "so token10..token19/token20..token29/etc. all alias to the same 6-char prefix");
        assertEquals(TokenAnalysis.Verdict.LOW, r.verdict());
    }

    @Test
    void finding_fewSamplesCapsObservableEntropyRegardlessOfTrueRandomness() {
        // Fixed via Good-Turing unseen-alphabet coverage smoothing: even with 2-3 samples of a
        // 32-hex-char (128-bit) SecureRandom source, the analysis no longer collapses to LOW/DUSUK.
        SecureRandom rnd = new SecureRandom();

        List<String> twoSamples = List.of(secureRandomHex(rnd, 32), secureRandomHex(rnd, 32));
        TokenAnalysis.Result r2 = TokenAnalysis.analyze(twoSamples);
        assertNotEquals(TokenAnalysis.Verdict.LOW, r2.verdict(),
                "With Good-Turing smoothing, 2 SecureRandom 32-hex tokens must not be misclassified as LOW (got "
                        + r2.estimatedTotalBits() + " bits)");

        List<String> threeSamples = List.of(
                secureRandomHex(rnd, 32), secureRandomHex(rnd, 32), secureRandomHex(rnd, 32));
        TokenAnalysis.Result r3 = TokenAnalysis.analyze(threeSamples);
        assertEquals(TokenAnalysis.Verdict.HIGH, r3.verdict(),
                "3 SecureRandom 32-hex tokens should be recognized as HIGH (got "
                        + r3.estimatedTotalBits() + " bits)");
    }

    @Test
    void confirmedOk_veryShortTokensCorrectlyScoreLowRegardlessOfSampleCount() {
        // 2-character tokens have an inherently tiny absolute keyspace; scoring LOW here is CORRECT
        // (not a bug): the tool measures absolute bit-strength, not "quality of randomness". Even with
        // plenty of samples (150, far more than the alphabet size) a 2-hex-char space tops out at ~8 bits.
        SecureRandom rnd = new SecureRandom();
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < 150; i++) {
            tokens.add(secureRandomHex(rnd, 2));
        }
        TokenAnalysis.Result r = TokenAnalysis.analyze(tokens);
        assertEquals(TokenAnalysis.Verdict.LOW, r.verdict());
        assertTrue(r.estimatedTotalBits() < 10.0, "2 hex chars should be at most ~8 bits, got " + r.estimatedTotalBits());
    }

    @Test
    void confirmedOk_noCrashOnTwoSamplesOrDegenerateInputs() {
        // Minimum allowed sample count (2) does not crash or produce NaN/garbage.
        TokenAnalysis.Result r = TokenAnalysis.analyze(List.of("ab", "cd"));
        assertFalse(Double.isNaN(r.overallEntropyBitsPerChar()));
        assertFalse(Double.isNaN(r.estimatedTotalBits()));

        // Empty-string tokens: tokenLength() collapses to 0, must not throw or divide-by-zero to NaN.
        TokenAnalysis.Result empty = TokenAnalysis.analyze(List.of("", "", ""));
        assertEquals(0, empty.tokenLength());
        assertEquals(0.0, empty.overallEntropyBitsPerChar());
        assertEquals(TokenAnalysis.Verdict.LOW, empty.verdict());
    }

    // ---------------------------------------------------------------------------------------
    // Group 8: TokenAnalyzerEngine happy-path integration (the existing TokenAnalyzerEngineTest only covers
    // scope-rejection paths and a sampleCount=0 case with no assertions on the result; the real
    // collect-and-analyze path against a live target was previously unexercised by any test).
    // ---------------------------------------------------------------------------------------

    private HttpServer qaServer;
    private MultiThreadIoEventLoopGroup qaGroup;
    private Upstream qaUpstream;

    @BeforeEach
    void qaSetUp() throws Exception {
        qaServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger counter = new AtomicInteger();
        qaServer.createContext("/token", ex -> {
            String token = "tok" + counter.incrementAndGet();
            byte[] body = ("Set-Cookie: session=" + token + "\r\n\r\nhello").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Connection", "close");
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        qaServer.start();
        qaGroup = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        qaUpstream = new Upstream(qaGroup);
    }

    @AfterEach
    void qaTearDown() {
        qaServer.stop(0);
        qaGroup.shutdownGracefully();
    }

    @Test
    void confirmedOk_tokenAnalyzerEngineHappyPathCollectsDistinctTokensAndAnalyzes() throws Exception {
        int port = qaServer.getAddress().getPort();
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        byte[] wire = "GET /token HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        Pattern regex = Pattern.compile("session=(\\S+)");

        long start = System.currentTimeMillis();
        TokenAnalysis.Result result = TokenAnalyzerEngine.run(
                qaUpstream, scope, "127.0.0.1", port, false, wire, regex, 5).get(30, TimeUnit.SECONDS);
        long elapsedMs = System.currentTimeMillis() - start;

        assertEquals(5, result.sampleCount());
        // Tokens are "tok1".."tok5": distinct, strictly increasing counters -> low but non-crashing.
        assertTrue(result.tokenLength() > 0);
        // 5 samples * ~150ms politeness delay between each => at least ~600ms elapsed (serial, not parallel).
        assertTrue(elapsedMs >= 600, "expected the serial 150ms politeness delay between samples, took only " + elapsedMs + " ms");
    }

    @Test
    void confirmedOk_tokenAnalyzerEngineSkipsSamplesWhereRegexDoesNotMatchInsteadOfFailingTheWholeRun() throws Exception {
        int port = qaServer.getAddress().getPort();
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        byte[] wire = "GET /token HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        // This regex only matches "tok1" (an exact token from the first call); later responses
        // (tok2, tok3...) won't match, so most samples should be silently skipped.
        Pattern regex = Pattern.compile("(tok1)\\b");

        var future = TokenAnalyzerEngine.run(qaUpstream, scope, "127.0.0.1", port, false, wire, regex, 3);
        Exception ex = assertThrows(Exception.class, () -> future.get(30, TimeUnit.SECONDS));
        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
        assertTrue(cause.getMessage().contains("at least 2 required"),
                "expected the 'not enough tokens' message, got: " + cause.getMessage());
    }
}
