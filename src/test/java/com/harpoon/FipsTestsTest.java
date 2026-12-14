package com.harpoon;

import com.harpoon.core.FipsTests;
import com.harpoon.core.TokenAnalysis;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FipsTestsTest {

    private static boolean[] randomBlock(long seed) {
        Random r = new Random(seed);
        boolean[] b = new boolean[FipsTests.BLOCK_BITS];
        for (int i = 0; i < b.length; i++) {
            b[i] = r.nextBoolean();
        }
        return b;
    }

    private static Map<String, Boolean> byName(List<FipsTests.TestResult> results) {
        return results.stream().collect(Collectors.toMap(FipsTests.TestResult::name, FipsTests.TestResult::passed));
    }

    private static List<String> tokens(int count, long seed, Function<Random, String> one) {
        Random r = new Random(seed);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            out.add(one.apply(r));
        }
        return out;
    }

    private static String chars(Random r, String alphabet, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            sb.append(alphabet.charAt(r.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    @Test
    void randomBitsPassEveryTest() {
        Map<String, Boolean> r = byName(FipsTests.test(randomBlock(42)));
        assertEquals(Map.of("Monobit", true, "Poker", true, "Runs", true, "Long run", true), r);
    }

    @Test
    void allZerosFailEveryTest() {
        Map<String, Boolean> r = byName(FipsTests.test(new boolean[FipsTests.BLOCK_BITS]));
        assertEquals(Map.of("Monobit", false, "Poker", false, "Runs", false, "Long run", false), r);
    }

    @Test
    void alternatingBitsAreBalancedButFailPokerAndRuns() {
        boolean[] b = new boolean[FipsTests.BLOCK_BITS];
        for (int i = 0; i < b.length; i++) {
            b[i] = i % 2 == 1;
        }
        Map<String, Boolean> r = byName(FipsTests.test(b));
        assertTrue(r.get("Monobit"));
        assertFalse(r.get("Poker"));
        assertFalse(r.get("Runs"));
        assertTrue(r.get("Long run"));
    }

    @Test
    void longRunFailsAtTwentySixEqualBitsAndNotBefore() {
        boolean[] b = randomBlock(7);
        java.util.Arrays.fill(b, 1000, 1025, true);       // 25 ones
        b[999] = false;
        b[1025] = false;
        assertTrue(byName(FipsTests.test(b)).get("Long run"));
        b[1025] = true;                                    // now 26
        b[1026] = false;
        assertFalse(byName(FipsTests.test(b)).get("Long run"));
    }

    @Test
    void blockMustBeExactlyTwentyThousandBits() {
        assertThrows(IllegalArgumentException.class, () -> FipsTests.test(new boolean[100]));
    }

    @Test
    void randomHexTokensPassAndIgnoreAConstantPrefix() {
        HexFormat hex = HexFormat.of();
        List<String> t = tokens(500, 1, r -> {
            byte[] bytes = new byte[16];
            r.nextBytes(bytes);
            return "sess_" + hex.formatHex(bytes);
        });
        FipsTests.Report report = FipsTests.run(t);
        assertEquals("hexadecimal", report.alphabet());
        assertTrue(report.ran());
        assertTrue(report.allPassed(), report.results().toString());
        assertEquals(500 * 32 * 4, report.bitsAvailable());   // the 5 prefix characters give no bits
    }

    @Test
    void randomBase64TokensPass() {
        String b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        FipsTests.Report report = FipsTests.run(tokens(500, 2, r -> chars(r, b64, 22)));
        assertEquals("Base64", report.alphabet());
        assertTrue(report.allPassed(), report.results().toString());
    }

    @Test
    void randomDecimalTokensPassBecauseEightAndNineAreRejected() {
        FipsTests.Report report = FipsTests.run(tokens(500, 3, r -> chars(r, "0123456789", 40)));
        assertEquals("decimal", report.alphabet());
        assertTrue(report.allPassed(), report.results().toString());
    }

    @Test
    void hexCounterFailsMonobit() {
        List<String> t = new ArrayList<>();
        for (int i = 0; i < 5000; i++) {
            t.add(String.format("%08x", i));
        }
        FipsTests.Report report = FipsTests.run(t);
        assertTrue(report.ran());
        assertFalse(report.allPassed());
        assertFalse(byName(report.results()).get("Monobit"));
    }

    @Test
    void tooFewSamplesSayHowManyAreNeeded() {
        HexFormat hex = HexFormat.of();
        FipsTests.Report report = FipsTests.run(tokens(10, 4, r -> {
            byte[] bytes = new byte[16];
            r.nextBytes(bytes);
            return hex.formatHex(bytes);
        }));
        assertFalse(report.ran());
        assertEquals(1280, report.bitsAvailable());
        assertEquals(157, report.samplesNeeded());          // 20,000 / 128 bits per token, rounded up
        assertNotNull(report.note());
    }

    @Test
    void unknownAlphabetIsNotTested() {
        FipsTests.Report report = FipsTests.run(List.of("a.b", "c~d", "e!f"));
        assertFalse(report.ran());
        assertNull(report.alphabet());
    }

    @Test
    void constantTokensAreNotTested() {
        FipsTests.Report report = FipsTests.run(List.of("abc", "abc"));
        assertFalse(report.ran());
    }

    @Test
    void tokenAnalysisCarriesTheFipsReport() {
        TokenAnalysis.Result r = TokenAnalysis.analyze(List.of("ab12", "cd34", "ef56"));
        assertNotNull(r.fips());
        assertFalse(r.fips().ran());
    }
}
