package com.harpoon;

import com.harpoon.core.TokenAnalysis;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenAnalysisTest {

    @Test
    void identicalTokensHaveZeroEntropy() {
        TokenAnalysis.Result r = TokenAnalysis.analyze(List.of("aaaa", "aaaa", "aaaa"));
        assertEquals(0.0, r.overallEntropyBitsPerChar(), 0.0001);
        assertEquals(TokenAnalysis.Verdict.LOW, r.verdict());
    }

    @Test
    void highlyVariedTokensScoreHigherThanConstantOnes() {
        List<String> varied = List.of("aZ3kQ9", "mP7xR2", "bW0nL5", "cT4vJ8", "dY6fH1", "eU8gM3");
        List<String> constant = List.of("aaaaaa", "aaaaaa", "aaaaaa");
        double variedBits = TokenAnalysis.analyze(varied).overallEntropyBitsPerChar();
        double constantBits = TokenAnalysis.analyze(constant).overallEntropyBitsPerChar();
        assertTrue(variedBits > constantBits);
    }

    @Test
    void requiresAtLeastTwoSamples() {
        assertThrows(IllegalArgumentException.class, () -> TokenAnalysis.analyze(List.of("only-one")));
    }

    @Test
    void cropsToShortestTokenLength() {
        TokenAnalysis.Result r = TokenAnalysis.analyze(List.of("abcdef", "xyz"));
        assertEquals(3, r.perPosition().size());
    }

    @Test
    void repeatedTokensCapTheEstimate() {
        // Each token looks like 128 random bits, but the server only ever hands out sixteen of them.
        Random random = new Random(7);
        List<String> pool = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            pool.add(String.format("%016x%016x", random.nextLong(), random.nextLong()));
        }
        List<String> seen = new ArrayList<>();
        List<String> unique = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            seen.add(pool.get(random.nextInt(pool.size())));
            unique.add(String.format("%016x%016x", random.nextLong(), random.nextLong()));
        }
        TokenAnalysis.Result r = TokenAnalysis.analyze(seen);
        assertEquals(TokenAnalysis.Verdict.LOW, r.verdict());
        assertEquals(4.0, r.estimatedTotalBits(), 0.5, "sixteen equally likely values are 4 bits");
        assertEquals(TokenAnalysis.Verdict.HIGH, TokenAnalysis.analyze(unique).verdict());
    }
}
