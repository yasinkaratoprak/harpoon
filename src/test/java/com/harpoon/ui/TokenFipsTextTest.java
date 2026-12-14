package com.harpoon.ui;

import com.harpoon.core.FipsTests;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenFipsTextTest {

    @Test
    void notRunShowsTheReason() {
        FipsTests.Report r = new FipsTests.Report("hexadecimal", 1280, 157, List.of(), "The samples gave 1,280 bits.");
        assertEquals("FIPS 140-2 tests not run: The samples gave 1,280 bits.", TokenAnalyzerTab.fipsText(r));
    }

    @Test
    void ranShowsOneLinePerTest() {
        FipsTests.Report r = new FipsTests.Report("Base64", 66_000, 0, List.of(
                new FipsTests.TestResult("Monobit", true, "ok"),
                new FipsTests.TestResult("Poker", false, "bad")), null);
        String text = TokenAnalyzerTab.fipsText(r);
        assertTrue(text.startsWith("FIPS 140-2 tests (Base64 alphabet, first 20,000 of 66,000 bits): FAILED"), text);
        assertTrue(text.contains("\nPASS  Monobit: ok"));
        assertTrue(text.contains("\nFAIL  Poker: bad"));
    }
}
