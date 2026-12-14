package com.harpoon.core;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The timing check's payloads delay a query once and never widen its result set. */
class ActiveScannerPayloadsTest {

    @Test
    void payloadsNeverUseOrAndEachDelaysOnce() {
        for (ActiveScanner.TimePayload p : ActiveScanner.TIME_PAYLOADS) {
            String upper = p.suffix().toUpperCase(Locale.ROOT);
            assertFalse(upper.contains(" OR "), "OR runs the delay per row and returns every row: " + p);
            assertTrue(upper.contains("SELECT SLEEP(5)") || upper.contains("PG_SLEEP(5)")
                    || upper.contains("WAITFOR DELAY '0:0:5'"), p.toString());
            assertEquals(p.quoted(), p.suffix().startsWith("'"), "quoted payloads close the string first: " + p);
        }
    }

    @Test
    void textValuesGetOnlyQuotedPayloadsAndNumbersTryUnquotedFirst() {
        List<ActiveScanner.TimePayload> text = ActiveScanner.timePayloadsFor("books");
        assertEquals(3, text.size());
        assertTrue(text.stream().allMatch(ActiveScanner.TimePayload::quoted));

        List<ActiveScanner.TimePayload> number = ActiveScanner.timePayloadsFor("42");
        assertEquals(6, number.size());
        assertFalse(number.get(0).quoted(), "a numeric value is most likely used unquoted");
        assertTrue(number.get(5).quoted());

        assertEquals(3, ActiveScanner.timePayloadsFor("").size());
        assertEquals(3, ActiveScanner.timePayloadsFor(null).size());
    }

    @Test
    void errorCheckTriesSingleThenDoubleQuote() {
        assertEquals(List.of("'", "\""), ActiveScanner.ERROR_TRIGGERS);
    }
}
