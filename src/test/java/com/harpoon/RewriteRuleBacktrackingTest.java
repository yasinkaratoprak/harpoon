package com.harpoon;

import com.harpoon.core.HistoryStore;
import com.harpoon.core.RewriteRule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A rewrite rule whose regex backtracks without end gives up and leaves the message alone (security review SR-05). */
class RewriteRuleBacktrackingTest {

    /** SR-05: exponential backtracking that never overflows the stack used to run until it finished. */
    @Test
    void aRunawayRewriteRuleRegexGivesUpAndLeavesTheMessageAlone() {
        RewriteRule rule = new RewriteRule(true, RewriteRule.Target.RESPONSE, "(a+)+$", "x");
        String hostile = "a".repeat(40) + "!";      // 2^40 backtracking steps without a budget
        String out = assertTimeoutPreemptively(java.time.Duration.ofSeconds(20), () -> rule.apply(hostile));
        assertEquals(hostile, out, "the message passes unchanged when the budget is spent");
        // An ordinary rule on a large body is nowhere near the budget.
        RewriteRule plain = new RewriteRule(true, RewriteRule.Target.RESPONSE, "foo(\\d+)", "bar$1");
        String big = "foo1 lorem ipsum ".repeat(200_000);
        assertTrue(plain.apply(big).startsWith("bar1 lorem ipsum bar1"));
    }
}
