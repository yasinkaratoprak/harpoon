package com.harpoon;

import com.harpoon.core.Severity;
import com.harpoon.core.check.CheckLoader;
import com.harpoon.core.check.CheckStore;
import com.harpoon.core.check.CheckValidationException;
import com.harpoon.core.check.HCheck;
import com.harpoon.core.check.Matcher;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The declarative check format: loader/validator error messages, matcher evaluation and the bundled examples. */
class CheckDslTest {

    // ---- loader / validator ----

    @Test
    void loadsAValidPassiveCheck() {
        HCheck c = CheckLoader.parse("""
                { "format":1, "id":"x", "name":"X", "severity":"high", "type":"passive", "safe":true,
                  "passive": { "match": { "word":"root:x:0:0", "in":"body" } } }
                """, "x.hcheck.json");
        assertEquals("x", c.id());
        assertEquals(Severity.HIGH, c.severity());
        assertEquals(HCheck.Type.PASSIVE, c.type());
        assertTrue(c.safe());
    }

    @Test
    void rejectsMissingIdWithAPreciseMessage() {
        CheckValidationException e = assertThrows(CheckValidationException.class, () -> CheckLoader.parse(
                "{ \"format\":1, \"severity\":\"low\", \"type\":\"passive\", \"passive\":{\"match\":{\"status\":200}} }",
                "bad.hcheck.json"));
        assertEquals("bad.hcheck.json", e.file());
        assertEquals("id", e.path());
        assertTrue(e.getMessage().contains("id"), e.getMessage());
    }

    @Test
    void rejectsBadSeverity() {
        CheckValidationException e = assertThrows(CheckValidationException.class, () -> CheckLoader.parse(
                "{ \"format\":1, \"id\":\"x\", \"severity\":\"critical\", \"type\":\"passive\","
                        + " \"passive\":{\"match\":{\"status\":200}} }", "bad.hcheck.json"));
        assertEquals("severity", e.path());
        assertTrue(e.reason().contains("high, medium, low or info"), e.getMessage());
    }

    @Test
    void rejectsUnknownMatcher() {
        CheckValidationException e = assertThrows(CheckValidationException.class, () -> CheckLoader.parse(
                "{ \"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"passive\","
                        + " \"passive\":{\"match\":{\"bogus\":1}} }", "bad.hcheck.json"));
        assertEquals("passive.match", e.path());
        assertTrue(e.reason().contains("unknown matcher"), e.getMessage());
    }

    @Test
    void rejectsBadRegexWithItsPath() {
        CheckValidationException e = assertThrows(CheckValidationException.class, () -> CheckLoader.parse(
                "{ \"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"passive\","
                        + " \"passive\":{\"match\":{\"regex\":\"([unclosed\",\"in\":\"body\"}} }", "bad.hcheck.json"));
        assertTrue(e.path().endsWith("regex"), e.path());
        assertTrue(e.reason().contains("invalid regex"), e.getMessage());
    }

    @Test
    void rejectsActiveCheckMissingItsMutation() {
        CheckValidationException e = assertThrows(CheckValidationException.class, () -> CheckLoader.parse(
                "{ \"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"active\","
                        + " \"active\":{\"match\":{\"status\":200}} }", "bad.hcheck.json"));
        assertEquals("active.mutation", e.path());
    }

    @Test
    void rejectsInvalidJson() {
        CheckValidationException e = assertThrows(CheckValidationException.class,
                () -> CheckLoader.parse("{ not json", "broken.hcheck.json"));
        assertEquals("$", e.path());
        assertTrue(e.reason().contains("invalid JSON"), e.getMessage());
    }

    // ---- strictness: nothing is silently ignored, and a file cannot raise the limits ----

    private static final String PASSIVE = "\"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"passive\","
            + " \"passive\":{\"match\":{\"status\":200}}";
    private static final String ACTIVE_HEAD = "\"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"active\","
            + " \"safe\":true";

    private static CheckValidationException rejected(String json) {
        return assertThrows(CheckValidationException.class, () -> CheckLoader.parse(json, "bad.hcheck.json"), json);
    }

    @Test
    void refusesUnsupportedCapabilitiesInsteadOfIgnoringThem() {
        for (String field : new String[] {"\"code\":\"Runtime.exec('id')\"", "\"script\":\"x\"", "\"exec\":\"rm\"",
                "\"headless\":true", "\"protocol\":\"file\"", "\"tcp\":{\"port\":25}", "\"file\":\"/etc/passwd\"",
                "\"workflow\":[]", "\"requests\":[]"}) {
            CheckValidationException e = rejected("{ " + PASSIVE + ", " + field + " }");
            assertTrue(e.reason().contains("not supported"), e.getMessage());
            assertFalse(e.path().isBlank(), e.getMessage());
        }
        assertEquals("bogus", rejected("{ " + PASSIVE + ", \"bogus\":1 }").path());
        // nested: next to a valid matcher, and inside the active block
        assertEquals("passive.match.exec", rejected("{ \"format\":1, \"id\":\"x\", \"severity\":\"low\","
                + " \"type\":\"passive\", \"passive\":{\"match\":{\"word\":\"a\",\"exec\":\"rm\"}} }").path());
        assertEquals("active.script", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"m\","
                + " \"script\":\"x\", \"match\":{\"status\":200}} }").path());
        assertTrue(rejected("{ \"format\":1, \"id\":\"x\", \"severity\":\"low\", \"type\":\"passive\","
                + " \"passive\":{\"match\":{\"word\":\"a\",\"regex\":\"b\"}} }").reason().contains("exactly one kind"));
    }

    @Test
    void safeMustBeARealBoolean() {
        for (String v : new String[] {"\"true\"", "1", "2", "-1", "\"yes\"", "[]"}) {
            assertEquals("safe", rejected("{ " + PASSIVE + ", \"safe\":" + v + " }").path(), v);
        }
        assertFalse(CheckLoader.parse("{ " + PASSIVE + " }", "x.hcheck.json").safe(), "absent means not safe");
        assertTrue(CheckLoader.parse("{ " + PASSIVE + ", \"safe\":true }", "x.hcheck.json").safe());
    }

    @Test
    void rateBudgetAndRepeatHaveHardCeilings() {
        String active = ", \"active\":{\"mutation\":\"m\", \"match\":{\"status\":200}} }";
        assertEquals("rate.requestsPerSecond",
                rejected("{ " + ACTIVE_HEAD + ", \"rate\":{\"requestsPerSecond\":1e9}" + active).path());
        assertEquals("rate.requestsPerSecond",
                rejected("{ " + ACTIVE_HEAD + ", \"rate\":{\"requestsPerSecond\":0.000001}" + active).path());
        assertEquals("rate.requestsPerSecond",
                rejected("{ " + ACTIVE_HEAD + ", \"rate\":{\"requestsPerSecond\":\"fast\"}" + active).path());
        assertEquals("rate.maxRequests",
                rejected("{ " + ACTIVE_HEAD + ", \"rate\":{\"maxRequests\":2147483647}" + active).path());
        assertEquals("rate.maxRequests",
                rejected("{ " + ACTIVE_HEAD + ", \"rate\":{\"maxRequests\":4294967336}" + active).path());
        for (String repeat : new String[] {"0", "-5", "6", "1000000", "1.5", "1e99", "\"7\""}) {
            assertEquals("active.repeat", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"m\","
                    + " \"repeat\":" + repeat + ", \"match\":{\"status\":200}} }").path(), repeat);
        }
        assertEquals("active.match.timeDiff.ms", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"m\","
                + " \"match\":{\"timeDiff\":{\"ms\":9223372036854775807}}} }").path());
        HCheck ok = CheckLoader.parse("{ " + ACTIVE_HEAD + ", \"rate\":{\"requestsPerSecond\":10,\"maxRequests\":200},"
                + " \"active\":{\"mutation\":\"m\", \"repeat\":5, \"match\":{\"timeDiff\":{\"ms\":4000}}} }", "x.hcheck.json");
        assertEquals(5, ok.active().repeat());
        assertEquals(200, ok.rate().maxRequests());
    }

    @Test
    void errorPathsNameTheNestedField() {
        assertEquals("passive.match", rejected("{ \"format\":1, \"id\":\"x\", \"severity\":\"low\","
                + " \"type\":\"passive\", \"passive\":{} }").path());
        assertEquals("passive", rejected("{ \"format\":1, \"id\":\"x\", \"severity\":\"low\","
                + " \"type\":\"passive\", \"passive\":\"string\" }").path());
        assertEquals("id", rejected("{ \"format\":1, \"id\":\"../../x\", \"severity\":\"low\","
                + " \"type\":\"passive\", \"passive\":{\"match\":{\"status\":200}} }").path());
        assertEquals("passive.match.status.min", rejected("{ \"format\":1, \"id\":\"x\", \"severity\":\"low\","
                + " \"type\":\"passive\", \"passive\":{\"match\":{\"status\":{\"min\":\"a\",\"max\":\"b\"}}} }").path());
    }

    @Test
    void oobNeedsBothThePlaceholderAndTheMatcher() {
        assertEquals("active.mutation", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"{{oob}}\","
                + " \"match\":{\"status\":200}} }").path());
        assertEquals("active.match", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"m\","
                + " \"match\":{\"oob\":true}} }").path());
        assertEquals("active.mutation", rejected("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"{{nope}}\","
                + " \"match\":{\"status\":200}} }").path());
        assertTrue(CheckLoader.parse("{ " + ACTIVE_HEAD + ", \"active\":{\"mutation\":\"{{oob}}\","
                + " \"match\":{\"oob\":true}} }", "x.hcheck.json").active().matcher().usesOob());
    }

    @Test
    void aHostileRegexIsCutOffNotLeftToSpin() {
        // Both shapes defeat the JDK's own loop memoisation: exponential time, and a stack overflow.
        java.util.regex.Pattern slow = java.util.regex.Pattern.compile("(.*,){12}P");
        long t0 = System.nanoTime();
        assertThrows(Matcher.MatchAbortedException.class, () -> Matcher.find(slow, ",".repeat(60), 200));
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 5_000, "the match must stop near its deadline");

        byte[] big = resp(200, "", "ab".repeat(100_000));
        Matcher deep = new Matcher.Regex(java.util.regex.Pattern.compile("(a|b)*c"), Matcher.Where.BODY);
        Matcher.Context ctx = Matcher.Context.of(big);
        try {
            assertFalse(deep.matches(ctx));          // either it finishes…
        } catch (Matcher.MatchAbortedException expected) {
            // …or it is aborted; what it must never do is throw StackOverflowError at the caller
        }
    }

    // ---- files and folders ----

    @Test
    void onlyRegularFilesOfASaneSizeAreRead(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path checks = java.nio.file.Files.createDirectories(dir.resolve("checks"));
        java.nio.file.Files.createDirectory(checks.resolve("dir.hcheck.json"));
        java.nio.file.Files.write(checks.resolve("big.hcheck.json"), new byte[CheckLoader.MAX_FILE_BYTES + 1]);
        java.nio.file.Files.writeString(checks.resolve("good.hcheck.json"), "{ " + PASSIVE.replace("\"x\"", "\"good\"")
                + ", \"safe\":true }");
        boolean special = false;
        try {
            java.nio.file.Files.createSymbolicLink(checks.resolve("zero.hcheck.json"), java.nio.file.Path.of("/dev/zero"));
            special = java.nio.file.Files.exists(java.nio.file.Path.of("/dev/zero"));
            if (new ProcessBuilder("mkfifo", checks.resolve("fifo.hcheck.json").toString()).start().waitFor() != 0) {
                java.nio.file.Files.deleteIfExists(checks.resolve("fifo.hcheck.json"));
            }
        } catch (java.io.IOException | UnsupportedOperationException e) {
            // no symlinks/mkfifo on this platform: the regular-file cases still run
        }
        CheckStore store = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(java.time.Duration.ofSeconds(10),
                () -> CheckStore.discover(checks, null), "a pipe or device in checks/ must not block loading");
        assertTrue(store.enabled().stream().anyMatch(c -> c.id().equals("good")), store.all().toString());
        assertTrue(error(store, "dir.hcheck.json").contains("not a regular file"));
        assertTrue(error(store, "big.hcheck.json").contains("too large"));
        if (special) {
            assertTrue(error(store, "zero.hcheck.json").contains("not a regular file"));
        }
    }

    private static String error(CheckStore store, String source) {
        return store.all().stream().filter(l -> l.source().equals(source)).findFirst().orElseThrow().error();
    }

    @Test
    void overridingACheckIsSaidOutLoudAndTogglesAreRemembered(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path checks = java.nio.file.Files.createDirectories(dir.resolve("checks"));
        java.nio.file.Files.writeString(checks.resolve("mine.hcheck.json"),
                "{ " + PASSIVE.replace("\"x\"", "\"debug-banner\"") + ", \"safe\":true }");
        java.nio.file.Path state = dir.resolve("custom-checks.json");
        CheckStore store = CheckStore.discover(checks, null, state);
        CheckStore.Loaded replaced = store.all().stream().filter(l -> l.id().equals("debug-banner")).findFirst()
                .orElseThrow();
        assertEquals("project", replaced.origin());
        assertTrue(replaced.note().contains("replaces the bundled check"), replaced.note());

        store.setEnabled("open-redirect-reflection", false);
        long deadline = System.currentTimeMillis() + 5_000;      // the state file is written off-thread
        while (!java.nio.file.Files.exists(state) && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        CheckStore again = CheckStore.discover(checks, null, state);
        assertFalse(again.isEnabled("open-redirect-reflection"), "a switched-off check stays off after a restart");
        assertTrue(again.isEnabled("debug-banner"));
    }

    // ---- matchers ----

    @Test
    void statusWordRegexAndHeaderMatchers() {
        byte[] response = resp(200, "Server: nginx\r\nX-Debug: 1\r\n", "hello <b>root:x:0:0</b> world");
        Matcher.Context ctx = Matcher.Context.of(response);
        assertTrue(Matcher.Status.eq(200).matches(ctx));
        assertFalse(Matcher.Status.eq(404).matches(ctx));
        assertTrue(new Matcher.Status(200, 299).matches(ctx));
        assertTrue(new Matcher.Word("ROOT:X:0:0", Matcher.Where.BODY).matches(ctx), "word match is case-insensitive");
        assertFalse(new Matcher.Word("root:x:0:0", Matcher.Where.HEADERS).matches(ctx));
        assertTrue(new Matcher.Regex(java.util.regex.Pattern.compile("root:x:\\d:\\d"), Matcher.Where.BODY).matches(ctx));
        assertTrue(new Matcher.Header("x-debug", null).matches(ctx), "header name match is case-insensitive");
        assertTrue(new Matcher.Header("Server", java.util.regex.Pattern.compile("nginx")).matches(ctx));
        assertFalse(new Matcher.Header("Server", java.util.regex.Pattern.compile("apache")).matches(ctx));
    }

    @Test
    void lengthDiffTimeDiffAndBooleanTree() {
        byte[] response = resp(200, "", "0123456789");                 // body length 10
        Matcher.Context ctx = Matcher.Context.of(response, 500, 4, 100); // baseline length 4, baseline 100ms
        assertTrue(new Matcher.LengthDiff(Matcher.Op.GT, 5).matches(ctx), "10 - 4 = 6 > 5");
        assertFalse(new Matcher.LengthDiff(Matcher.Op.GT, 6).matches(ctx));
        assertTrue(new Matcher.TimeDiff(300).matches(ctx), "500 - 100 = 400 >= 300");
        assertFalse(new Matcher.TimeDiff(500).matches(ctx));

        Matcher both = new Matcher.And(java.util.List.of(Matcher.Status.eq(200), new Matcher.TimeDiff(300)));
        assertTrue(both.matches(ctx));
        Matcher either = new Matcher.Or(java.util.List.of(Matcher.Status.eq(500), new Matcher.TimeDiff(300)));
        assertTrue(either.matches(ctx));
        assertTrue(new Matcher.Not(Matcher.Status.eq(500)).matches(ctx));
    }

    // ---- bundled examples ----

    @Test
    void theThreeBundledChecksLoadCleanly() {
        CheckStore store = CheckStore.discover(null, null);   // bundled only
        assertEquals(3, store.all().size());
        assertTrue(store.all().stream().allMatch(CheckStore.Loaded::ok), store.all().toString());
        assertTrue(store.all().stream().anyMatch(l -> l.id().equals("open-redirect-reflection")));
    }

    private static byte[] resp(int status, String headers, String body) {
        int len = body.getBytes(StandardCharsets.UTF_8).length;
        return ("HTTP/1.1 " + status + " X\r\n" + headers + "Content-Length: " + len + "\r\n\r\n" + body)
                .getBytes(StandardCharsets.ISO_8859_1);
    }
}
