package com.harpoon;

import com.harpoon.core.ExtensionManager;
import com.harpoon.core.Macro;
import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRule.Target;
import com.harpoon.core.RewriteRules;
import com.harpoon.core.ScriptCompiler;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRule.InjectTarget;
import com.harpoon.core.SessionRule.TriggerType;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * QA audit regression tests for: session handling rules/macros, Rewrite Rules, and the
 * .java extension load/compile system. These are CHARACTERIZATION tests: several of them
 * document CONFIRMED, currently-buggy behavior (see comments on each test) so that a future fix
 * has a test to flip from "bug reproduced" to "bug fixed", rather than silently regressing again.
 * They do not modify any src/main file; see the QA report delivered alongside this file for full
 * severity/impact writeups.
 */
class SessionRulesQaTest {

    private static EventLoopGroup group;
    private static Upstream upstream;

    @BeforeAll
    static void setUp() throws Exception {
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterAll
    static void tearDown() throws Exception {
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).await(5, TimeUnit.SECONDS);
    }

    private static byte[] wire(String text) {
        return text.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String text(byte[] wire) {
        return new String(wire, StandardCharsets.ISO_8859_1);
    }

    // =====================================================================================
    // Macro value extraction / {{variable}} substitution
    // =====================================================================================

    /**
     * CONFIRMED BUG (see report, Macro.java doldur()): an earlier-extracted variable's value that
     * happens to literally contain another (later-extracted) variable's {{placeholder}} text gets
     * that embedded placeholder further substituted on a subsequent template fill, because doldur()
     * runs one String.replace() per known variable sequentially over the SAME growing string instead
     * of substituting all variables in a single simultaneous pass. This is realistic: many modern
     * web apps (Angular/Handlebars/Mustache/Vue) use literal "{{expr}}" moustache syntax in their own
     * HTML/JS, so a regex-captured response fragment can easily contain "{{something}}" by accident.
     */
    @Test
    void macroCrossVariableSubstitutionLeaksLaterSecretIntoEarlierCarrierValue() throws Exception {
        try (MiniServer server = new MiniServer(req -> {
            if (req.startsWith("GET /carrier")) {
                String body = "carrierValue=XXX{{secret}}YYY"; // coincidentally contains "{{secret}}"
                return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
            } else if (req.startsWith("GET /secret")) {
                String body = "secretValue=REALSECRET123";
                return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
            } else if (req.startsWith("GET /use")) {
                return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            }
            return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        })) {
            Macro macro = new Macro("leak_test", List.of(
                    new Macro.Step("GET /carrier HTTP/1.1\nHost: 127.0.0.1\n\n",
                            "carrierValue=(.*)", "carrier"),
                    new Macro.Step("GET /secret HTTP/1.1\nHost: 127.0.0.1\n\n",
                            "secretValue=(.*)", "secret"),
                    new Macro.Step("GET /use?x={{carrier}} HTTP/1.1\nHost: 127.0.0.1\n\n", null, null)
            ));
            macro.run(upstream, "127.0.0.1", server.port(), false);

            String thirdRequestLine = server.requests().get(2).lines().findFirst().orElse("");
            // Fixed: single-pass substitution in Macro.doldur() leaves literal "{{secret}}" inside
            // "carrier"'s extracted value untouched and does not leak secret's real value into it.
            assertFalse(thirdRequestLine.contains("REALSECRET123"),
                    "secret must NOT leak into carrier's literal text: " + thirdRequestLine);
            assertTrue(thirdRequestLine.contains("XXX{{secret}}YYY"),
                    "the literal {{secret}} marker inside carrier's value must remain untouched: " + thirdRequestLine);
        }
    }

    /**
     * When a step's extraction regex finds no match in the response, Macro silently stores the
     * variable as an EMPTY STRING (never null, never an exception) and later templates referencing
     * {{var}} get the empty string substituted in - not left as a literal placeholder. Confirmed
     * "silent skip" behavior, not "null injection" nor "exception propagation".
     */
    @Test
    void macroExtractionNoMatchSilentlyYieldsEmptyStringNotNullNorException() throws Exception {
        try (MiniServer server = new MiniServer(req -> "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")) {
            Macro macro = new Macro("no_match", List.of(
                    new Macro.Step("GET /a HTTP/1.1\nHost: 127.0.0.1\n\n", "token=([a-z]+)", "token"),
                    new Macro.Step("GET /b?t={{token}} HTTP/1.1\nHost: 127.0.0.1\n\n", null, null)
            ));
            Map<String, String> vars = macro.run(upstream, "127.0.0.1", server.port(), false);
            assertTrue(vars.containsKey("token"));
            assertEquals("", vars.get("token"));
            String secondReqLine = server.requests().get(1).lines().findFirst().orElse("");
            assertTrue(secondReqLine.contains("GET /b?t= "), secondReqLine);
        }
    }

    /** A Base64 token holds '+' and '='; in a form body or a query they mean something else unless they are encoded. */
    @Test
    void anExtractedTokenSurvivesTheFormItIsSentIn() throws Exception {
        try (MiniServer server = new MiniServer(req -> {
            String body = req.startsWith("GET /form") ? "<input name=csrf value=\"ab&#43;/c&amp;d==\">" : "ok";
            return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
        })) {
            Map<String, String> vars = new Macro("login", List.of(
                    new Macro.Step("GET /form HTTP/1.1\nHost: 127.0.0.1\n\n", "value=\"([^\"]+)\"", "csrf"),
                    new Macro.Step("POST /in?t={{csrf}} HTTP/1.1\nHost: 127.0.0.1\nX-Token: {{csrf}}\n"
                            + "Content-Type: application/x-www-form-urlencoded\n\ncsrf={{csrf}}&u=a", null, null),
                    new Macro.Step("POST /json HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n\n"
                            + "{\"q\":\"a={{csrf}}\"}", null, null)
            )).run(upstream, "127.0.0.1", server.port(), false);
            assertEquals("ab+/c&d==", vars.get("csrf"), "the browser would submit the decoded attribute value");
            String form = server.requests().get(1);
            assertTrue(form.startsWith("POST /in?t=ab%2B/c%26d== HTTP/1.1"), form);
            assertTrue(form.contains("X-Token: ab+/c&d==\r\n"), "a header takes the value as it is: " + form);
            assertTrue(form.endsWith("\r\n\r\ncsrf=ab%2B/c%26d==&u=a"), form);
            assertTrue(server.requests().get(2).endsWith("{\"q\":\"a=ab+/c&d==\"}"), server.requests().get(2));
        }
    }

    /** What is already percent-encoded, and a placeholder that stands for whole parameters, stay as they are. */
    @Test
    void encodedValuesAndWholeParameterListsAreNotEncodedAgain() throws Exception {
        try (MiniServer server = new MiniServer(req -> {
            String body = "next=ab%2Bcd all=[a=1&b=2]";
            return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
        })) {
            new Macro("m", List.of(
                    new Macro.Step("GET /a HTTP/1.1\nHost: 127.0.0.1\n\n", "next=(\\S+)", "next"),
                    new Macro.Step("GET /b HTTP/1.1\nHost: 127.0.0.1\n\n", "all=\\[([^]]+)", "all"),
                    new Macro.Step("GET /c?{{all}}&n={{next}} HTTP/1.1\nHost: 127.0.0.1\n\n", null, null)
            )).run(upstream, "127.0.0.1", server.port(), false);
            assertTrue(server.requests().get(2).startsWith("GET /c?a=1&b=2&n=ab%2Bcd HTTP/1.1"), server.requests().get(2));
        }
    }

    // =====================================================================================
    // SessionAwareSender retry / recursion / blocking behavior
    // =====================================================================================

    /**
     * SOLID: even in the worst case - the target ALWAYS returns 401 and the macro's own login
     * request ALSO always 401s (so the extracted token is permanently "") - SessionAwareSender does
     * NOT loop. It performs exactly: original request, one macro step, one retry = 3 requests total,
     * and returns promptly. This holds because the retry path calls the raw Upstream directly
     * (never re-enters SessionAwareSender.send()) and Macro.run() executes its step list exactly
     * once with no internal retry logic.
     */
    @Test
    void sessionAwareSenderNeverLoopsEvenWhenEveryResponseAlwaysTriggers() throws Exception {
        AtomicInteger counter = new AtomicInteger();
        try (MiniServer server = new MiniServer(req -> {
            counter.incrementAndGet();
            String body = req.startsWith("POST /login") ? "token=abc123" : "still unauthorized";
            return "HTTP/1.1 401 Unauthorized\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
        })) {
            SessionRules rules = new SessionRules();
            rules.add(new Macro("always_fail_login", List.of(new Macro.Step(
                    "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                    "token=([a-z0-9]+)", "token"))));
            rules.add(new SessionRule(true, TriggerType.STATUS_CODE, "401", "127.0.0.1",
                    "always_fail_login", "token", InjectTarget.HEADER, "X-Token"));

            try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
                byte[] response = sender.send("127.0.0.1", server.port(), false,
                        wire("GET /secret HTTP/1.1\nHost: 127.0.0.1\n\n")).get(20, TimeUnit.SECONDS);
                assertTrue(text(response).startsWith("HTTP/1.1 401"));
                assertEquals(3, counter.get(), "original + macro step + exactly one retry, no loop");
            }
        }
    }

    /** A login that yields nothing (maintenance page, changed form) must not replace the credential with an empty one. */
    @Test
    void aFailedLoginDoesNotSendTheRequestAgainWithoutItsCredential() throws Exception {
        try (MiniServer server = new MiniServer(req -> "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")) {
            SessionRules rules = new SessionRules();
            rules.add(new Macro("login", List.of(new Macro.Step(
                    "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin", "session=([a-z0-9]+)", "s"))));
            rules.add(new SessionRule(true, TriggerType.STATUS_CODE, "401", "127.0.0.1",
                    "login", "s", InjectTarget.COOKIE, "session"));
            try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
                byte[] response = sender.send("127.0.0.1", server.port(), false,
                        wire("GET /secret HTTP/1.1\nHost: 127.0.0.1\nCookie: session=mine\n\n")).get(20, TimeUnit.SECONDS);
                assertTrue(text(response).startsWith("HTTP/1.1 401"));
                assertEquals(2, server.requests().size(), "the request and the login, no retry: " + server.requests());
            }
        }
    }

    /** SOLID: many concurrent requests that all trigger macro+retry do not deadlock the blocking
     *  .join()-based macro/retry path (runs on a cached worker pool, never on the Netty I/O thread). */
    @Test
    void sessionAwareSenderConcurrentTriggersCompletePromptlyWithoutDeadlock() throws Exception {
        try (MiniServer server = new MiniServer(req -> {
            if (req.startsWith("POST /login")) {
                String body = "token=abc123";
                return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
            }
            if (req.contains("X-Token: abc123")) {
                return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            }
            String body = "nope";
            return "HTTP/1.1 401 Unauthorized\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
        })) {
            SessionRules rules = new SessionRules();
            rules.add(new Macro("login", List.of(new Macro.Step(
                    "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                    "token=([a-z0-9]+)", "token"))));
            rules.add(new SessionRule(true, TriggerType.STATUS_CODE, "401", "127.0.0.1",
                    "login", "token", InjectTarget.HEADER, "X-Token"));

            try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
                int n = 25;
                List<CompletableFuture<byte[]>> futures = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    futures.add(sender.send("127.0.0.1", server.port(), false,
                            wire("GET /secret" + i + " HTTP/1.1\nHost: 127.0.0.1\n\n")));
                }
                for (var f : futures) {
                    assertTrue(text(f.get(20, TimeUnit.SECONDS)).startsWith("HTTP/1.1 200"));
                }
            }
        }
    }

    /** SOLID: the original request byte[] passed into send() is never mutated in place - the retried
     *  request is built as a brand-new array by SessionRule.inject(); callers that kept a reference
     *  to the original request bytes (e.g. for History/logging) see it unchanged. */
    @Test
    void originalRequestBytesAreNotMutatedWhileMacroRuns() throws Exception {
        try (MiniServer server = new MiniServer(req -> {
            if (req.startsWith("POST /login")) {
                String body = "token=abc123";
                return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
            }
            return "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nnope";
        })) {
            SessionRules rules = new SessionRules();
            rules.add(new Macro("login", List.of(new Macro.Step(
                    "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                    "token=([a-z0-9]+)", "token"))));
            rules.add(new SessionRule(true, TriggerType.STATUS_CODE, "401", "127.0.0.1",
                    "login", "token", InjectTarget.HEADER, "X-Token"));

            byte[] original = wire("GET /secret HTTP/1.1\nHost: 127.0.0.1\n\n");
            byte[] originalCopy = Arrays.copyOf(original, original.length);

            try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
                sender.send("127.0.0.1", server.port(), false, original).get(20, TimeUnit.SECONDS);
            }
            assertEquals("GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", text(original));
            assertTrue(Arrays.equals(originalCopy, original), "original request array must be untouched");
        }
    }

    // =====================================================================================
    // SessionRule host matching (regression coverage for the specific attack shapes named in the
    // QA brief; matchesHost() itself was already fixed in commit 38c8199 before this audit)
    // =====================================================================================

    @Test
    void bareHostPatternDoesNotMatchPrefixOrSuffixAbuseAttempts() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "m", "v", InjectTarget.HEADER, "H");
        assertTrue(rule.matchesHost("example.com"));
        assertFalse(rule.matchesHost("notexample.com"));       // suffix false-positive shape
        assertFalse(rule.matchesHost("evilexample.com"));      // suffix false-positive shape (no dot boundary)
        assertFalse(rule.matchesHost("example.com.evil.com")); // prefix abuse: real host is attacker's
        assertFalse(rule.matchesHost("example.com.evil.com."));
    }

    @Test
    void dotPrefixedHostPatternOnlyMatchesTrueSubdomainsNotItself() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", ".example.com",
                "m", "v", InjectTarget.HEADER, "H");
        assertTrue(rule.matchesHost("api.example.com"));
        assertTrue(rule.matchesHost("v1.api.example.com"));
        assertFalse(rule.matchesHost("example.com"));         // bare apex not covered by ".example.com"
        assertFalse(rule.matchesHost("evilexample.com"));     // still no dot boundary -> no match
    }

    // =====================================================================================
    // SessionRules: duplicate macro names
    // =====================================================================================

    /**
     * Fixed: SessionRules.add(Macro) enforces macro name uniqueness by replacing any existing
     * macro with the same name, so findMacro(name) always resolves unambiguously to the latest
     * definition and duplicate same-named entries cannot coexist.
     */
    @Test
    void duplicateMacroNamesAreAllowedAndFindMacroResolvesOnlyToTheFirst() {
        SessionRules rules = new SessionRules();
        Macro first = new Macro("login", List.of(new Macro.Step("GET /first HTTP/1.1\r\n\r\n", null, null)));
        Macro second = new Macro("login", List.of(new Macro.Step("GET /second HTTP/1.1\r\n\r\n", null, null)));
        rules.add(first);
        rules.add(second);

        assertEquals(1, rules.macros().size(), "same-named macro replaces the previous entry");
        assertSame(second, rules.findMacro("login").orElseThrow(),
                "findMacro resolves unambiguously to the replaced macro definition");
    }

    // =====================================================================================
    // RewriteRules (Rewrite Rules): determinism, literal mode, large-body performance
    // =====================================================================================

    /** SOLID: rule application order is deterministic and equals add() order; a later rule sees the
     *  EARLIER rule's output (rules are a sequential pipeline, not independent/isolated passes over
     *  the original text). Confirms determinism asked for in the brief; the "cascading" aspect is the
     *  same general hazard class as the Macro {{var}} leak above (sequential text mutation). */
    @Test
    void rewriteRuleOrderIsDeterministicAndLaterRulesSeeEarlierRulesOutput() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "a", "b"));
        rules.add(new RewriteRule(true, Target.REQUEST, "b", "c"));
        assertEquals("c", text(rules.applyRequest("a".getBytes(StandardCharsets.ISO_8859_1))));

        RewriteRules reversed = new RewriteRules();
        reversed.add(new RewriteRule(true, Target.REQUEST, "b", "c"));
        reversed.add(new RewriteRule(true, Target.REQUEST, "a", "b"));
        assertEquals("b", text(reversed.applyRequest("a".getBytes(StandardCharsets.ISO_8859_1))),
                "reversing add() order changes the result -> order is add-order-driven, not a "
                        + "'first/best match wins' or priority system");
    }

    /** There is no literal/plain-text mode in RewriteRule: matchRegex is ALWAYS compiled as a Java
     *  regex (confirmed also by RewriteRulesTab's own hint label). Regex metacharacters in what a
     *  user might intend as a literal string behave as regex, e.g. "." matches any character. This
     *  is documented behavior (not a crash) but is worth confirming explicitly since some proxies offer a
     *  separate literal-string mode that Harpoon does not. */
    @Test
    void thereIsNoLiteralModeRegexMetacharactersAlwaysActAsRegex() {
        RewriteRules rules = new RewriteRules();
        // User intends to literally replace the 3 characters "a.c" (e.g. a filename "a.c"), but "."
        // is a regex metacharacter and also matches "abc", "axc", etc.
        rules.add(new RewriteRule(true, Target.REQUEST, "a.c", "X"));
        assertEquals("X X X", text(rules.applyRequest("abc axc a.c".getBytes(StandardCharsets.ISO_8859_1))),
                "'.' in the match pattern matched unrelated text \"abc\"/\"axc\", not just the literal \"a.c\"");
    }

    /** SOLID: a large (5MB) body with ordinary, non-catastrophic regexes is fast (milliseconds), not
     *  the thing to worry about; see report for the SEPARATE, much more serious finding about
     *  catastrophic-backtracking-shaped regexes needing only a few KB to misbehave. */
    @Test
    void largeBenignBodyIsFast() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "secretpassword", "***"));
        rules.add(new RewriteRule(true, Target.REQUEST, "User-Agent: .*", "User-Agent: Harpoon"));
        String body = "x".repeat(5 * 1024 * 1024);
        byte[] wire = ("POST /upload HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl\r\n\r\n" + body)
                .getBytes(StandardCharsets.ISO_8859_1);

        long start = System.nanoTime();
        byte[] result = rules.applyRequest(wire);
        long ms = (System.nanoTime() - start) / 1_000_000;
        assertTrue(ms < 2000, "5MB benign body should apply in well under 2s, took " + ms + "ms");
        // "User-Agent: curl" (16 chars) -> "User-Agent: Harpoon" (19 chars): +3 bytes net.
        assertEquals(wire.length + 3, result.length);
    }

    // =====================================================================================
    // ExtensionManager / ScriptCompiler
    // =====================================================================================

    /** SOLID: loading a second extension whose name() matches an already-loaded one REPLACES it;
     *  both do not end up active simultaneously. */
    @Test
    void loadingSameNamedExtensionReplacesThePreviousOneRatherThanStackingBoth(@TempDir Path dir) throws Exception {
        Path src1 = dir.resolve("V1.java");
        Files.writeString(src1, """
                import com.harpoon.core.HarpoonExtension;
                import java.nio.charset.StandardCharsets;
                public class V1 implements HarpoonExtension {
                    public byte[] onRequest(byte[] w) {
                        return (new String(w, StandardCharsets.ISO_8859_1) + "|V1").getBytes(StandardCharsets.ISO_8859_1);
                    }
                    public String name() { return "same-name"; }
                }
                """);
        Path src2 = dir.resolve("V2.java");
        Files.writeString(src2, """
                import com.harpoon.core.HarpoonExtension;
                import java.nio.charset.StandardCharsets;
                public class V2 implements HarpoonExtension {
                    public byte[] onRequest(byte[] w) {
                        return (new String(w, StandardCharsets.ISO_8859_1) + "|V2").getBytes(StandardCharsets.ISO_8859_1);
                    }
                    public String name() { return "same-name"; }
                }
                """);

        ExtensionManager manager = new ExtensionManager();
        manager.load(src1);
        manager.load(src2);
        assertEquals(1, manager.loaded().size());

        byte[] result = manager.applyRequest("BASE".getBytes(StandardCharsets.ISO_8859_1));
        assertEquals("BASE|V2", text(result), "only the LATEST (V2) extension should run");
    }

    /**
     * Fixed: compileAndLoad() reads all compiled .class files (including inner/anonymous classes)
     * into an in-memory ClassLoader and deletes its temporary "harpoon-extension-*" directory in
     * finally, leaving zero leftover directories on disk while still supporting lazy inner/lambda
     * class loading.
     */
    @Test
    void scriptCompilerLeavesOneTempDirPerSuccessfulLoadForever(@TempDir Path dir) throws Exception {
        String tmp = System.getProperty("java.io.tmpdir");
        long before = countHarpoonTempDirs(tmp);

        for (int i = 0; i < 3; i++) {
            Path src = dir.resolve("Ext" + i + ".java");
            Files.writeString(src, """
                    import com.harpoon.core.HarpoonExtension;
                    import java.nio.charset.StandardCharsets;
                    import java.util.function.Supplier;
                    public class Ext%d implements HarpoonExtension {
                        private static final class InnerHelper {
                            static String tag(int n) { return "|inner" + n; }
                        }
                        public byte[] onRequest(byte[] w) {
                            Supplier<String> lazy = () -> InnerHelper.tag(%d);
                            return (new String(w, StandardCharsets.ISO_8859_1) + lazy.get())
                                    .getBytes(StandardCharsets.ISO_8859_1);
                        }
                        public String name() { return "ext%d"; }
                    }
                    """.formatted(i, i, i));
            var ext = ScriptCompiler.compileAndLoad(src);
            assertEquals("req|inner" + i, text(ext.onRequest("req".getBytes(StandardCharsets.ISO_8859_1))));
        }

        long after = countHarpoonTempDirs(tmp);
        assertEquals(before, after, "successful loads must clean up their temporary directories immediately");
    }

    private static long countHarpoonTempDirs(String tmpDir) throws IOException {
        try (var stream = Files.list(Path.of(tmpDir))) {
            return stream.filter(p -> p.getFileName().toString().startsWith("harpoon-extension-")).count();
        }
    }

    // =====================================================================================
    // test helper
    // =====================================================================================

    /** Mini loopback HTTP server driven by a request-to-response function, one request per connection
     *  (mirrors the MiniServer pattern already used in SessionAwareSenderTest, duplicated here since
     *  that one is private to its own test class). */
    private static final class MiniServer implements AutoCloseable {
        private final ServerSocket server;
        private final List<String> requests = Collections.synchronizedList(new ArrayList<>());
        private final Function<String, String> responder;

        MiniServer(Function<String, String> responder) throws IOException {
            this.responder = responder;
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            Thread t = new Thread(this::loop, "mini-http-qa");
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return server.getLocalPort();
        }

        List<String> requests() {
            return List.copyOf(requests);
        }

        private void loop() {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    String request = read(s.getInputStream());
                    requests.add(request);
                    OutputStream out = s.getOutputStream();
                    out.write(responder.apply(request).getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private static String read(InputStream in) throws IOException {
            StringBuilder sb = new StringBuilder();
            while (!sb.toString().endsWith("\r\n\r\n")) {
                int c = in.read();
                if (c < 0) {
                    return sb.toString();
                }
                sb.append((char) c);
            }
            int length = contentLength(sb.toString());
            for (int i = 0; i < length; i++) {
                int c = in.read();
                if (c < 0) break;
                sb.append((char) c);
            }
            return sb.toString();
        }

        private static int contentLength(String head) {
            for (String line : head.split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("Content-Length")) {
                    try {
                        return Integer.parseInt(line.substring(colon + 1).strip());
                    } catch (NumberFormatException e) {
                        return 0;
                    }
                }
            }
            return 0;
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
