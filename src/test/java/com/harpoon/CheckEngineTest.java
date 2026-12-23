package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Upstream;
import com.harpoon.core.check.CheckEngine;
import com.harpoon.core.check.CheckLoader;
import com.harpoon.core.check.CheckStore;
import com.harpoon.core.check.HCheck;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The check executors: passive matching on a stored response, and active probing + rate limit against a stub. */
class CheckEngineTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/go", ex -> {
            String next = param(ex.getRequestURI().getRawQuery(), "next");
            if (next != null) {
                ex.getResponseHeaders().set("Location", next);
            }
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/login", ex -> {
            ex.getResponseHeaders().set("Location", "/login?next=" + ex.getRequestURI().getRawQuery());
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/", ex -> respond(ex, 200, "ok"));
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    // ---- passive ----

    @Test
    void passiveDebugBannerMatchesAStoredResponse() {
        HCheck check = bundled("debug-banner");
        Entry entry = entry("/app", resp(200, "", "<h1>Werkzeug Debugger</h1> traceback..."));
        assertTrue(CheckEngine.runPassive(check, entry).isPresent(), "debug banner should be detected");

        Entry clean = entry("/app", resp(200, "", "<h1>welcome</h1>"));
        assertFalse(CheckEngine.runPassive(check, clean).isPresent(), "a clean page is not a finding");
    }

    @Test
    void passiveSecurityHeaderPolicyFlagsUnsafeInline() {
        HCheck check = bundled("security-header-value-policy");
        Entry weak = entry("/", resp(200, "Content-Security-Policy: default-src 'self' 'unsafe-inline'\r\n", "x"));
        assertTrue(CheckEngine.runPassive(check, weak).isPresent());
        Entry strong = entry("/", resp(200, "Content-Security-Policy: default-src 'self'\r\n", "x"));
        assertFalse(CheckEngine.runPassive(check, strong).isPresent());
    }

    // ---- active against the stub ----

    @Test
    void activeOpenRedirectReflectionIsDetected() {
        HCheck check = bundled("open-redirect-reflection");
        Entry entry = entry("/go?next=home", null);
        List<Issue> issues = new CheckEngine().runActive(check, entry, sender(entry), false);
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("Open redirect")),
                "the reflected canary should be found: " + issues);
        assertTrue(issues.stream().anyMatch(i -> !i.evidence().isEmpty()), "the finding carries evidence");
    }

    @Test
    void activeRequestBudgetIsRespected() {
        // maxRequests 3: baseline + one point's mutation + control, then the budget stops the next point.
        HCheck check = CheckLoader.parse("""
                { "format":1, "id":"never", "name":"never matches", "severity":"low", "type":"active", "safe":true,
                  "rate": { "requestsPerSecond": 10, "maxRequests": 3 },
                  "active": { "mutation":"{{random}}", "control":"{{value}}",
                              "match": { "header":"X-Not-Present" } } }
                """, "never.hcheck.json");
        Entry entry = entry("/?a=1&b=2", null);   // two insertion points
        AtomicInteger calls = new AtomicInteger();
        CheckEngine.Sender counting = wire -> {
            calls.incrementAndGet();
            return upstream.send(entry.host(), entry.port(), entry.tls(), wire);
        };
        long t0 = System.nanoTime();
        CheckEngine.ActiveRun run = new CheckEngine().run(check, entry, counting, false, () -> false);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        assertEquals(3, calls.get(), "exactly the budget of 3 is sent, then the run stops");
        assertEquals(3, run.requests());
        assertTrue(run.skipped() != null && run.skipped().contains("budget"), run.skipped());
        assertTrue(ms >= 290, "3 requests at 10/s take at least 300 ms, took " + ms);
    }

    @Test
    void unsafeChecksAndStateChangingMethodsNeedTheOptIn() {
        HCheck unsafe = CheckLoader.parse(NEVER.replace("\"safe\":true", "\"safe\":false"), "u.hcheck.json");
        Entry get = entry("/?a=1", null);
        AtomicInteger calls = new AtomicInteger();
        CheckEngine.Sender counting = wire -> {
            calls.incrementAndGet();
            return upstream.send(get.host(), get.port(), get.tls(), wire);
        };
        CheckEngine.ActiveRun skipped = new CheckEngine().run(unsafe, get, counting, false, () -> false);
        assertEquals(0, calls.get(), "an unsafe check sends nothing without the opt-in");
        assertTrue(skipped.skipped().contains("not marked safe"), skipped.skipped());

        HCheck safe = CheckLoader.parse(NEVER, "s.hcheck.json");
        for (String method : new String[] {"POST", "PUT", "DELETE", "PATCH"}) {
            Entry e = entry(method, "/transfer?to=alice", null);
            CheckEngine.ActiveRun r = new CheckEngine().run(safe, e, counting, false, () -> false);
            assertEquals(0, calls.get(), "a safe check must not re-send a " + method);
            assertTrue(r.skipped().contains(method), r.skipped());
        }
        new CheckEngine().run(unsafe, get, counting, true, () -> false);
        assertTrue(calls.get() >= 3, "with the opt-in it runs: " + calls.get());
    }

    @Test
    void slowRequestsDoNotUseUpTheTimeForCallbacks() {
        HCheck check = CheckLoader.parse("""
                { "format":1, "id":"oob", "name":"oob", "severity":"high", "type":"active", "safe":true,
                  "rate": { "requestsPerSecond": 10 },
                  "active": { "mutation":"{{oob}}", "match": { "oob": true } } }
                """, "oob.hcheck.json");
        Entry entry = entry("/?a=1&b=2&c=3&d=4", null);
        java.util.concurrent.atomic.AtomicBoolean lastPoint = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicLong sent = new java.util.concurrent.atomic.AtomicLong();
        CheckEngine.Oob listener = new CheckEngine.Oob() {
            private int n;
            @Override public String newToken() { return "t" + ++n; }
            @Override public String url(String token) { return "http://oob.test/" + token; }
            // Only the last point calls back, and not at once.
            @Override public boolean hit(String token) {
                return lastPoint.get() && System.nanoTime() - sent.get() > 100_000_000L;
            }
        };
        CheckEngine.Sender slow = wire -> {
            if (!new String(wire, StandardCharsets.ISO_8859_1).contains("d=4")) lastPoint.set(true);
            try {
                Thread.sleep(150);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            sent.set(System.nanoTime());
            return upstream.send(entry.host(), entry.port(), entry.tls(), wire);
        };
        CheckEngine.ActiveRun run = new CheckEngine(() -> listener, 200, 1000).run(check, entry, slow, false, () -> false);
        assertEquals(1, run.issues().size(), "the callback of the last point is waited for: " + run);
    }

    @Test
    void aRunCanBeCancelledMidway() {
        HCheck check = CheckLoader.parse(NEVER, "c.hcheck.json");
        Entry entry = entry("/?a=1&b=2&c=3&d=4", null);
        AtomicInteger calls = new AtomicInteger();
        CheckEngine.Sender counting = wire -> {
            calls.incrementAndGet();
            return upstream.send(entry.host(), entry.port(), entry.tls(), wire);
        };
        CheckEngine.ActiveRun run = new CheckEngine().run(check, entry, counting, false, () -> calls.get() >= 2);
        assertEquals(2, calls.get(), "nothing is sent after the cancel flag turns true");
        assertEquals("cancelled", run.skipped());
    }

    @Test
    void oneFailedRequestKeepsTheFindingsAlreadyMade() {
        HCheck check = bundled("open-redirect-reflection");
        Entry entry = entry("/go?next=home&z=1", null);
        AtomicInteger calls = new AtomicInteger();
        CheckEngine.Sender flaky = wire -> calls.incrementAndGet() == 4       // the first request of the 2nd point
                ? java.util.concurrent.CompletableFuture.failedFuture(new java.io.IOException("reset"))
                : upstream.send(entry.host(), entry.port(), entry.tls(), wire);
        CheckEngine.ActiveRun run = new CheckEngine().run(check, entry, flaky, false, () -> false);
        assertEquals(1, run.issues().size(), "the finding on 'next' survives the failure on 'z': " + run);
    }

    @Test
    void evidenceIsTheRequestThatWasSentAndPlaceholdersExpandOnce() {
        HCheck check = CheckLoader.parse("""
                { "format":1, "id":"echo", "name":"echo", "severity":"low", "type":"active", "safe":true,
                  "active": { "mutation":"{{value}}-{{random}}", "control":"{{value}}",
                              "match": { "header":"Location", "matches":"-hc[0-9a-f]+$" } } }
                """, "echo.hcheck.json");
        // The original value itself looks like a template: it must travel as data.
        Entry entry = entry("/go?next=%7B%7Brandom%7D%7D", null);
        List<Issue> issues = new CheckEngine().runActive(check, entry, sender(entry), false);
        assertEquals(1, issues.size(), issues.toString());
        Issue.Evidence mutation = issues.get(0).evidence().get(1);
        String sent = new String(mutation.request(), StandardCharsets.ISO_8859_1);
        assertTrue(sent.matches("(?s)GET /go\\?next=%7B%7Brandom%7D%7D-hc[0-9a-f]+ HTTP/1\\.1.*"), sent);
        assertTrue(mutation.response() != null && new String(mutation.response(), StandardCharsets.ISO_8859_1)
                .contains("{{random}}-hc"), "the evidence carries the response to the request that was sent");
    }

    @Test
    void oobCheckFiresOnACallbackAndItsWaitIsBounded() {
        HCheck check = CheckLoader.parse("""
                { "format":1, "id":"oob", "name":"oob", "severity":"high", "type":"active", "safe":true,
                  "active": { "mutation":"{{oob}}", "match": { "oob": true } } }
                """, "oob.hcheck.json");
        Entry entry = entry("/?u=x&v=y", null);
        java.util.Set<String> requested = java.util.concurrent.ConcurrentHashMap.newKeySet();
        CheckEngine.Sender recording = wire -> {
            String line = new String(wire, StandardCharsets.ISO_8859_1);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("u=http%3A%2F%2Foob.test%2F(t\\d+)").matcher(line);
            if (m.find()) {
                requested.add(m.group(1));     // the "target" calls back only for the u parameter
            }
            return upstream.send(entry.host(), entry.port(), entry.tls(), wire);
        };
        AtomicInteger tokens = new AtomicInteger();
        CheckEngine.Oob oob = new CheckEngine.Oob() {
            public String newToken() { return "t" + tokens.incrementAndGet(); }
            public String url(String token) { return "http://oob.test/" + token; }
            public boolean hit(String token) { return requested.contains(token); }
        };
        long t0 = System.nanoTime();
        CheckEngine.ActiveRun run = new CheckEngine(() -> oob, 300, 400).run(check, entry, recording, false, () -> false);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        assertEquals(1, run.issues().size(), "only the parameter that called back is a finding: " + run);
        assertTrue(ms < 5_000, "the wait for the silent parameter is bounded, took " + ms);

        CheckEngine.ActiveRun none = new CheckEngine().run(check, entry, recording, false, () -> false);
        assertEquals(0, none.requests(), "without a listener an OOB check sends nothing");
        assertTrue(none.skipped().contains("out-of-band"), none.skipped());
    }

    @Test
    void bundledOpenRedirectIgnoresASameSiteRedirectThatOnlyCarriesTheCanary() {
        HCheck check = bundled("open-redirect-reflection");
        Entry entry = entry("/login?next=home", null);       // answers Location: /login?next=<value>
        assertTrue(new CheckEngine().runActive(check, entry, sender(entry), false).isEmpty());
    }

    private static final String NEVER = """
            { "format":1, "id":"never", "name":"never matches", "severity":"low", "type":"active", "safe":true,
              "rate": { "requestsPerSecond": 10 },
              "active": { "mutation":"{{random}}", "control":"{{value}}",
                          "match": { "header":"X-Not-Present" } } }
            """;

    // ---- helpers ----

    private CheckEngine.Sender sender(Entry entry) {
        return wire -> upstream.send(entry.host(), entry.port(), entry.tls(), wire);
    }

    private static HCheck bundled(String id) {
        return CheckStore.discover(null, null).all().stream()
                .filter(l -> l.ok() && l.id().equals(id)).findFirst().orElseThrow().check();
    }

    private Entry entry(String pathAndQuery, byte[] response) {
        return entry("GET", pathAndQuery, response);
    }

    private Entry entry(String method, String pathAndQuery, byte[] response) {
        byte[] req = (method + " " + pathAndQuery + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port, method, pathAndQuery, 200, req,
                response, 0);
    }

    private static byte[] resp(int status, String headers, String body) {
        int len = body.getBytes(StandardCharsets.UTF_8).length;
        return ("HTTP/1.1 " + status + " X\r\n" + headers + "Content-Length: " + len + "\r\n\r\n" + body)
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String param(String rawQuery, String name) {
        if (rawQuery == null) {
            return null;
        }
        for (String piece : rawQuery.split("&")) {
            int eq = piece.indexOf('=');
            if (eq > 0 && piece.substring(0, eq).equals(name)) {
                return URLDecoder.decode(piece.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static void respond(HttpExchange ex, int status, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
