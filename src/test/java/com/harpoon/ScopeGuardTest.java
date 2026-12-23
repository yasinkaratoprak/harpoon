package com.harpoon;

import com.harpoon.core.AccessControlChecker;
import com.harpoon.core.ActiveScanner;
import com.harpoon.core.AuditLog;
import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Identity;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.Macro;
import com.harpoon.core.RequestPipeline;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.TokenAnalyzerEngine;
import com.harpoon.graphql.GraphQlTransport;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The central scope guard against a local server: every traffic path is refused in BLOCK mode and goes out in OFF
 * mode, decisions are audited append-only, the mode is persisted per project, and Scope understands IPv6.
 *
 * <p>The target is 127.0.0.1 and the project's Scope (the guard's) never contains it. Engines that have their
 * own scope gate (Token Analyzer, scanner, crawler, access check) get a separate Scope that does, so the test shows the
 * sender layer refusing what the engine itself would have sent.
 */
class ScopeGuardTest {

    @TempDir
    Path tmp;

    private HttpServer server;
    private int port;
    private final AtomicInteger hits = new AtomicInteger();
    private Engine engine;
    private Scope engineGate;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            hits.incrementAndGet();
            byte[] b = ("<html><a href=\"/next\">n</a>token=" + System.nanoTime() + "</html>").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        engine.scope.add("in-scope.example");
        engineGate = new Scope();
        engineGate.add("127.0.0.1");
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        server.stop(0);
    }

    private byte[] get(String path) {
        return ("GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private Entry entry(String path) {
        return new Entry(1, 0, false, "127.0.0.1", port, "GET", path, 200, get(path), null, 0);
    }

    /** Runs {@code path} once in BLOCK and once in OFF and checks the server only saw traffic in OFF. */
    private void blockedThenAllowed(ScopeGuard.Source expected, ThrowingRunnable path) throws Exception {
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        hits.set(0);
        long blockedBefore = engine.scopeGuard.blockedCount();
        try {
            path.run();
        } catch (Exception | AssertionError ignored) {
            // the blocked path may fail any way it likes, it just must not reach the server
        }
        assertEquals(0, hits.get(), expected + " traffic must be refused in BLOCK mode");
        assertTrue(engine.scopeGuard.blockedCount() > blockedBefore, "the block must be counted");
        List<AuditLog.Record> rows = engine.audit.query(new AuditLog.Filter(expected.name(), "BLOCK", null), 10).get(5, TimeUnit.SECONDS);
        assertFalse(rows.isEmpty(), "a BLOCK row for " + expected + " must be audited");

        engine.scopeGuard.setMode(ScopeGuard.Mode.OFF);
        hits.set(0);
        path.run();
        assertTrue(hits.get() > 0, expected + " traffic must go out in OFF mode");
    }

    @FunctionalInterface
    interface ThrowingRunnable {
        void run() throws Exception;
    }

    // ---- one test per enforced path ----

    @Test
    void requesterPipelineAndDirectSenderAreGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.REQUESTER, () -> engine.pipeline.send(RequestPipeline.Source.REQUESTER,
                RequestPipeline.Options.defaults(RequestPipeline.Source.REQUESTER), "127.0.0.1", port, false, get("/r"), 0)
                .get(10, TimeUnit.SECONDS));
        blockedThenAllowed(ScopeGuard.Source.REQUESTER,
                () -> engine.upstreamFor(ScopeGuard.Source.REQUESTER).send("127.0.0.1", port, false, get("/r2")).get(10, TimeUnit.SECONDS));
    }

    @Test
    void blockedSendFailsWithAClearMessage() {
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        Throwable err = assertThrows(Exception.class, () -> engine.senderFor(ScopeGuard.Source.REQUESTER)
                .send("127.0.0.1", port, false, get("/m")).get(5, TimeUnit.SECONDS)).getCause();
        assertInstanceOf(ScopeGuard.BlockedException.class, err);
        assertTrue(err.getMessage().startsWith("Blocked: host is out of scope"), err.getMessage());
    }

    @Test
    void fuzzerIsGuarded() throws Exception {
        FuzzerTemplate template = FuzzerTemplate.parse("GET /i?q=§a§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        blockedThenAllowed(ScopeGuard.Source.FUZZER, () -> {
            CountDownLatch done = new CountDownLatch(1);
            FuzzerEngine.run(engine.senderFor(ScopeGuard.Source.FUZZER), "127.0.0.1", port, false, template,
                    StandardCharsets.UTF_8, List.of(List.of("x"), List.of("y")), 1, r -> { }, done::countDown);
            assertTrue(done.await(10, TimeUnit.SECONDS));
        });
        // The pipeline view Fuzzer uses when Rewrite Rules / extensions are on.
        blockedThenAllowed(ScopeGuard.Source.FUZZER, () -> engine.pipeline.asSender(RequestPipeline.Source.FUZZER,
                        RequestPipeline.Options.defaults(RequestPipeline.Source.FUZZER))
                .send("127.0.0.1", port, false, get("/i2")).get(10, TimeUnit.SECONDS));
    }

    @Test
    void tokenAnalyzerIsGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.TOKEN_ANALYZER, () -> TokenAnalyzerEngine.run(engine.upstreamFor(ScopeGuard.Source.TOKEN_ANALYZER),
                engineGate, "127.0.0.1", port, false, get("/s"), Pattern.compile("token=(\\d+)"), 3).get(20, TimeUnit.SECONDS));
    }

    @Test
    void activeScannerIsGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.SCANNER, () -> new ActiveScanner(engine.senderFor(ScopeGuard.Source.SCANNER), engineGate)
                .scan(entry("/a?q=1")).get(30, TimeUnit.SECONDS));
    }

    @Test
    void crawlerIsGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.CRAWLER, () -> {
            CountDownLatch done = new CountDownLatch(1);
            CrawlerEngine.crawl(engine.senderFor(ScopeGuard.Source.CRAWLER), engineGate, "127.0.0.1", port, false, "/",
                    new CrawlerEngine.Options(2, 1), e -> { }, d -> { }, done::countDown);
            assertTrue(done.await(15, TimeUnit.SECONDS));
        });
    }

    @Test
    void accessCheckIsGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.ACCESS_CHECK, () -> new AccessControlChecker(engine.senderFor(ScopeGuard.Source.ACCESS_CHECK), engineGate)
                .check(entry("/ac"), List.of(new Identity("guest", ""))).get(20, TimeUnit.SECONDS));
    }

    @Test
    void macrosAreGuardedAsMacro() throws Exception {
        Macro m = new Macro("login", List.of(new Macro.Step(new String(get("/login"), StandardCharsets.ISO_8859_1), null, null)));
        blockedThenAllowed(ScopeGuard.Source.MACRO, () -> m.run(engine.upstreamFor(ScopeGuard.Source.MACRO), "127.0.0.1", port, false));
    }

    @Test
    void untaggedSendsCountAsOtherAndAreStillGuarded() throws Exception {
        blockedThenAllowed(ScopeGuard.Source.OTHER, () -> engine.upstream.send("127.0.0.1", port, false, get("/o")).get(10, TimeUnit.SECONDS));
        blockedThenAllowed(ScopeGuard.Source.OTHER, () -> engine.sender.send("127.0.0.1", port, false, get("/o2")).get(10, TimeUnit.SECONDS));
    }

    @Test
    void graphQlTransportHasItsOwnUpstreamAndIsStillGuarded() throws Exception {
        try (GraphQlTransport t = new GraphQlTransport(engine.upstreamProxy(), engine.scopeGuard)) {
            blockedThenAllowed(ScopeGuard.Source.OTHER, () -> t.send("127.0.0.1", port, false, get("/g")).get(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void proxyTrafficIsOnlyBlockedWhenAskedFor() throws Exception {
        int proxyPort;
        try (ServerSocket s = new ServerSocket(0)) {
            proxyPort = s.getLocalPort();
        }
        engine.startProxy("127.0.0.1", proxyPort);

        // BLOCK without "block proxy traffic": the browser still gets through, the request is audited as WARN.
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        hits.set(0);
        assertEquals(200, viaProxy(proxyPort, "/p1"));
        assertEquals(1, hits.get());
        assertFalse(engine.audit.query(new AuditLog.Filter("PROXY", "WARN", null), 10).get(5, TimeUnit.SECONDS).isEmpty());

        // BLOCK with it: refused before the target is contacted.
        engine.scopeGuard.setBlockProxyTraffic(true);
        hits.set(0);
        assertEquals(502, viaProxy(proxyPort, "/p2"));
        assertEquals(0, hits.get());
        assertFalse(engine.audit.query(new AuditLog.Filter("PROXY", "BLOCK", null), 10).get(5, TimeUnit.SECONDS).isEmpty());

        // A WebSocket upgrade through the proxy goes through WebSocketTunnel, which is guarded too.
        hits.set(0);
        viaProxyRaw(proxyPort, "GET http://127.0.0.1:" + port + "/ws HTTP/1.1\r\nHost: 127.0.0.1:" + port
                + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n");
        assertEquals(0, hits.get(), "a blocked WebSocket upgrade must not reach the target");

        // OFF: today's behaviour.
        engine.scopeGuard.setMode(ScopeGuard.Mode.OFF);
        hits.set(0);
        assertEquals(200, viaProxy(proxyPort, "/p3"));
        assertEquals(1, hits.get());
        hits.set(0);
        viaProxyRaw(proxyPort, "GET http://127.0.0.1:" + port + "/ws HTTP/1.1\r\nHost: 127.0.0.1:" + port
                + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n");
        long end = System.currentTimeMillis() + 3000;
        while (hits.get() == 0 && System.currentTimeMillis() < end) {
            Thread.sleep(20);
        }
        assertEquals(1, hits.get(), "with the guard off the WebSocket handshake reaches the target");
    }

    private int viaProxy(int proxyPort, String path) throws Exception {
        String head = viaProxyRaw(proxyPort, "GET http://127.0.0.1:" + port + path + " HTTP/1.1\r\nHost: 127.0.0.1:"
                + port + "\r\nConnection: close\r\n\r\n");
        String[] first = head.split("\r\n", 2)[0].split(" ");
        return first.length > 1 ? Integer.parseInt(first[1]) : -1;
    }

    private static String viaProxyRaw(int proxyPort, String request) throws Exception {
        try (Socket s = new Socket("127.0.0.1", proxyPort)) {
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            out.write(request.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            InputStream in = s.getInputStream();
            StringBuilder sb = new StringBuilder();
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    sb.append(new String(buf, 0, n, StandardCharsets.ISO_8859_1));
                    if (sb.indexOf("\r\n\r\n") >= 0) {
                        break;
                    }
                }
            } catch (java.net.SocketTimeoutException | java.net.SocketException ignored) {
                // closed or silent: the caller looks at what arrived
            }
            return sb.toString();
        }
    }

    // ---- decisions, overrides, audit ----

    @Test
    void decisionMatrix() throws Exception {
        AuditLog audit = AuditLog.inMemory();
        Scope scope = new Scope();
        scope.add("in.example");
        ScopeGuard g = ScopeGuard.inMemory(scope, audit);

        assertEquals(ScopeGuard.Verdict.ALLOW, g.check(ScopeGuard.Source.REQUESTER, "out.example", 80, null).verdict());
        g.setMode(ScopeGuard.Mode.WARN);
        assertEquals(ScopeGuard.Verdict.ALLOW, g.check(ScopeGuard.Source.REQUESTER, "in.example", 80, null).verdict());
        assertEquals(ScopeGuard.Verdict.WARN, g.check(ScopeGuard.Source.REQUESTER, "out.example", 80, null).verdict());
        g.setMode(ScopeGuard.Mode.BLOCK);
        assertEquals(ScopeGuard.Verdict.BLOCK, g.check(ScopeGuard.Source.FUZZER, "out.example", 80, null).verdict());
        assertEquals(ScopeGuard.Verdict.WARN, g.check(ScopeGuard.Source.PROXY, "out.example", 80, null).verdict());
        g.setBlockProxyTraffic(true);
        assertEquals(ScopeGuard.Verdict.BLOCK, g.check(ScopeGuard.Source.PROXY, "out2.example", 80, null).verdict());
        ScopeGuard.Decision o = g.check(ScopeGuard.Source.REQUESTER, "out.example", 443, "client asked for a one-off check");
        assertEquals(ScopeGuard.Verdict.OVERRIDE, o.verdict());
        assertTrue(o.allowed());

        List<AuditLog.Record> rows = audit.query(AuditLog.Filter.ALL, 100).get(5, TimeUnit.SECONDS);
        assertEquals(List.of("OVERRIDE", "BLOCK", "WARN", "BLOCK", "WARN"), rows.stream().map(AuditLog.Record::decision).toList(),
                "in-scope and OFF decisions are not audited; newest first");
        AuditLog.Record ov = rows.get(0);
        assertEquals("client asked for a one-off check", ov.overrideReason());
        assertEquals("REQUESTER", ov.source());
        assertEquals(443, ov.port());
        assertEquals("BLOCK", ov.mode());
        assertNull(ov.entryId());
        assertEquals(2, g.blockedCount());
        assertEquals(2, g.warnedCount());
        assertEquals(1, g.overriddenCount());
    }

    @Test
    void oneShotOverrideLetsExactlyOneRequestThrough() throws Exception {
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        RequestSender requester = engine.senderFor(ScopeGuard.Source.REQUESTER);
        assertThrows(IllegalArgumentException.class, () -> ScopeGuard.withOverride("  ", () -> null));
        hits.set(0);
        byte[] res = ScopeGuard.withOverride("verified with the owner", () -> requester.send("127.0.0.1", port, false, get("/ov")))
                .get(10, TimeUnit.SECONDS);
        assertTrue(new String(res, StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 200"));
        assertEquals(1, hits.get());
        assertThrows(Exception.class, () -> requester.send("127.0.0.1", port, false, get("/ov2")).get(5, TimeUnit.SECONDS));
        assertEquals(1, hits.get(), "the override is consumed by the first request");
        AuditLog.Record row = engine.audit.query(new AuditLog.Filter(null, "OVERRIDE", null), 5).get(5, TimeUnit.SECONDS).get(0);
        assertEquals("verified with the owner", row.overrideReason());
        assertEquals("REQUESTER", row.source());
    }

    @Test
    void auditIsAppendOnly() throws Exception {
        for (Method m : AuditLog.class.getMethods()) {
            if (m.getDeclaringClass() != AuditLog.class || Modifier.isStatic(m.getModifiers())) {
                continue;
            }
            String n = m.getName().toLowerCase();
            assertFalse(n.contains("update") || n.contains("delete") || n.contains("remove") || n.contains("clear")
                    || n.startsWith("set") || n.contains("truncate"), "AuditLog must not offer " + m.getName());
        }
        Path db = tmp.resolve("audit-test").resolve(AuditLog.FILE_NAME);
        AuditLog audit = AuditLog.open(db);
        audit.append(1, "REQUESTER", "x.example", 80, "BLOCK", "BLOCK", null, null);
        audit.flush();
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            assertThrows(SQLException.class, () -> s.executeUpdate("UPDATE audit SET decision='ALLOW'"));
            assertThrows(SQLException.class, () -> s.executeUpdate("DELETE FROM audit"));
        }
        assertEquals(1, audit.query(AuditLog.Filter.ALL, 10).get(5, TimeUnit.SECONDS).size());
        audit.close();
    }

    @Test
    void csvExportGuardsAgainstFormulas() {
        String csv = AuditLog.toCsv(List.of(new AuditLog.Record(1, 0, "REQUESTER", "=cmd|' /C calc'!A0", 80, "OVERRIDE",
                "BLOCK", "+SUM(A1)", null)));
        assertTrue(csv.contains("\"'=cmd|' /C calc'!A0\""), csv);
        assertTrue(csv.contains("\"'+SUM(A1)\""), csv);
    }

    @Test
    void proxyAuditRowsAreCoalescedPerHost() throws Exception {
        AuditLog audit = AuditLog.inMemory();
        ScopeGuard g = ScopeGuard.inMemory(new Scope(), audit);
        g.setMode(ScopeGuard.Mode.WARN);
        for (int i = 0; i < 50; i++) {
            g.check(ScopeGuard.Source.PROXY, "cdn.example", 443, null);
        }
        g.check(ScopeGuard.Source.REQUESTER, "cdn.example", 443, null);
        g.check(ScopeGuard.Source.REQUESTER, "cdn.example", 443, null);
        assertEquals(51 + 1, g.warnedCount());
        assertEquals(3, audit.query(AuditLog.Filter.ALL, 100).get(5, TimeUnit.SECONDS).size(),
                "50 proxy requests to one host -> one row; every tool request has its own row");
    }

    @Test
    void modeIsPersistedPerProject() throws Exception {
        Path file = tmp.resolve("p1").resolve(ScopeGuard.FILE_NAME);
        ScopeGuard g = ScopeGuard.loadOrCreate(new Scope(), AuditLog.inMemory(), file);
        assertEquals(ScopeGuard.Mode.OFF, g.mode(), "the default is OFF");
        g.setMode(ScopeGuard.Mode.BLOCK);
        g.setBlockProxyTraffic(true);
        ScopeGuard again = ScopeGuard.loadOrCreate(new Scope(), AuditLog.inMemory(), file);
        assertEquals(ScopeGuard.Mode.BLOCK, again.mode());
        assertTrue(again.blockProxyTraffic());
        assertEquals(ScopeGuard.Mode.OFF, ScopeGuard.loadOrCreate(new Scope(), null, tmp.resolve("p2").resolve(ScopeGuard.FILE_NAME)).mode(),
                "another project keeps its own mode");
        Files.writeString(file, "mode=nonsense\n");
        assertEquals(ScopeGuard.Mode.OFF, ScopeGuard.loadOrCreate(new Scope(), null, file).mode());
    }

    // ---- IPv6 in Scope ----

    @Test
    void ipv6LiteralsAndCidrMatch() {
        Scope s = new Scope();
        s.add("2001:db8::/32");
        s.add("[::1]");
        s.add("fe80::1");
        assertTrue(s.contains("2001:db8::1"));
        assertTrue(s.contains("[2001:0db8:0000:0000:0000:0000:0000:00ff]"), "compressed and expanded forms are the same address");
        assertTrue(s.contains("2001:DB8:FFFF::"));
        assertFalse(s.contains("2001:db9::1"));
        assertTrue(s.contains("::1"));
        assertTrue(s.contains("0:0:0:0:0:0:0:1"));
        assertTrue(s.contains("fe80::1%eth0"), "a zone id does not change the address");
        assertFalse(s.contains("fe80::2"));
        assertFalse(s.contains("example.com"));

        Scope narrow = new Scope();
        narrow.add("2001:db8:1:2::/64");
        assertTrue(narrow.contains("2001:db8:1:2:ffff::1"));
        assertFalse(narrow.contains("2001:db8:1:3::1"));
        Scope all = new Scope();
        all.add("::/0");
        assertTrue(all.contains("abcd::1"));
        assertFalse(all.contains("10.0.0.1"), "an IPv6 rule never matches an IPv4 host");

        Scope mapped = new Scope();
        mapped.add("::ffff:10.0.0.0/120");
        assertTrue(mapped.contains("::ffff:10.0.0.7"));
        assertFalse(mapped.contains("::ffff:10.0.1.7"));
    }

    @Test
    void ipv6RulesValidateAndDomainRulesNeverMatchIpv6Hosts() {
        assertTrue(Scope.isValidRule("2001:db8::/32"));
        assertTrue(Scope.isValidRule("[::1]"));
        assertTrue(Scope.isValidRule("::1"));
        assertFalse(Scope.isValidRule("2001:db8::/129"));
        assertFalse(Scope.isValidRule("2001:db8:::1"));
        assertTrue(Scope.isValidRule("10.0.0.0/24"));
        Scope s = new Scope();
        s.add("db8");
        s.add("1");
        assertFalse(s.contains("2001:db8::1"));
        assertFalse(s.contains("::1"));
    }

    @Test
    void oldScopeFilesStayReadableAndIpv6RulesRoundTrip() throws Exception {
        Path file = tmp.resolve("scope.txt");
        Files.writeString(file, "example.com\n*.corp.example\n10.0.0.0/24\n192.168.1.5\n\n  UPPER.Example  \n");
        Scope old = Scope.loadOrCreate(file);
        assertTrue(old.contains("www.example.com"));
        assertTrue(old.contains("a.corp.example"));
        assertFalse(old.contains("corp.example"));
        assertTrue(old.contains("10.0.0.99"));
        assertTrue(old.contains("192.168.1.5"));
        assertTrue(old.contains("upper.example"));
        old.add("[2001:db8::]/48");
        old.save(file);
        Scope again = Scope.loadOrCreate(file);
        assertTrue(again.contains("2001:db8:0:1::5"));
        assertTrue(again.rules().contains("2001:db8::/48"), "brackets are only input sugar: " + again.rules());
        assertTrue(again.contains("www.example.com"));
    }

    @Test
    void aCarriedOverrideLetsOnlyOneOfTwoConcurrentRequestsOut() throws Exception {
        ScopeGuard g = ScopeGuard.inMemory(new Scope(), null);
        g.setMode(ScopeGuard.Mode.BLOCK);
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            for (int i = 0; i < 20_000; i++) {
                ScopeGuard.Carried carried = ScopeGuard.withOverride("approved once", ScopeGuard::carry);
                var start = new java.util.concurrent.CyclicBarrier(2);
                java.util.concurrent.Callable<Boolean> send = () -> {
                    start.await(30, TimeUnit.SECONDS);
                    return carried.run(ScopeGuard.Source.REQUESTER, () -> g.checkCurrent("out.example", 80)).allowed();
                };
                var a = pool.submit(send);
                var b = pool.submit(send);
                assertTrue(a.get(30, TimeUnit.SECONDS) ^ b.get(30, TimeUnit.SECONDS), "exactly one request goes out, round " + i);
                assertFalse(carried.hasOverride());
            }
        }
    }
}
