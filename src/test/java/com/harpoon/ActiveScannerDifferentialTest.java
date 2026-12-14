package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.FindingStore;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import com.harpoon.core.Upstream;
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
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The evidence-first checks that run through {@link com.harpoon.core.scan.DifferentialProbe} against a local stub:
 * open redirect, CORS origin reflection with credentials, and Host-header reflection. Every one uses an inert canary
 * host ({@code *.harpoon.invalid}, which never resolves) and must attach the proving exchanges as evidence.
 */
class ActiveScannerDifferentialTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;
    private final AtomicInteger quietHits = new AtomicInteger();
    private final AtomicInteger dynHits = new AtomicInteger();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        // /go: reflects the (controllable) "next" parameter straight into the Location header — an open redirect.
        server.createContext("/go", ex -> {
            String next = param(ex.getRequestURI().getRawQuery(), "next");
            if (next != null) {
                ex.getResponseHeaders().set("Location", next);
            }
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        // /api: reflects the request Origin into Access-Control-Allow-Origin and allows credentials.
        server.createContext("/api", ex -> {
            String origin = ex.getRequestHeaders().getFirst("Origin");
            if (origin != null) {
                ex.getResponseHeaders().set("Access-Control-Allow-Origin", origin);
                ex.getResponseHeaders().set("Access-Control-Allow-Credentials", "true");
            }
            respond(ex, 200, "ok");
        });
        // /reset: reflects the Host header into an absolute URL in the Location (reset-link poisoning shape).
        server.createContext("/reset", ex -> {
            String host = ex.getRequestHeaders().getFirst("Host");
            ex.getResponseHeaders().set("Location", "https://" + host + "/landing");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        // /quiet: a constant page with nothing to find; every request is counted (budget assertion).
        server.createContext("/quiet", ex -> {
            quietHits.incrementAndGet();
            respond(ex, 200, "ok");
        });
        // /dyn: a 2xx page whose size changes on every request, whatever the input.
        server.createContext("/dyn", ex -> respond(ex, 200, "a".repeat(300 * dynHits.incrementAndGet())));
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

    @Test
    void openRedirectIsConfirmedAndCarriesEvidence() throws Exception {
        List<Issue> issues = scan("/go?next=account");
        Issue redirect = issues.stream().filter(i -> i.title().startsWith("Open redirect")).findFirst().orElse(null);
        assertTrue(redirect != null, "expected an open-redirect finding: " + issues);
        assertFalse(redirect.evidence().isEmpty(), "the finding must carry baseline/mutation/control evidence");
        assertTrue(redirect.evidence().stream().anyMatch(e -> e.label().equals("baseline")),
                "baseline exchange must be attached: " + redirect.evidence());
    }

    @Test
    void corsOriginReflectionWithCredentialsIsHighSeverity() throws Exception {
        List<Issue> issues = scan("/api?x=1");
        Issue cors = issues.stream().filter(i -> i.title().equals("CORS origin reflection")).findFirst().orElse(null);
        assertTrue(cors != null, "expected a CORS origin-reflection finding: " + issues);
        assertEquals(Severity.HIGH, cors.severity(), "reflected Origin + credentials is high severity");
        assertFalse(cors.evidence().isEmpty());
        Issue.Evidence mutation = cors.evidence().stream().filter(e -> e.label().equals("mutation")).findFirst()
                .orElseThrow();
        assertTrue(new String(mutation.response(), StandardCharsets.ISO_8859_1).contains("t-origin.harpoon.invalid"),
                "the attached mutation is the exchange that echoed the injected Origin");
        assertTrue(cors.evidence().stream().anyMatch(e -> e.label().equals("control")), "control exchange attached");
    }

    @Test
    void aTargetWithNothingToFindCostsTheDocumentedMinimum() throws Exception {
        List<Issue> issues = scan("/quiet?x=1");
        assertTrue(issues.isEmpty(), "nothing to find: " + issues);
        // baseline 1 + reflection 2 + error 2 (single and double quote) + timing 12 (x=1 is numeric: three engines,
        // unquoted and quoted) + CORS 2 + Host 2: each differential check stops after its first control/treatment
        // round when there is no signal.
        assertEquals(21, quietHits.get(), "request budget for one quiet numeric parameter");
    }

    @Test
    void aPageThatChangesOnItsOwnIsNotReportedAsTraversal() throws Exception {
        List<Issue> issues = scan("/dyn?file=report.txt");
        assertFalse(issues.stream().anyMatch(i -> i.title().toLowerCase().contains("directory traversal")),
                "the control request changed just as much, so the size change proves nothing: " + issues);
    }

    @Test
    void hostHeaderReflectionIsConfirmed() throws Exception {
        List<Issue> issues = scan("/reset?x=1");
        assertTrue(issues.stream().anyMatch(i -> i.title().equals("Host header reflection")),
                "expected a Host-header reflection finding: " + issues);
    }

    @Test
    void activeEvidenceIsVisibleThroughTheFindingStore() {
        FindingStore store = FindingStore.inMemory();
        Issue issue = new Issue(Severity.MEDIUM, "Reflected parameter: q", "reflected", "127.0.0.1", "/p")
                .withEvidence(List.of(
                        new Issue.Evidence("baseline", "req-a".getBytes(StandardCharsets.UTF_8),
                                "res-a".getBytes(StandardCharsets.UTF_8), 5),
                        new Issue.Evidence("mutation", "req-b".getBytes(StandardCharsets.UTF_8),
                                "res-b".getBytes(StandardCharsets.UTF_8), 7)));
        FindingStore.Ingested r = store.ingest(issue, null);
        assertTrue(r != null && r.finding() != null, "ingest should return a finding");
        assertEquals(2, r.finding().evidence().size(), "both active-scan snapshots become finding evidence");
        assertEquals(List.of("baseline", "mutation"),
                r.finding().evidence().stream().map(com.harpoon.core.Finding.Evidence::label).toList(),
                "each snapshot keeps its role");
    }

    @Test
    void anOobFindingKeepsItsEventsWithTheMutationSnapshot() {
        com.harpoon.core.RequestSender sender = (host, p, tls, wire) -> java.util.concurrent.CompletableFuture.completedFuture(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
        long at = 1_793_664_000_000L;   // 2026-11-03T00:00:00Z
        List<com.harpoon.core.OobEvent> events = List.of(
                new com.harpoon.core.OobEvent("tok1", "http", "198.51.100.7:40000\r\nX-Injected: 1", at,
                        "GET /oob/tok1 HTTP/1.1\nCookie: sid=private"),
                new com.harpoon.core.OobEvent("tok1", "dns", "198.51.100.8", at + 1500, "tok1.oob.example A"));
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(sender, scope).withOob(() -> new FixedOob(events), "127.0.0.1");
        byte[] req = "GET /fetch?url=http://example.test/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", 9, "GET",
                "/fetch?url=http://example.test/", 0, req, null, 0);

        List<Issue> issues = scanner.scanBlocking(entry, com.harpoon.core.scan.ScanControl.politeDelay(0),
                List.of("GET"), 1_000);
        Issue oob = issues.stream().filter(i -> i.title().startsWith("Out-of-band")).findFirst()
                .orElseThrow(() -> new AssertionError("expected an OOB finding: " + issues));
        assertEquals(List.of("baseline", "mutation"), oob.evidence().stream().map(Issue.Evidence::label).toList());
        Issue.Evidence mutation = oob.evidence().get(1);
        assertTrue(URLDecoder.decode(new String(mutation.request(), StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8)
                .contains("url=http://127.0.0.1/oob/tok1"), "the mutation snapshot is the request that carried the OOB URL");
        assertEquals("2 OOB event(s)\n"
                + "HTTP from 198.51.100.7:40000  X-Injected: 1 at 2026-11-03T00:00:00Z\n"
                + "DNS from 198.51.100.8 at 2026-11-03T00:00:01.500Z", mutation.oobEvents(),
                "count, protocol, source address and time; one line per event");
        assertFalse(mutation.oobEvents().contains("sid=private"), "the callback's request is not copied");
        assertEquals("", oob.evidence().get(0).oobEvents(), "the baseline triggered nothing");

        com.harpoon.core.Finding f = FindingStore.inMemory().ingest(oob, null).finding();
        assertEquals(mutation.oobEvents(), f.evidence().get(1).oobEvents(), "the finding's snapshot carries the events");
        assertEquals("mutation", f.evidence().get(1).label());
    }

    /** An OOB backend that has already seen {@code events} for the token it hands out. */
    private record FixedOob(List<com.harpoon.core.OobEvent> events) implements com.harpoon.core.OobBackend {
        public void start() { }
        public void stop() { }
        public boolean isRunning() { return true; }
        public String baseDomain() { return "oob.example"; }
        public int dnsPort() { return 53; }
        public int httpPort() { return 80; }
        public String newToken() { return "tok1"; }
        public String dnsHost(String token) { return token + ".oob.example"; }
        public String httpUrl(String bindHost, String token) { return "http://" + bindHost + "/oob/" + token; }
        public List<com.harpoon.core.OobEvent> events(String token) { return "tok1".equals(token) ? events : List.of(); }
        public List<com.harpoon.core.OobEvent> allEvents() { return events; }
        public void clear() { }
    }

    private List<Issue> scan(String pathAndQuery) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        byte[] req = ("GET " + pathAndQuery + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port, "GET", pathAndQuery, 0,
                req, null, 0);
        return scanner.scan(entry).get(90, TimeUnit.SECONDS);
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
