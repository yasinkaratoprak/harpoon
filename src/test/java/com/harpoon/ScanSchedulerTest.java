package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.Upstream;
import com.harpoon.core.check.CheckLoader;
import com.harpoon.core.check.HCheck;
import com.harpoon.core.scan.ScanJob;
import com.harpoon.core.scan.ScanJobStore;
import com.harpoon.core.scan.ScanProfile;
import com.harpoon.core.scan.ScanScheduler;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Scan queue against a local server: per-host rate, pause/resume/cancel latency, budget, scope gate, restart. */
class ScanSchedulerTest {

    @TempDir
    Path tmp;

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;
    private final List<Long> hits = new CopyOnWriteArrayList<>();
    private final List<ScanScheduler> open = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            hits.add(System.nanoTime());
            byte[] b = "<html>ok</html>".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterEach
    void tearDown() {
        open.forEach(ScanScheduler::close);
        server.stop(0);
        group.shutdownGracefully();
    }

    private ScanScheduler scheduler(ScanJobStore store, Scope scope) {
        ScanScheduler s = new ScanScheduler(store, scope, upstream, 2);
        open.add(s);
        return s;
    }

    private Scope scope() {
        Scope s = new Scope();
        s.add("127.0.0.1");
        return s;
    }

    private Entry entry(String query) {
        byte[] req = ("GET /test?" + query + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port, "GET", "/test?" + query, 200, req, null, 0);
    }

    private static void await(BooleanSupplier cond, long millis, String what) throws Exception {
        long end = System.nanoTime() + millis * 1_000_000L;
        while (!cond.getAsBoolean()) {
            if (System.nanoTime() > end) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    private ScanJob.State state(ScanScheduler s, long id) {
        return s.job(id).orElseThrow().state();
    }

    @Test
    void perHostRateLimitIsHeldAgainstALocalServer() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        // 10 req/s, burst 1 -> one request at least every 100 ms, even with two jobs sharing the host.
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(10, 1).withBudget(14);
        ScanJob a = s.submitScan("a", profile, List.of(entry("a=1&b=2&c=3&d=4&e=5")), false).get(5, TimeUnit.SECONDS);
        ScanJob b = s.submitScan("b", profile, List.of(entry("f=1&g=2&h=3&i=4&j=5")), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, a.id()).terminal() && state(s, b.id()).terminal(), 20_000, "both jobs to finish");

        List<Long> times = new ArrayList<>(hits);
        Collections.sort(times);
        assertTrue(times.size() >= 20, "expected both budgets to be used, got " + times.size());
        long minGapMs = Long.MAX_VALUE;
        for (int i = 1; i < times.size(); i++) {
            minGapMs = Math.min(minGapMs, (times.get(i) - times.get(i - 1)) / 1_000_000L);
        }
        assertTrue(minGapMs >= 80, "requests to one host must be >= ~100 ms apart, closest pair was " + minGapMs + " ms");
        long spanMs = (times.get(times.size() - 1) - times.get(0)) / 1_000_000L;
        assertTrue(spanMs >= (times.size() - 1) * 80L, "rate too high: " + times.size() + " requests in " + spanMs + " ms");
    }

    @Test
    void burstGoesBackToBackAndThenTheRateApplies() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        // 2 req/s with a burst of 4: four requests at once, then one every 500 ms.
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(2, 4).withBudget(8);
        ScanJob j = s.submitScan("burst", profile, List.of(entry("a=1&b=2&c=3&d=4&e=5")), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 20_000, "job to finish");
        List<Long> times = new ArrayList<>(hits);
        Collections.sort(times);
        assertEquals(8, times.size(), "the whole budget is used");
        long burstMs = (times.get(3) - times.get(0)) / 1_000_000L;
        long restMs = (times.get(7) - times.get(3)) / 1_000_000L;
        assertTrue(burstMs < 450, "the first four requests are the burst, they took " + burstMs + " ms");
        assertTrue(restMs >= 4 * 400L, "after the burst the rate is 2/s: four more requests took only " + restMs + " ms");
    }

    @Test
    void budgetStopsAJobAsDone() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(50, 5).withBudget(3);
        ScanJob j = s.submitScan("b", profile, List.of(entry("q=1&r=2&t=3")), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 15_000, "job to finish");
        ScanJob done = s.job(j.id()).orElseThrow();
        assertEquals(ScanJob.State.DONE, done.state());
        assertEquals(3, done.requests());
        assertTrue(done.message().contains("budget"), done.message());
        assertEquals(3, hits.size());
    }

    @Test
    void pauseResumeAndCancelTakeEffectWithinAboutASecond() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(20, 1).withBudget(200);
        ScanJob j = s.submitScan("slow", profile, List.of(entry("a=1&b=2&c=3&d=4&e=5")), false).get(5, TimeUnit.SECONDS);
        await(() -> hits.size() >= 3, 10_000, "the scan to start sending");

        long t0 = System.nanoTime();
        assertTrue(s.pause(j.id()));
        await(() -> state(s, j.id()) == ScanJob.State.PAUSED, 1000, "PAUSED");
        Thread.sleep(150); // a request that was already reserved may still land
        int whilePaused = hits.size();
        Thread.sleep(700);
        assertEquals(whilePaused, hits.size(), "no request may leave while paused");
        assertTrue((System.nanoTime() - t0) / 1_000_000L < 3000);

        assertTrue(s.resume(j.id()));
        long r0 = System.nanoTime();
        await(() -> hits.size() > whilePaused, 1500, "traffic after resume");
        assertTrue((System.nanoTime() - r0) / 1_000_000L < 1500);

        long c0 = System.nanoTime();
        assertTrue(s.cancel(j.id()));
        await(() -> state(s, j.id()) == ScanJob.State.CANCELLED, 1000, "CANCELLED");
        assertTrue((System.nanoTime() - c0) / 1_000_000L < 1100);
        Thread.sleep(150);
        int afterCancel = hits.size();
        Thread.sleep(500);
        assertEquals(afterCancel, hits.size(), "no request after cancel");
    }

    @Test
    void pausedJobsGiveTheirWorkerBackToTheQueue() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());   // two workers
        ScanProfile slow = ScanProfile.SAFE_ACTIVE.withRate(2, 1).withBudget(200);
        ScanJob a = s.submitScan("a", slow, List.of(entry("a=1&b=2&c=3")), false).get(5, TimeUnit.SECONDS);
        ScanJob b = s.submitScan("b", slow, List.of(entry("d=1&e=2&f=3")), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, a.id()) == ScanJob.State.RUNNING && state(s, b.id()) == ScanJob.State.RUNNING
                && s.job(a.id()).orElseThrow().requests() > 0 && s.job(b.id()).orElseThrow().requests() > 0,
                10_000, "both jobs to be mid-scan");
        assertTrue(s.pause(a.id()));
        assertTrue(s.pause(b.id()));

        // Both workers were busy with jobs that are now paused; a third job must still get to run.
        ScanJob c = s.submitScan("c", ScanProfile.SAFE_ACTIVE.withRate(50, 5).withBudget(3), List.of(entry("x=1")), false)
                .get(5, TimeUnit.SECONDS);
        await(() -> state(s, c.id()).terminal(), 5000, "a job queued behind two paused jobs to run");
        assertEquals(ScanJob.State.PAUSED, state(s, a.id()));
        assertEquals(ScanJob.State.PAUSED, state(s, b.id()));

        // Resuming continues the paused jobs where they stopped (same worker limit as before).
        long before = s.job(a.id()).orElseThrow().requests();
        assertTrue(s.resume(a.id()));
        assertTrue(s.resume(b.id()));
        await(() -> s.job(a.id()).orElseThrow().requests() > before, 5000, "traffic after resume");
        assertTrue(s.cancel(a.id()));
        assertTrue(s.cancel(b.id()));
        await(() -> state(s, a.id()).terminal() && state(s, b.id()).terminal(), 2000, "cancel");
    }

    @Test
    void aJobResumedWhileAllWorkersAreBusyWaitsForASlot() throws Exception {
        ScanScheduler s = new ScanScheduler(ScanJobStore.inMemory(), scope(), upstream, 1);
        open.add(s);
        ScanProfile slow = ScanProfile.SAFE_ACTIVE.withRate(4, 1).withBudget(200);
        ScanJob a = s.submitScan("a", slow, List.of(entry("a=1&b=2&c=3")), false).get(5, TimeUnit.SECONDS);
        await(() -> s.job(a.id()).orElseThrow().requests() > 0, 10_000, "first job to start");
        assertTrue(s.pause(a.id()));
        ScanJob b = s.submitScan("b", slow, List.of(entry("d=1&e=2&f=3")), false).get(5, TimeUnit.SECONDS);
        await(() -> s.job(b.id()).orElseThrow().requests() > 0, 5000, "second job to take the free worker");

        assertTrue(s.resume(a.id()));
        Thread.sleep(300);                       // a request reserved before the pause may still land
        long whileWaiting = s.job(a.id()).orElseThrow().requests();
        Thread.sleep(700);
        assertEquals(ScanJob.State.QUEUED, state(s, a.id()), "one worker, and it is busy with the second job");
        assertEquals(whileWaiting, s.job(a.id()).orElseThrow().requests(), "a queued job sends nothing");

        assertTrue(s.cancel(b.id()));
        await(() -> state(s, a.id()) == ScanJob.State.RUNNING
                && s.job(a.id()).orElseThrow().requests() > whileWaiting, 5000, "first job to continue");
        assertTrue(s.cancel(a.id()));
    }

    @Test
    void aHostRemovedFromScopeWhileTheJobIsPausedGetsNothingAfterResume() throws Exception {
        Scope scope = scope();
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope);
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(20, 1).withBudget(200);
        ScanJob j = s.submitScan("scope", profile, List.of(entry("a=1&b=2&c=3&d=4&e=5")), false).get(5, TimeUnit.SECONDS);
        await(() -> hits.size() >= 2, 10_000, "traffic");
        assertTrue(s.pause(j.id()));
        Thread.sleep(400);                       // the worker is now parked inside the gate, waiting to send
        int whilePaused = hits.size();
        scope.remove("127.0.0.1");
        assertTrue(s.resume(j.id()));
        await(() -> state(s, j.id()).terminal(), 10_000, "job to end");
        assertEquals(whilePaused, hits.size(), "the request that was waiting out the pause must not be sent");
    }

    @Test
    void aCancelledRequestGivesTheHostBackAtOnce() throws Exception {
        // A second server on the same host that takes 5 s to answer; one request at a time per host.
        HttpServer slow = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        slow.createContext("/", ex -> {
            try {
                Thread.sleep(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        slow.start();
        try {
            ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
            ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(50, 5).withBudget(3);
            int slowPort = slow.getAddress().getPort();
            byte[] req = "GET /slow?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            Entry stuck = new Entry(2, System.currentTimeMillis(), false, "127.0.0.1", slowPort, "GET", "/slow?q=1", 200, req, null, 0);
            ScanJob a = s.submitScan("stuck", profile, List.of(stuck), false).get(5, TimeUnit.SECONDS);
            await(() -> s.job(a.id()).orElseThrow().requests() == 1, 5000, "the request to be on the wire");
            Thread.sleep(200);
            assertTrue(s.cancel(a.id()));

            long t0 = System.nanoTime();
            ScanJob b = s.submitScan("next", profile, List.of(entry("q=1")), false).get(5, TimeUnit.SECONDS);
            await(() -> state(s, b.id()).terminal(), 3000, "the next job on the same host");
            assertEquals(3, s.job(b.id()).orElseThrow().requests());
            assertTrue((System.nanoTime() - t0) / 1_000_000L < 3000, "it must not wait for the abandoned request");
        } finally {
            slow.stop(0);
        }
    }

    /** A target that does not answer was reported like a clean one: DONE, no issues, no errors. */
    @Test
    void aTargetThatDoesNotAnswerIsCountedAsAnErrorAndTheOthersAreStillScanned() throws Exception {
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        ScanScheduler s = new ScanScheduler(ScanJobStore.inMemory(), scope(), (host, p, tls, wire) ->
                new String(wire, StandardCharsets.ISO_8859_1).startsWith("GET /test?dead")
                        ? java.util.concurrent.CompletableFuture.failedFuture(new java.io.IOException("connection refused"))
                        : upstream.send(host, p, tls, wire).whenComplete((v, e) -> calls.incrementAndGet()), 1);
        open.add(s);
        ScanJob j = s.submitScan("dead", ScanProfile.SAFE_ACTIVE.withRate(50, 100), List.of(entry("dead=1"), entry("a=b")), false)
                .get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 20_000, "the job to finish");
        ScanJob done = s.job(j.id()).orElseThrow();
        assertEquals(ScanJob.State.DONE, done.state());
        assertEquals(1, done.errors());
        assertTrue(done.message().contains("1 target(s) not scanned"), done.message());
        assertTrue(done.message().contains("connection refused"), done.message());
        assertTrue(calls.get() > 1, "the second target is scanned");
    }

    @Test
    void outOfScopeTargetsAreRefusedBeforeAnyJobExists() {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), new Scope());
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> s.submitScan("x", ScanProfile.SAFE_ACTIVE, List.of(entry("q=1")), false));
        assertTrue(ex.getMessage().contains("Scope"));
        assertTrue(s.jobs().isEmpty());
        assertEquals(0, hits.size());
    }

    @Test
    void removingTheHostFromScopeStopsARunningJob() throws Exception {
        Scope scope = scope();
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope);
        ScanProfile profile = ScanProfile.SAFE_ACTIVE.withRate(20, 1).withBudget(200);
        ScanJob j = s.submitScan("scope", profile, List.of(entry("a=1&b=2&c=3&d=4&e=5")), false).get(5, TimeUnit.SECONDS);
        await(() -> hits.size() >= 2, 10_000, "traffic");
        scope.remove("127.0.0.1");
        await(() -> state(s, j.id()).terminal(), 10_000, "job to end");
        int after = hits.size();
        Thread.sleep(300);
        assertEquals(after, hits.size(), "nothing may be sent once the host left Scope");
    }

    @Test
    void aggressiveProfileNeedsConfirmation() {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        assertThrows(IllegalStateException.class,
                () -> s.submitScan("x", ScanProfile.AGGRESSIVE, List.of(entry("q=1")), false));
        assertTrue(s.jobs().isEmpty());
    }

    @Test
    void passiveProfileSendsNothingAndReportsFindings() throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        List<Issue> sunk = new CopyOnWriteArrayList<>();
        s.setIssueSink((issues, e) -> sunk.addAll(issues));
        byte[] req = "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.1\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        Entry e = new Entry(7, 0, false, "127.0.0.1", port, "GET", "/x", 200, req, res, 0);
        ScanJob j = s.submitScan("p", ScanProfile.PASSIVE, List.of(e), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 10_000, "passive job");
        assertEquals(ScanJob.State.DONE, state(s, j.id()));
        assertEquals(0, hits.size());
        assertEquals(0, s.job(j.id()).orElseThrow().requests());
    }

    @Test
    void unfinishedJobsComeBackPausedAfterARestart() throws Exception {
        Path db = tmp.resolve(ScanJobStore.FILE_NAME);
        ScanJobStore store = ScanJobStore.open(db);
        ScanScheduler s = scheduler(store, scope());
        s.ready().get(5, TimeUnit.SECONDS);
        ScanProfile slow = ScanProfile.SAFE_ACTIVE.withRate(1, 1).withBudget(100);
        ScanJob running = s.submitScan("running", slow, List.of(entry("a=1&b=2&c=3")), false).get(5, TimeUnit.SECONDS);
        await(() -> state(s, running.id()) == ScanJob.State.RUNNING && !hits.isEmpty(), 10_000, "running job");
        ScanJob finished = s.submitScan("done", ScanProfile.PASSIVE, List.of(entry("z=1")), false).get(5, TimeUnit.SECONDS);
        // The passive job has no response to check and is skipped; it still ends.
        await(() -> state(s, finished.id()).terminal(), 10_000, "second job");
        s.close(); // writes everything, jobs that were still unfinished are stored PAUSED

        ScanJobStore again = ScanJobStore.open(db);
        List<ScanJobStore.Stored> stored = again.loaded().get(5, TimeUnit.SECONDS);
        assertEquals(2, stored.size());
        ScanJob r = stored.stream().map(ScanJobStore.Stored::job).filter(x -> x.id() == running.id()).findFirst().orElseThrow();
        assertEquals(ScanJob.State.PAUSED, r.state());
        assertTrue(r.requests() >= 1);
        assertTrue(stored.stream().filter(x -> x.job().id() == running.id()).findFirst().orElseThrow().targets().size() == 1);
        ScanJob f = stored.stream().map(ScanJobStore.Stored::job).filter(x -> x.id() == finished.id()).findFirst().orElseThrow();
        assertEquals(ScanJob.State.DONE, f.state());
        again.close();
    }

    @Test
    void aCrashedRunningRowIsRestoredPausedAndCanBeResumed() throws Exception {
        Path db = tmp.resolve(ScanJobStore.FILE_NAME);
        ScanJobStore store = ScanJobStore.open(db);
        // Simulate a crash: the job row says RUNNING and nobody ever closed the scheduler.
        ScanJob crashed = new ScanJob(5, ScanJob.Kind.ACTIVE_SCAN, "crashed", ScanProfile.SAFE_ACTIVE.withRate(50, 5).withBudget(4),
                ScanJob.State.RUNNING, 1, 0, 1, 0, 0, 0, System.currentTimeMillis(), System.currentTimeMillis(), 0, "", null);
        store.insert(crashed, List.of(ScanJob.Target.of(0, entry("q=1&w=2"), false)));
        store.close();

        ScanJobStore reopened = ScanJobStore.open(db);
        ScanScheduler s = scheduler(reopened, scope());
        s.ready().get(5, TimeUnit.SECONDS);
        assertEquals(ScanJob.State.PAUSED, state(s, 5));
        Thread.sleep(400);
        assertEquals(0, hits.size(), "a restored job must not send anything until it is resumed");

        assertTrue(s.resume(5));
        await(() -> state(s, 5).terminal(), 15_000, "resumed job");
        assertEquals(ScanJob.State.DONE, state(s, 5));
        assertTrue(hits.size() >= 1);
    }

    @Test
    void crawlJobRunsThroughTheQueueAndStaysInScope() throws Exception {
        server.removeContext("/");
        server.createContext("/", ex -> {
            hits.add(System.nanoTime());
            String path = ex.getRequestURI().getPath();
            String body = path.equals("/")
                    ? "<a href=\"/a\">a</a><a href=\"/logout\">out</a><a href=\"http://elsewhere.invalid/x\">x</a>"
                    : "<p>" + path + "</p>";
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        List<Entry> visited = new CopyOnWriteArrayList<>();
        s.setCrawlEntrySink(visited::add);
        ScanProfile profile = ScanProfile.AUTHENTICATED.withRate(50, 5);
        ScanJob j = s.submitCrawl(null, profile, new ScanJob.Crawl("127.0.0.1", port, false, "/", 20, 2), false)
                .get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 15_000, "crawl");
        assertEquals(ScanJob.State.DONE, state(s, j.id()));
        List<String> paths = visited.stream().map(Entry::path).sorted().toList();
        assertEquals(List.of("/", "/a"), paths, "logout is skipped by the Authenticated profile, the foreign host by scope");
    }

    private static HCheck check(String id, String rest) {
        return CheckLoader.parse(("{ \"format\": 1, \"id\": \"" + id + "\", \"name\": \"" + id
                + "\", \"severity\": \"low\", " + rest + " }").getBytes(StandardCharsets.UTF_8), id);
    }

    private static final String ECHO = """
            "type": "active", "safe": %s, "rate": { "requestsPerSecond": 10, "maxRequests": 20 },
            "active": { "mutation": "hcprobe", "control": "{{value}}", "match": { "word": "hcprobe" } }""";
    private static final String PASSIVE = """
            "type": "passive", "safe": true, "passive": { "match": { "header": "X-Stored" } }""";

    private Entry stored(String method) {
        byte[] req = (method + " /echo?q=v HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\nX-Stored: 1\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, 0, false, "127.0.0.1", port, method, "/echo?q=v", 200, req, res, 0);
    }

    /** Runs one job over {@code target} with an echoing server and returns the titles of what it found. */
    private List<String> titles(ScanProfile profile, List<HCheck> checks, Entry target, List<String> requested) throws Exception {
        ScanScheduler s = scheduler(ScanJobStore.inMemory(), scope());
        List<String> titles = new CopyOnWriteArrayList<>();
        s.setIssueSink((issues, e) -> issues.forEach(i -> titles.add(i.title())));
        s.setCustomChecks(() -> checks, (host, p, tls, wire) -> {
            requested.add(new String(wire, StandardCharsets.ISO_8859_1).lines().findFirst().orElse(""));
            return upstream.send(host, p, tls, wire);
        }, null);
        ScanJob j = s.submitScan("custom", profile, List.of(target), true).get(5, TimeUnit.SECONDS);
        await(() -> state(s, j.id()).terminal(), 30_000, "the job to finish");
        assertEquals(ScanJob.State.DONE, state(s, j.id()), s.job(j.id()).orElseThrow().message());
        assertTrue(s.job(j.id()).orElseThrow().requests() <= profile.requestBudget(), "the job budget holds");
        return titles;
    }

    @Test
    void customChecksRunInAJobThatAsksForThem() throws Exception {
        server.createContext("/echo", ex -> {
            byte[] b = String.valueOf(ex.getRequestURI().getRawQuery()).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        List<HCheck> checks = List.of(check("stored", PASSIVE), check("echo", ECHO.formatted("true")),
                check("unsafe", ECHO.formatted("false")));
        ScanProfile fast = ScanProfile.SAFE_ACTIVE.withRate(50, 100);
        List<String> requested = new CopyOnWriteArrayList<>();

        List<String> off = titles(fast, checks, stored("GET"), requested);
        assertFalse(off.contains("echo") || off.contains("stored"), "opt-in: " + off);
        assertEquals(List.of(), requested);

        List<String> on = titles(fast.withCustomChecks(true), checks, stored("GET"), requested);
        assertTrue(on.contains("echo") && on.contains("stored"), on.toString());
        assertFalse(on.contains("unsafe"), "an unsafe check never runs in a job: " + on);
        assertEquals(3, requested.size(), "baseline, mutation and control: " + requested);

        requested.clear();
        List<String> passive = titles(ScanProfile.PASSIVE.withCustomChecks(true), checks, stored("GET"), requested);
        assertTrue(passive.contains("stored") && !passive.contains("echo"), passive.toString());
        assertEquals(List.of(), requested, "the Passive profile sends nothing");

        List<String> post = titles(ScanProfile.AGGRESSIVE.withRate(50, 100).withOobWait(0).withCustomChecks(true),
                checks, stored("POST"), requested);
        assertTrue(post.contains("stored") && !post.contains("echo"), post.toString());
        assertEquals(List.of(), requested, "a POST is not re-sent for a custom check, even by Aggressive");
    }

    @Test
    void customChecksSpendTheJobBudget() throws Exception {
        List<String> requested = new CopyOnWriteArrayList<>();
        // The quiet target costs the scanner 15 requests (see ActiveScannerDifferentialTest); two are left over.
        titles(ScanProfile.SAFE_ACTIVE.withRate(50, 100).withBudget(17).withCustomChecks(true),
                List.of(check("echo", ECHO.formatted("true"))), stored("GET"), requested);
        assertEquals(2, requested.size(), "the third request of the check is over the job's budget: " + requested);
    }

    @Test
    void profileSnapshotRoundTripsThroughJson() {
        for (ScanProfile p : ScanProfile.BUILT_IN) {
            assertEquals(p, ScanProfile.fromJson(p.toJson()));
            assertFalse(p.customChecks(), "custom checks are opt-in");
            ScanProfile with = p.withCustomChecks(true);
            assertEquals(with, ScanProfile.fromJson(with.withBudget(7).withBudget(p.requestBudget()).toJson()));
        }
        assertEquals(ScanProfile.SAFE_ACTIVE, ScanProfile.fromJson("not json"));
        assertTrue(ScanProfile.PASSIVE.sendsTraffic() == false);
        assertTrue(ScanProfile.AGGRESSIVE.requiresConfirmation());
        assertTrue(ScanProfile.SAFE_ACTIVE.allowsMethod("get") && !ScanProfile.SAFE_ACTIVE.allowsMethod("POST"));
    }
}
