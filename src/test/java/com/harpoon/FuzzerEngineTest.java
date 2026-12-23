package com.harpoon;

import com.harpoon.core.AttackType;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Gerçek bir yerel HTTP sunucusuna karşı Fuzzer akışını uçtan uca doğrular. */
class FuzzerEngineTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private final ConcurrentLinkedQueue<String> seenPaths = new ConcurrentLinkedQueue<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            seenPaths.add(ex.getRequestURI().toString());
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.createContext("/greptest", ex -> {
            byte[] body = "status=success token=XYZ789".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    /** The regex runs out of stack on this answer; the run used to stay "running" for ever, without the result. */
    @Test
    void aGrepThatFailsOnAResponseStillEndsTheRun() throws Exception {
        server.createContext("/long", ex -> {
            byte[] body = "ab".repeat(200_000).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        FuzzerTemplate t = FuzzerTemplate.parse("GET /long?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        ConcurrentLinkedQueue<FuzzerEngine.Result> results = new ConcurrentLinkedQueue<>();
        CountDownLatch done = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", server.getAddress().getPort(), false, t, StandardCharsets.UTF_8,
                List.of(List.of("1"), List.of("2")), 1,
                new FuzzerEngine.GrepConfig(Pattern.compile("(a|b)*!"), FuzzerEngine.GrepConfig.Mode.MATCH),
                results::add, done::countDown);
        assertTrue(done.await(15, TimeUnit.SECONDS), "the run must end");
        assertEquals(2, results.size());
        for (FuzzerEngine.Result r : results) {
            assertEquals(200, r.status(), "the answer itself is kept");
            assertNull(r.grepMatch());
            assertTrue(r.error().contains("regex"), r.error());
        }
    }

    @Test
    void singleSendsOneRequestPerPayload() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /search?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> payloadSets = List.of(List.of("a", "b", "c"));
        List<String> base = List.of(t.baseValue(0));
        List<List<String>> combos = AttackType.SINGLE.combinations(t.positionCount, payloadSets, base);
        assertEquals(3, combos.size());

        CountDownLatch latch = new CountDownLatch(3);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 2,
                r -> {
                    assertEquals(200, r.status());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
        assertTrue(seenPaths.contains("/search?q=a"));
        assertTrue(seenPaths.contains("/search?q=b"));
        assertTrue(seenPaths.contains("/search?q=c"));
    }

    @Test
    void uniformSendsSamePayloadToAllPositions() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /dup?a=§1§&b=§2§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> payloadSets = List.of(List.of("z"));
        List<String> base = List.of(t.baseValue(0), t.baseValue(1));
        List<List<String>> combos = AttackType.UNIFORM.combinations(t.positionCount, payloadSets, base);
        assertEquals(1, combos.size());

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1,
                r -> latch.countDown(), () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
        assertTrue(seenPaths.contains("/dup?a=z&b=z"));
    }

    @Test
    void cartesianCoversCartesianProduct() {
        List<List<String>> sets = List.of(List.of("1", "2"), List.of("x", "y"));
        List<List<String>> combos = AttackType.CARTESIAN.combinations(2, sets, List.of("", ""));
        assertEquals(4, combos.size());
    }

    @Test
    void parallelStopsAtShortestList() {
        List<List<String>> sets = List.of(List.of("1", "2", "3"), List.of("x", "y"));
        List<List<String>> combos = AttackType.PARALLEL.combinations(2, sets, List.of("", ""));
        assertEquals(2, combos.size());
        assertEquals(List.of("1", "x"), combos.get(0));
    }

    @Test
    void resultWithoutGrepConfigLeavesGrepFieldsNull() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /search?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a")), List.of(t.baseValue(0)));

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1,
                r -> {
                    assertNull(r.grepMatch());
                    assertNull(r.grepExtract());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
    }

    @Test
    void grepMatchFlagsResponseContainingPattern() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /greptest?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a")), List.of(t.baseValue(0)));
        FuzzerEngine.GrepConfig grep = new FuzzerEngine.GrepConfig(
                Pattern.compile("success"), FuzzerEngine.GrepConfig.Mode.MATCH);

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1, grep,
                r -> {
                    assertEquals(Boolean.TRUE, r.grepMatch());
                    assertNull(r.grepExtract());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
    }

    @Test
    void grepMatchReportsFalseWhenPatternNotFound() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /greptest?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a")), List.of(t.baseValue(0)));
        FuzzerEngine.GrepConfig grep = new FuzzerEngine.GrepConfig(
                Pattern.compile("not-there"), FuzzerEngine.GrepConfig.Mode.MATCH);

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1, grep,
                r -> {
                    assertEquals(Boolean.FALSE, r.grepMatch());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
    }

    @Test
    void grepExtractCapturesFirstGroup() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /greptest?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a")), List.of(t.baseValue(0)));
        FuzzerEngine.GrepConfig grep = new FuzzerEngine.GrepConfig(
                Pattern.compile("token=(\\w+)"), FuzzerEngine.GrepConfig.Mode.EXTRACT);

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1, grep,
                r -> {
                    assertNull(r.grepMatch());
                    assertEquals("XYZ789", r.grepExtract());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
    }

    /**
     * {@code run(...)} artık somut {@link Upstream} değil {@code RequestSender} arayüzü bekliyor;
     * bu test {@link SessionAwareSender}'ın da (kural tanımlı olmasa bile) kabul edildiğini ve
     * isteklerin gerçekten gönderildiğini doğrular.
     */
    @Test
    void singleAcceptsSessionAwareSenderAsRequestSender() throws Exception {
        int port = server.getAddress().getPort();
        SessionAwareSender sender = new SessionAwareSender(upstream, new SessionRules());
        String req = "GET /search?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("sender-test")),
                List.of(t.baseValue(0)));

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(sender, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1,
                r -> {
                    assertEquals(200, r.status());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
        assertTrue(seenPaths.contains("/search?q=sender-test"));
    }

    @Test
    void grepExtractIsNullWhenPatternNotFound() throws Exception {
        int port = server.getAddress().getPort();
        String req = "GET /greptest?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        FuzzerTemplate t = FuzzerTemplate.parse(req);
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a")), List.of(t.baseValue(0)));
        FuzzerEngine.GrepConfig grep = new FuzzerEngine.GrepConfig(
                Pattern.compile("ticket=(\\w+)"), FuzzerEngine.GrepConfig.Mode.EXTRACT);

        CountDownLatch latch = new CountDownLatch(1);
        FuzzerEngine.run(upstream, "127.0.0.1", port, false, t, StandardCharsets.UTF_8, combos, 1, grep,
                r -> {
                    assertNull(r.grepExtract());
                    latch.countDown();
                }, () -> { });
        assertTrue(latch.await(10, TimeUnit.SECONDS));
    }

    @Test
    void stopSendsNothingMoreWhileAnAnswerIsStillOutstanding() throws Exception {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /?q=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        List<List<String>> combos = AttackType.SINGLE.combinations(1, List.of(List.of("a", "b", "c")),
                List.of(t.baseValue(0)));
        var sent = new java.util.concurrent.atomic.AtomicInteger();
        var worker = new java.util.concurrent.CompletableFuture<Thread>();
        var answer = new java.util.concurrent.CompletableFuture<byte[]>();
        CountDownLatch done = new CountDownLatch(1);
        FuzzerEngine.Handle handle = FuzzerEngine.run((host, port, tls, wire) -> {
            sent.incrementAndGet();
            worker.complete(Thread.currentThread());
            return answer;
        }, "127.0.0.1", 1, false, t, StandardCharsets.UTF_8, combos, 1, r -> { }, done::countDown);

        // The worker now waits for the only free slot, past the point where it looked at the stop flag.
        Thread w = worker.get(10, TimeUnit.SECONDS);
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (w.getState() != Thread.State.WAITING && System.nanoTime() < until) {
            Thread.onSpinWait();
        }
        handle.cancel();
        answer.complete("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.UTF_8));

        assertTrue(done.await(10, TimeUnit.SECONDS), "a stopped run still ends");
        assertEquals(1, sent.get(), "nothing is sent after Stop");
    }
}
