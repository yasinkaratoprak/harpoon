package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.InterceptManager;
import com.harpoon.core.InterceptManager.Held;
import com.harpoon.core.InterceptManager.Rule;
import com.harpoon.core.InterceptManager.RuleDirection;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Request/response breakpoints: parity without rules, response holds through the real proxy, queue, timeouts, shutdown. */
class BreakpointsTest {

    @TempDir
    Path tmp;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static final byte[] GET = b("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n");
    private static final byte[] POST = b("POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nuser=secret");
    private static final byte[] RES = b("HTTP/1.1 500 Oops\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok");

    // ---- manager level ----

    @Test
    void withoutRulesEveryRequestIsHeldAndResponsesPassAtOnce() {
        InterceptManager im = new InterceptManager();
        assertSame(GET, im.submit("example.com", 80, false, GET).join(), "intercept off: untouched");
        assertSame(RES, im.submitResponse("example.com", 80, false, GET, RES, false).join());

        im.setEnabled(true);
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        CompletableFuture<byte[]> req = im.submit("example.com", 80, false, GET);
        assertEquals(1, held.size(), "intercept on, no rules: the request is held as before");
        assertFalse(req.isDone());
        CompletableFuture<byte[]> res = im.submitResponse("example.com", 80, false, GET, RES, false);
        assertTrue(res.isDone(), "no response breakpoint: the response is not held");
        assertSame(RES, res.join());
        held.get(0).forward(held.get(0).wire);
        assertSame(GET, req.join());
    }

    @Test
    void requestRulesSelectWhatIsHeldWhenHoldAllIsOff() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setHoldAllRequests(false);
        im.setRules(List.of(new Rule(true, RuleDirection.REQUEST, "method:POST"),
                new Rule(true, RuleDirection.REQUEST, "req.body:secret")));
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        assertSame(GET, im.submit("example.com", 80, false, GET).get(5, TimeUnit.SECONDS), "GET matches no breakpoint");
        CompletableFuture<byte[]> post = im.submit("example.com", 80, false, POST);
        long end = System.currentTimeMillis() + 3000;
        while (held.isEmpty() && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
        assertEquals(1, held.size());
        assertEquals("POST", held.get(0).method);
        assertEquals(InterceptManager.Direction.REQUEST, held.get(0).direction);
        held.get(0).drop();
        assertNull(post.get(5, TimeUnit.SECONDS));

        im.setRules(List.of(new Rule(false, RuleDirection.REQUEST, "method:GET")));
        assertSame(GET, im.submit("example.com", 80, false, GET).get(5, TimeUnit.SECONDS), "a disabled breakpoint holds nothing");
    }

    @Test
    void responseRuleHoldsAndEditsTheResponse() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "status>=500")));
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(h -> {
            if (h.direction == InterceptManager.Direction.REQUEST) {
                h.forward(h.wire);
            } else {
                held.add(h);
            }
        });
        CompletableFuture<byte[]> res = im.submitResponse("example.com", 80, false, GET, RES, false);
        assertEquals(1, held.size());
        Held h = held.get(0);
        assertEquals(500, h.status);
        assertEquals("/a", h.path);
        assertSame(GET, h.request);
        byte[] edited = b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        h.forward(edited);
        assertSame(edited, res.get(5, TimeUnit.SECONDS));

        byte[] ok = b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assertSame(ok, im.submitResponse("example.com", 80, false, GET, ok, false).join(), "a 200 does not match status>=500");
    }

    @Test
    void queueKeepsArrivalOrderAndReleaseAllForwardsEverything() {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setListener(h -> { });
        CompletableFuture<byte[]> a = im.submit("a.example", 80, false, GET);
        CompletableFuture<byte[]> b2 = im.submit("b.example", 80, false, POST);
        CompletableFuture<byte[]> c = im.submitResponse("c.example", 80, false, GET, RES, true);
        assertEquals(List.of("a.example", "b.example", "c.example"), im.pending().stream().map(h -> h.host).toList());
        assertEquals(List.of(InterceptManager.Direction.REQUEST, InterceptManager.Direction.REQUEST,
                InterceptManager.Direction.RESPONSE), im.pending().stream().map(h -> h.direction).toList());

        im.pending().get(1).forward(im.pending().get(1).wire);
        assertEquals(List.of("a.example", "c.example"), im.pending().stream().map(h -> h.host).toList(), "decided items leave the queue");

        im.releaseAll();
        assertSame(GET, a.join());
        assertSame(POST, b2.join());
        assertSame(RES, c.join());
        assertTrue(im.pending().isEmpty());
    }

    @Test
    void timeoutForwardsUnchangedAndCanBeStoppedPerItem() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setTimeoutSeconds(1);
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        long t0 = System.nanoTime();
        CompletableFuture<byte[]> auto = im.submit("example.com", 80, false, GET);
        CompletableFuture<byte[]> kept = im.submit("example.com", 80, false, POST);
        assertTrue(held.get(0).deadlineMillis() > 0, "a visible deadline while the countdown runs");
        im.setTimeout(held.get(1), 0);
        assertEquals(0, held.get(1).deadlineMillis());

        assertSame(GET, auto.get(5, TimeUnit.SECONDS), "action on timeout: forward unchanged");
        long ms = (System.nanoTime() - t0) / 1_000_000;
        assertTrue(ms >= 900 && ms < 3000, "forwarded after ~1 s, took " + ms + " ms");
        Thread.sleep(1300);
        assertFalse(kept.isDone(), "the per-item stop keeps it held");
        assertEquals(1, im.pending().size());
        im.releaseAll();

        InterceptManager off = new InterceptManager();
        off.setEnabled(true);
        off.setListener(h -> { });
        off.submit("example.com", 80, false, GET);
        assertEquals(0, off.pending().get(0).deadlineMillis(), "timeouts are off by default");
        off.releaseAll();
    }

    @Test
    void shutdownReleasesEverythingAndHoldsNothingAfterwards() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setListener(h -> { });
        CompletableFuture<byte[]> a = im.submit("example.com", 80, false, GET);
        CompletableFuture<byte[]> r = im.submitResponse("example.com", 80, false, GET, RES, true);
        im.shutdown();
        assertSame(GET, a.get(1, TimeUnit.SECONDS));
        assertSame(RES, r.get(1, TimeUnit.SECONDS));
        assertTrue(im.submit("example.com", 80, false, POST).isDone(), "nothing is held after shutdown");
        assertTrue(im.pending().isEmpty());
    }

    @Test
    void rulesAndSettingsPersistPerProject() throws Exception {
        Path file = tmp.resolve(InterceptManager.FILE_NAME);
        InterceptManager im = new InterceptManager();
        im.save(file);
        assertFalse(Files.exists(file), "default settings do not create a file");
        im.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "status:4xx"), new Rule(false, RuleDirection.BOTH, "host:x")));
        im.setHoldAllRequests(false);
        im.setTimeoutSeconds(30);
        im.save(file);
        InterceptManager back = new InterceptManager();
        back.load(file);
        assertEquals(im.rules(), back.rules());
        assertFalse(back.holdAllRequests());
        assertEquals(30, back.timeoutSeconds());
        Files.writeString(file, "{ broken");
        InterceptManager broken = new InterceptManager();
        broken.load(file);
        assertTrue(broken.rules().isEmpty() && broken.holdAllRequests(), "an unreadable file means today's behaviour");
    }

    // ---- through the real proxy ----

    private HttpServer server;
    private int port;
    private Engine engine;
    private final List<Entry> recorded = new CopyOnWriteArrayList<>();
    private final java.util.concurrent.atomic.AtomicInteger serverHits = new java.util.concurrent.atomic.AtomicInteger();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            serverHits.incrementAndGet();
            byte[] body = "original".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), recorded::add);
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        server.stop(0);
    }

    private int startProxy() throws Exception {
        int p;
        try (ServerSocket s = new ServerSocket(0)) {
            p = s.getLocalPort();
        }
        engine.startProxy("127.0.0.1", p);
        return p;
    }

    private String viaProxy(int proxyPort, String path) throws Exception {
        try (Socket s = new Socket("127.0.0.1", proxyPort)) {
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            out.write(b("GET http://127.0.0.1:" + port + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port
                    + "\r\nConnection: close\r\n\r\n"));
            out.flush();
            InputStream in = s.getInputStream();
            try {
                return new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
            } catch (java.net.SocketException e) {
                return "";
            }
        }
    }

    @Test
    void parityThroughTheProxyWithoutRules() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true); // default listener forwards immediately, like the headless app
        String res = viaProxy(proxy, "/p");
        assertTrue(res.startsWith("HTTP/1.1 200") && res.endsWith("original"), res);
    }

    @Test
    void responseBreakpointEditsWhatTheBrowserGetsAndWhatHistoryRecords() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true);
        engine.intercept.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "path:/edit")));
        engine.intercept.setListener(h -> {
            if (h.direction == InterceptManager.Direction.REQUEST) {
                h.forward(h.wire);
            } else {
                h.forward(b(new String(h.wire, StandardCharsets.ISO_8859_1).replace("original", "EDITED!!")));
            }
        });
        String res = viaProxy(proxy, "/edit");
        assertTrue(res.endsWith("EDITED!!"), res);
        long end = System.currentTimeMillis() + 3000;
        while (recorded.isEmpty() && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
        assertTrue(new String(recorded.get(0).response(), StandardCharsets.ISO_8859_1).endsWith("EDITED!!"),
                "History shows the response that was delivered");
    }

    @Test
    void holdTheResponseToThisRequestQuickAction() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true);
        List<InterceptManager.Direction> seen = new CopyOnWriteArrayList<>();
        engine.intercept.setListener(h -> {
            seen.add(h.direction);
            if (h.direction == InterceptManager.Direction.REQUEST) {
                h.holdResponse(true);
                h.forward(h.wire);
            } else {
                h.forward(b(new String(h.wire, StandardCharsets.ISO_8859_1).replace("original", "quick!!!")));
            }
        });
        String res = viaProxy(proxy, "/q");
        assertTrue(res.endsWith("quick!!!"), res);
        assertEquals(List.of(InterceptManager.Direction.REQUEST, InterceptManager.Direction.RESPONSE), seen);
    }

    @Test
    void aHeldRequestWhoseBrowserWentAwayLeavesTheQueueAndIsNeverSent() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true);
        engine.intercept.setListener(h -> { }); // like the UI: it waits for the user
        List<Held> resolved = new CopyOnWriteArrayList<>();
        engine.intercept.setResolvedListener(resolved::add);
        try (Socket s = new Socket("127.0.0.1", proxy)) {
            s.getOutputStream().write(b("GET http://127.0.0.1:" + port + "/gone HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n"));
            s.getOutputStream().flush();
            long end = System.currentTimeMillis() + 5000;
            while (engine.intercept.pending().isEmpty() && System.currentTimeMillis() < end) {
                Thread.sleep(10);
            }
            assertEquals(1, engine.intercept.pending().size(), "the request is held");
        } // the browser closes its connection while the request is held
        long end = System.currentTimeMillis() + 5000;
        while ((!engine.intercept.pending().isEmpty() || recorded.isEmpty()) && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
        assertTrue(engine.intercept.pending().isEmpty(), "the held request left the queue when its client closed");
        assertEquals(1, resolved.size(), "the UI is told so the row disappears");
        assertEquals(Entry.STATUS_DROPPED, recorded.get(0).status(), "History shows it as dropped");
        Thread.sleep(300);
        assertEquals(0, serverHits.get(), "it was never sent to the target");
    }

    @Test
    void aHeldResponseWhoseBrowserWentAwayLeavesTheQueue() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true);
        engine.intercept.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "path:/gone")));
        engine.intercept.setListener(h -> {
            if (h.direction == InterceptManager.Direction.REQUEST) {
                h.forward(h.wire);
            }
        });
        try (Socket s = new Socket("127.0.0.1", proxy)) {
            s.getOutputStream().write(b("GET http://127.0.0.1:" + port + "/gone HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n"));
            s.getOutputStream().flush();
            long end = System.currentTimeMillis() + 5000;
            while (engine.intercept.pending().isEmpty() && System.currentTimeMillis() < end) {
                Thread.sleep(10);
            }
            assertEquals(1, engine.intercept.pending().size(), "the response is held");
            assertEquals(InterceptManager.Direction.RESPONSE, engine.intercept.pending().get(0).direction);
        }
        long end = System.currentTimeMillis() + 5000;
        while ((!engine.intercept.pending().isEmpty() || recorded.isEmpty()) && System.currentTimeMillis() < end) {
            Thread.sleep(10);
        }
        assertTrue(engine.intercept.pending().isEmpty(), "the held response left the queue when its client closed");
        assertEquals(200, recorded.get(0).status(), "History keeps the server's response");
    }

    @Test
    void droppedResponseNeverReachesTheBrowser() throws Exception {
        int proxy = startProxy();
        engine.intercept.setEnabled(true);
        engine.intercept.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "path:/drop")));
        engine.intercept.setListener(h -> {
            if (h.direction == InterceptManager.Direction.REQUEST) {
                h.forward(h.wire);
            } else {
                h.drop();
            }
        });
        String res = viaProxy(proxy, "/drop");
        assertEquals("", res, "a dropped response closes the browser connection without data");
    }
}
