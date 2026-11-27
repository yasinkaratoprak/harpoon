package com.harpoon.browser;

import com.harpoon.core.*;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import static org.junit.jupiter.api.Assertions.*;

class BrowserCrawlerTest {
    @TempDir Path tmp;
    private BrowserCrawler.Options options(int pages, int depth) { return new BrowserCrawler.Options(pages, depth, true, false, 250, 250, 3000, "", List.of()); }
    private Scope scope() { Scope s = new Scope(); s.add("lab.test"); return s; }
    @Test void normalizesWithoutCorruptingEncodedPathsOrSpaRoutes() {
        URI base = URI.create("https://LAB.test:443/a/b");
        assertEquals("https://lab.test/next?q=a%2Fb#/route", CrawlUrls.normalize(base, "../next?q=a%2Fb#/route").orElseThrow().toString());
        assertEquals("https://lab.test/a/b#two", CrawlUrls.normalize(base, "#two").orElseThrow().toString());
        for (String bad : List.of("javascript:alert(1)", "data:text/plain,a", "file:///tmp/a", "https://user:pass@lab.test", "http://lab.test:99999/"))
            assertTrue(CrawlUrls.normalize(base, bad).isEmpty());
        assertFalse(CrawlUrls.allowed(base, URI.create("https://evil.test/"), scope(), false));
        assertFalse(CrawlUrls.allowed(base, URI.create("http://lab.test/"), scope(), true));
        assertFalse(CrawlUrls.allowed(base, URI.create("https://lab.test:444/"), scope(), true));
    }
    @Test void fakeTransportExtractsDedupesRespectsScopeDepthAndListsFormsAndXhr() throws Exception {
        Fake fake = new Fake(); List<CrawlerEngine.Discovered> found = new CopyOnWriteArrayList<>();
        new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(5, 1), found::add).run(fake, "page");
        assertEquals(List.of("https://lab.test/", "https://lab.test/next"), fake.visited);
        assertEquals(1, found.stream().filter(d -> d.url().equals("https://lab.test/next") && !d.visited()).count());
        assertTrue(found.stream().anyMatch(d -> d.url().endsWith("/form") && d.status() == -1));
        assertTrue(found.stream().anyMatch(d -> d.url().endsWith("/api") && !d.visited()));
        assertTrue(found.stream().anyMatch(d -> d.url().equals("https://evil.test/")));
        assertTrue(fake.closed); assertFalse(fake.calls.stream().anyMatch(c -> c.contains("requestSubmit")));
    }
    @Test void gateBlocksPostCrossOriginLogoutAndScriptNavigations() throws Exception {
        Fake fake = new Fake(); fake.extraRequests = true;
        new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(1, 0), d -> { }).run(fake, "page");
        for (String id : List.of("post", "outside", "logout", "script-nav", "deep-frame")) assertTrue(fake.failed.contains(id), id);
        assertFalse(fake.failed.contains("navigation-1"));
    }
    @Test void scopeIsRecheckedForEveryRequest() throws Exception {
        Scope s = scope(); Fake fake = new Fake(); fake.beforeRequest = () -> s.remove("lab.test");
        new BrowserCrawler(s, null, URI.create("https://lab.test/"), options(1, 0), d -> { }).run(fake, "page");
        assertTrue(fake.failed.contains("navigation-1"));
        assertThrows(IllegalArgumentException.class, () -> new BrowserCrawler(s, null, URI.create("https://lab.test/"), options(1, 0), d -> { }));
    }
    @Test void pageCapAndCancellationCloseTransport() throws Exception {
        Fake fake = new Fake();
        new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(1, 3), d -> { }).run(fake, "page");
        assertEquals(1, fake.visited.size());
        Fake cancelled = new Fake(); var crawl = new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(3, 3), d -> { });
        crawl.cancel(); assertThrows(CancellationException.class, () -> crawl.run(cancelled, "page")); assertTrue(cancelled.closed);
    }
    @Test void closedWorkerScriptDoesNotBlockIdleAndUngatedApisAreRemovedFirst() throws Exception {
        Fake fake = new Fake(); fake.worker = true;
        new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(1, 0), d -> { }).run(fake, "page");
        assertTrue(fake.calls.contains("Target.closeTarget " + Json.write(Map.of("targetId", "worker-1"))), fake.calls.toString());
        int init = -1, navigate = -1;
        for (int i = 0; i < fake.calls.size(); i++) {
            if (init < 0 && fake.calls.get(i).startsWith("Page.addScriptToEvaluateOnNewDocument")) init = i;
            if (navigate < 0 && fake.calls.get(i).startsWith("Page.navigate")) navigate = i;
        }
        assertTrue(init >= 0 && init < navigate, "API blocking must be installed before the first navigation");
        for (String api : List.of("'WebSocket'", "'Worker'", "'SharedWorker'", "'RTCPeerConnection'", "serviceWorker"))
            assertTrue(BrowserCrawler.BLOCK_UNGATED_APIS.contains(api), api);
    }
    @Test void webSocketCreationStopsTheCrawl() {
        Fake fake = new Fake(); fake.webSocket = true;
        var crawl = new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(3, 1), d -> { });
        var error = assertThrows(java.io.IOException.class, () -> crawl.run(fake, "page"));
        assertTrue(error.getMessage().contains("WebSocket")); assertTrue(fake.closed);
    }
    @Test void headlessPlanCleansUpParentChildAndProfile() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name").startsWith("Windows"), "POSIX process fixture");
        Path pid = tmp.resolve("child.pid"), executable = tmp.resolve("browser");
        Files.writeString(executable, "#!/bin/sh\nsleep 60 &\necho $! > '" + pid + "'\nwait\n");
        assertTrue(executable.toFile().setExecutable(true));
        var launcher = new BrowserLauncher(CertAuthority.loadOrCreate(tmp.resolve("ca")));
        var plan = launcher.prepareHeadless(executable.toString(), 18080);
        assertTrue(plan.command().contains("--headless=new")); assertTrue(plan.command().contains("--remote-debugging-port=0"));
        assertTrue(plan.command().contains("--proxy-bypass-list=<-loopback>"));
        long child;
        try {
            launcher.launch(plan, plan.command());
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while ((!Files.exists(pid) || Files.size(pid) == 0) && System.nanoTime() < until) Thread.sleep(20);
            child = Long.parseLong(Files.readString(pid).strip());
            Thread.sleep(150); // let launcher observe descendants
        } finally { launcher.close(); }
        assertFalse(ProcessHandle.of(child).map(ProcessHandle::isAlive).orElse(false));
        assertFalse(Files.exists(plan.profile()));
    }
    @Test void pageThatNeverGoesIdleIsSkippedAndLaterPagesAreStillVisited() throws Exception {
        Fake fake = new Fake(); fake.chatty.add("https://lab.test/chatty");
        fake.links.put("https://lab.test/", List.of("/chatty", "/after1", "/after2"));
        for (String leaf : List.of("chatty", "after1", "after2")) fake.links.put("https://lab.test/" + leaf, List.of());
        List<CrawlerEngine.Discovered> found = new CopyOnWriteArrayList<>();
        var crawl = new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(5, 1), found::add);
        crawl.run(fake, "page");
        assertEquals(List.of("https://lab.test/", "https://lab.test/chatty", "https://lab.test/after1", "https://lab.test/after2"), fake.visited);
        assertEquals(List.of("https://lab.test/chatty"), crawl.timedOutPages());
        assertTrue(found.stream().anyMatch(d -> d.url().equals("https://lab.test/after2") && d.visited()));
        assertTrue(found.stream().anyMatch(d -> d.url().equals("https://lab.test/chatty") && d.visited()));
        // The busy page is dropped before the next navigation, and the poll requests it made are not queued as pages.
        int blank = -1, next = -1;
        for (int i = 0; i < fake.calls.size(); i++) {
            if (fake.calls.get(i).equals("Page.navigate " + Json.write(Map.of("url", "about:blank")))) blank = i;
            if (fake.calls.get(i).equals("Page.navigate " + Json.write(Map.of("url", "https://lab.test/after1")))) next = i;
        }
        assertTrue(blank >= 0 && blank < next, fake.calls.toString());
        assertTrue(found.stream().noneMatch(d -> d.url().contains("/poll")), found.toString());
        assertTrue(fake.closed);
    }
    @Test void crawlStopsWhenEveryPageKeepsTimingOut() {
        Fake fake = new Fake(); fake.alwaysChatty = true;
        fake.links.put("https://lab.test/", List.of("/p1", "/p2", "/p3", "/p4", "/p5", "/p6", "/p7"));
        for (int i = 1; i <= 7; i++) fake.links.put("https://lab.test/p" + i, List.of());
        var crawl = new BrowserCrawler(scope(), null, URI.create("https://lab.test/"), options(20, 1), d -> { });
        var error = assertThrows(java.io.IOException.class, () -> crawl.run(fake, "page"));
        assertTrue(error.getMessage().contains("network idle"), error.getMessage());
        assertEquals(BrowserCrawler.MAX_CONSECUTIVE_TIMEOUTS, fake.visited.size());
        assertTrue(fake.closed);
    }
    static final class Fake implements CrawlTransport {
        Consumer<CdpEvent> listener = e -> { };
        final List<String> visited = new CopyOnWriteArrayList<>(), calls = new CopyOnWriteArrayList<>(), failed = new CopyOnWriteArrayList<>();
        final Set<String> chatty = ConcurrentHashMap.newKeySet(); final Map<String, List<String>> links = new ConcurrentHashMap<>();
        boolean closed, extraRequests, worker, webSocket, alwaysChatty; Runnable beforeRequest = () -> { };
        public Runnable subscribe(Consumer<CdpEvent> consumer) { listener = consumer; return () -> listener = e -> { }; }
        public void close() { closed = true; }
        void event(String method, Object params) { listener.accept(new CdpEvent(method, "page", Json.parse(Json.write(params)))); }
        void pause(String id, String url, String method, String type, String frame) {
            event("Fetch.requestPaused", Map.of("requestId", id, "request", Map.of("url", url, "method", method), "resourceType", type, "frameId", frame));
        }
        public CompletableFuture<JsonNode> send(String session, String method, Object params) {
            JsonNode p = Json.parse(Json.write(params)); calls.add(method + " " + Json.write(params));
            if (method.equals("Page.getFrameTree")) return done(Map.of("frameTree", Map.of("frame", Map.of("id", "main"))));
            if (method.equals("Page.navigate")) {
                String url = p.path("url").asText();
                if (url.equals("about:blank")) return done(Map.of("frameId", "main"));
                visited.add(url); beforeRequest.run();
                if (alwaysChatty || chatty.contains(url))
                    event("Network.requestWillBeSent", Map.of("requestId", "poll-" + visited.size(), "request", Map.of("url", "https://lab.test/poll?" + visited.size())));
                pause("navigation-" + visited.size(), url, "GET", "Document", "main");
                if (extraRequests) {
                    pause("post", "https://lab.test/write", "POST", "Fetch", "main");
                    pause("outside", "https://evil.test/", "GET", "Fetch", "main");
                    pause("logout", "https://lab.test/logout", "GET", "Fetch", "main");
                    pause("script-nav", "https://lab.test/other", "GET", "Document", "main");
                    pause("deep-frame", "https://lab.test/frame", "GET", "Document", "child");
                }
                if (worker) {
                    // Chromium reports a dedicated worker's script under the worker's target id; it never finishes once closed.
                    event("Network.requestWillBeSent", Map.of("requestId", "worker-1", "request", Map.of("url", "https://lab.test/worker.js")));
                    event("Target.attachedToTarget", Map.of("sessionId", "child", "targetInfo", Map.of("targetId", "worker-1", "type", "worker")));
                }
                if (webSocket) event("Network.webSocketCreated", Map.of("requestId", "ws", "url", "wss://lab.test/socket"));
                event("Network.requestWillBeSent", Map.of("requestId", "api", "request", Map.of("url", "https://lab.test/api")));
                event("Network.loadingFinished", Map.of("requestId", "api"));
            }
            if (method.equals("Fetch.failRequest")) failed.add(p.path("requestId").asText());
            if (method.equals("Runtime.evaluate")) {
                String dom = Json.write(Map.of("url", visited.getLast(), "links", links.getOrDefault(visited.getLast(), List.of("/next", "/next", "https://evil.test/", "javascript:bad()")),
                        "forms", List.of(Map.of("index", 0, "action", "https://lab.test/form", "method", "post"))));
                return done(Map.of("result", Map.of("value", dom)));
            }
            return done(Map.of());
        }
        CompletableFuture<JsonNode> done(Object value) { return CompletableFuture.completedFuture(Json.parse(Json.write(value))); }
    }
}
