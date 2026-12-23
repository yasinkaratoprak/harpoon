package com.harpoon.browser;

import com.harpoon.core.*;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class BrowserCrawlerIntegrationTest {
    @TempDir Path tmp;
    @Test @Timeout(60) void javascriptRoutesAndXhrUseNormalProxyWhileUnsafeRequestsAreBlocked() throws Exception {
        String browser;
        try { browser = BrowserLauncher.discover(BrowserLauncher.Family.CHROMIUM, "").toString(); }
        catch (java.io.IOException e) {
            String reason = "Skipping browser crawl integration: no Chromium installed (explicit path discovery failed).";
            System.out.println(reason); assumeTrue(false, reason); return;
        }
        AtomicInteger blockedHost = new AtomicInteger(), writes = new AtomicInteger(), sockets = new AtomicInteger(), workers = new AtomicInteger();
        HttpServer foreign = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        foreign.createContext("/", e -> { blockedHost.incrementAndGet(); e.sendResponseHeaders(200, -1); e.close(); });
        foreign.start();
        HttpServer fixture = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        fixture.createContext("/", e -> {
            String path = e.getRequestURI().getPath(); String body;
            if (path.equals("/write")) writes.incrementAndGet();
            if (path.equals("/socket")) sockets.incrementAndGet();
            if (path.equals("/worker-call")) workers.incrementAndGet();
            if (path.equals("/")) {
                body = """
                    <!doctype html><title>JS crawl fixture</title>
                    <script>
                    const a=document.createElement('a'); a.href='/dynamic'; a.textContent='dynamic'; document.documentElement.appendChild(a);
                    fetch('/api').catch(()=>{});
                    fetch('/write',{method:'POST',body:'must not arrive'}).catch(()=>{});
                    fetch('http://127.0.0.1:%d/outside').catch(()=>{});
                    try { new WebSocket('ws://'+location.host+'/socket'); } catch(e) {}
                    try { new Worker('/worker.js'); } catch(e) {}
                    </script><form action='/form' method='post'><input name='x' value='y'></form>
                    """.formatted(foreign.getAddress().getPort());
            } else if (path.equals("/worker.js")) body = "fetch('/worker-call');";
            else body = path.equals("/api") ? "{\"ok\":true}" : "<html><title>Loaded</title>ok</html>";
            e.getResponseHeaders().add("Content-Type", path.equals("/worker.js") ? "text/javascript" : path.equals("/api") ? "application/json" : "text/html");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8); e.sendResponseHeaders(200, bytes.length); e.getResponseBody().write(bytes); e.close();
        });
        fixture.start();
        List<Entry> history = new CopyOnWriteArrayList<>();
        List<CrawlerEngine.Discovered> discovered = new CopyOnWriteArrayList<>();
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), history::add)) {
            engine.scope.add("127.0.0.1");
            int proxyPort;
            try (var available = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { proxyPort = available.getLocalPort(); }
            engine.startProxy("127.0.0.1", proxyPort);
            URI seed = URI.create("http://127.0.0.1:" + fixture.getAddress().getPort() + "/");
            var options = new BrowserCrawler.Options(5, 1, true, false, 250, 750, 15_000, browser, List.of());
            var crawl = new BrowserCrawler(engine.scope, engine.scopeGuard, seed, options, discovered::add);
            crawl.run(engine.ca, engine.listeningPort());
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (history.stream().noneMatch(e -> e.path().equals("/dynamic")) && System.nanoTime() < deadline) Thread.sleep(25);
            assertTrue(discovered.stream().anyMatch(d -> d.url().endsWith("/dynamic") && d.visited()), discovered.toString());
            assertTrue(discovered.stream().anyMatch(d -> d.url().endsWith("/api")), discovered.toString());
            assertTrue(history.stream().anyMatch(e -> e.path().equals("/dynamic")), "DOM route should be recorded by normal proxy");
            assertTrue(history.stream().anyMatch(e -> e.path().equals("/api")), "XHR should be recorded by normal proxy");
            assertEquals(0, blockedHost.get(), "same-origin applies to script traffic");
            assertEquals(0, writes.get(), "POST is blocked");
            assertEquals(0, sockets.get(), "WebSockets are blocked");
            assertEquals(0, workers.get(), "workers are paused before execution");
        } finally { fixture.stop(0); foreign.stop(0); }
    }
    @Test @Timeout(90) void redirectedSeedWithFramesAndUnusualUrlsIsCrawledWithinTheBudget() throws Exception {
        String browser;
        try { browser = BrowserLauncher.discover(BrowserLauncher.Family.CHROMIUM, "").toString(); }
        catch (java.io.IOException e) {
            String reason = "Skipping browser crawl integration: no Chromium installed (explicit path discovery failed).";
            System.out.println(reason); assumeTrue(false, reason); return;
        }
        HttpServer fixture = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        List<String> seen = new CopyOnWriteArrayList<>();
        fixture.createContext("/", e -> {
            String path = e.getRequestURI().getRawPath(); String body = "<!doctype html>ok"; seen.add(path);
            if (path.equals("/%C3%BCber/")) { e.getResponseHeaders().add("Location", "/home"); e.sendResponseHeaders(302, -1); e.close(); return; }
            if (path.equals("/home")) body = "<!doctype html><iframe src='/frame1'></iframe><iframe src='/frame2'></iframe>"
                    + "<a href='/list?ids=1|2'>l</a><a href='/over-budget'>o</a><script>fetch('/api?filter={\"a\":1}').catch(()=>{})</script>";
            e.getResponseHeaders().add("Content-Type", "text/html");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8); e.sendResponseHeaders(200, bytes.length); e.getResponseBody().write(bytes); e.close();
        });
        fixture.start();
        List<CrawlerEngine.Discovered> discovered = new CopyOnWriteArrayList<>();
        List<Entry> history = new CopyOnWriteArrayList<>();
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), history::add)) {
            engine.scope.add("127.0.0.1");
            int proxyPort;
            try (var available = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { proxyPort = available.getLocalPort(); }
            engine.startProxy("127.0.0.1", proxyPort);
            URI seed = URI.create("http://127.0.0.1:" + fixture.getAddress().getPort() + "/\u00fcber/");
            var options = new BrowserCrawler.Options(2, 1, true, false, 250, 750, 15_000, browser, List.of());
            new BrowserCrawler(engine.scope, engine.scopeGuard, seed, options, discovered::add).run(engine.ca, engine.listeningPort());
            for (String path : List.of("/%C3%BCber/", "/home", "/frame1", "/frame2"))
                assertTrue(seen.contains(path), path + " " + seen);
            // The JDK's test server refuses a raw { itself, so the proxy's history shows that the request went out.
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (history.stream().noneMatch(e -> e.path().startsWith("/api?filter={")) && System.nanoTime() < deadline) Thread.sleep(25);
            assertTrue(history.stream().anyMatch(e -> e.path().startsWith("/api?filter={")), history.stream().map(Entry::path).toList().toString());
            assertEquals(2, discovered.stream().filter(CrawlerEngine.Discovered::visited).count(), discovered.toString());
            assertTrue(discovered.stream().anyMatch(d -> d.url().contains("ids=1%7C2")), discovered.toString());
        } finally { fixture.stop(0); }
    }
    @Test @Timeout(90) void chattyPageIsSkippedAndTheCrawlContinues() throws Exception {
        String browser;
        try { browser = BrowserLauncher.discover(BrowserLauncher.Family.CHROMIUM, "").toString(); }
        catch (java.io.IOException e) {
            String reason = "Skipping browser crawl integration: no Chromium installed (explicit path discovery failed).";
            System.out.println(reason); assumeTrue(false, reason); return;
        }
        HttpServer fixture = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        fixture.createContext("/", e -> {
            String path = e.getRequestURI().getPath(); String body;
            if (path.equals("/")) body = "<!doctype html><a href='/chatty'>c</a><a href='/after1'>1</a><a href='/after2'>2</a>";
            else if (path.equals("/chatty")) body = "<!doctype html><script>setInterval(()=>fetch('/poll?'+Math.random()),100)</script>chatty";
            else body = "<!doctype html><title>" + path + "</title>ok";
            e.getResponseHeaders().add("Content-Type", "text/html");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8); e.sendResponseHeaders(200, bytes.length); e.getResponseBody().write(bytes); e.close();
        });
        fixture.start();
        List<Entry> history = new CopyOnWriteArrayList<>();
        List<CrawlerEngine.Discovered> discovered = new CopyOnWriteArrayList<>();
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), history::add)) {
            engine.scope.add("127.0.0.1");
            int proxyPort;
            try (var available = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { proxyPort = available.getLocalPort(); }
            engine.startProxy("127.0.0.1", proxyPort);
            URI seed = URI.create("http://127.0.0.1:" + fixture.getAddress().getPort() + "/");
            var options = new BrowserCrawler.Options(6, 1, true, false, 250, 750, 3_000, browser, List.of());
            var crawl = new BrowserCrawler(engine.scope, engine.scopeGuard, seed, options, discovered::add);
            crawl.run(engine.ca, engine.listeningPort());
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (history.stream().noneMatch(e -> e.path().equals("/after2")) && System.nanoTime() < deadline) Thread.sleep(25);
            assertEquals(1, crawl.timedOutPages().size(), crawl.timedOutPages().toString());
            for (String leaf : List.of("/chatty", "/after1", "/after2")) {
                assertTrue(discovered.stream().anyMatch(d -> d.url().endsWith(leaf) && d.visited()), leaf + " " + discovered);
                assertTrue(history.stream().anyMatch(e -> e.path().equals(leaf)), leaf + " should be recorded by the proxy");
            }
            assertTrue(discovered.stream().noneMatch(d -> d.url().contains("/poll") && d.visited()), "poll requests are not pages");
        } finally { fixture.stop(0); }
    }
}
