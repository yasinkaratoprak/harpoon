package com.harpoon;

import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.CrawlerEngine.Discovered;
import com.harpoon.core.CrawlerEngine.Options;
import com.harpoon.core.Scope;
import com.harpoon.core.Upstream;
import com.harpoon.core.scan.ScanControl;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which addresses the crawler really requests, checked at a local server that records every request target. */
class CrawlerLinksTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private int port;
    private final List<String> requested = new CopyOnWriteArrayList<>();
    private final List<Discovered> discovered = new ArrayList<>();
    /** Request target to HTML body; anything else is an empty 404 page. */
    private final Map<String, String> pages = new ConcurrentHashMap<>();
    /** Request target to Location value of a 302. */
    private final Map<String, String> redirects = new ConcurrentHashMap<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String target = ex.getRequestURI().toString();
            requested.add(target);
            String location = redirects.get(target);
            if (location != null) {
                ex.getResponseHeaders().set("Location", location);
                ex.sendResponseHeaders(302, -1);
                ex.close();
                return;
            }
            byte[] body = pages.getOrDefault(target, "").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            ex.sendResponseHeaders(pages.containsKey(target) ? 200 : 404, body.length == 0 ? -1 : body.length);
            if (body.length > 0) {
                ex.getResponseBody().write(body);
            }
            ex.close();
        });
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    @Test
    void linksAreReadTheWayABrowserReadsThem() throws Exception {
        pages.put("/shop/list.php?sort=a", """
                <a href="?page=2">next</a>
                <a href="/item?id=7&amp;ref=list">escaped ampersand</a>
                <a href="/x?copy=1&lt=2">a parameter that only looks like an entity</a>
                <a href=/unquoted>unquoted</a>
                <a href="/my file.html">space</a>
                <a href="/giriş">non-ASCII</a>
                <a href="/it's">apostrophe</a>
                <a href="../../../top">above the root</a>
                <a href="/{{route}}">template</a>
                <script>window.src=notalink; location.href=other;</script>
                """);
        crawl("/shop/list.php?sort=a", 1);
        assertEquals(List.of("/shop/list.php?sort=a", "/shop/list.php?page=2", "/item?id=7&ref=list", "/x?copy=1&lt=2",
                "/my%20file.html", "/giri%C5%9F", "/it's", "/top", "/unquoted"), requested);
    }

    @Test
    void relativeLinksFollowTheBaseElement() throws Exception {
        pages.put("/index.html", "<head><base href=\"/app/v2/\"></head><a href=\"users\">u</a><a href=\"?q=1\">q</a>");
        crawl("/index.html", 1);
        assertTrue(requested.contains("/app/v2/users"), requested.toString());
        assertTrue(requested.contains("/app/v2/?q=1"), requested.toString());
        assertFalse(requested.contains("/users"), requested.toString());
    }

    @Test
    void redirectsAreFollowedInsideTheScopeOnly() throws Exception {
        redirects.put("/", "/login?next=%2F");
        redirects.put("/old", "http://elsewhere.invalid/landing");
        redirects.put("/loop", "/loop");
        pages.put("/login?next=%2F", "<a href='/old'>old</a><a href='/loop'>loop</a><a href='/help'>help</a>");
        crawl("/", 1);
        assertEquals(List.of("/", "/login?next=%2F", "/old", "/loop", "/help"), requested,
                "the redirect of the start page costs no depth and nothing is requested twice");
        Discovered outside = discovered.stream().filter(d -> d.host().equals("elsewhere.invalid")).findFirst()
                .orElseThrow(() -> new AssertionError("the out-of-scope redirect target is listed: " + discovered));
        assertFalse(outside.visited());
    }

    @Test
    void aRedirectToAnAddressTheProfileRefusesIsNotFollowed() throws Exception {
        redirects.put("/", "/logout");
        ScanControl polite = ScanControl.politeDelay(0);
        ScanControl noLogout = new ScanControl() {
            @Override
            public <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request) {
                return polite.send(host, request);
            }

            @Override
            public void sleep(long millis) {
                polite.sleep(millis);
            }

            @Override
            public boolean isCancelled() {
                return false;
            }

            @Override
            public boolean allows(String method, String path) {
                return !path.contains("logout");
            }
        };
        crawl("/", 2, noLogout);
        assertEquals(List.of("/"), requested);
    }

    @Test
    void aPageThatIsAlsoAFormTargetIsStillVisitedThroughALink() throws Exception {
        pages.put("/", "<form action='/search'></form><form action='/buy' method='post'></form><a href='/about'>a</a>");
        pages.put("/about", "<a href='/search'>search</a>");
        crawl("/", 2);
        assertEquals(List.of("/", "/about", "/search"), requested, "/search is linked, /buy is only a form");
        assertEquals(2, discovered.stream().filter(d -> d.status() == -1).count(), "both forms are listed once");
    }

    private void crawl(String path, int depth) throws Exception {
        crawl(path, depth, ScanControl.politeDelay(0));
    }

    private void crawl(String path, int depth, ScanControl control) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        CrawlerEngine.crawlBlocking(new Upstream(group), scope, "127.0.0.1", port, false, path, new Options(50, depth),
                control, e -> { }, discovered::add);
    }

    @Test
    void aMetaRefreshIsFollowedAndAnUnquotedFormTargetIsListed() throws Exception {
        pages.put("/", "<meta http-equiv=\"refresh\" content=\"5; URL='/later?a=1&amp;b=2'\"><form action=/send method=post>");
        crawl("/", 1);
        assertTrue(requested.contains("/later?a=1&b=2"), requested.toString());
        assertFalse(requested.contains("/send"), "forms are never sent: " + requested);
        assertTrue(discovered.stream().anyMatch(d -> d.url().endsWith("/send") && d.status() == -1), discovered.toString());
    }
}
