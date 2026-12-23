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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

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

    private void crawl(String path, int depth) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        CrawlerEngine.crawlBlocking(new Upstream(group), scope, "127.0.0.1", port, false, path, new Options(50, depth),
                ScanControl.politeDelay(0), e -> { }, discovered::add);
    }
}
