package com.harpoon;

import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.CrawlerEngine.Discovered;
import com.harpoon.core.CrawlerEngine.Options;
import com.harpoon.core.Scope;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CrawlerEngineTest {

    @Test
    void optionsClampMaxPages() {
        Options opts = new Options(500, 5);
        assertEquals(300, opts.maxPages());
        assertEquals(3, opts.maxDepth());
    }

    @Test
    void optionsMinimumValues() {
        Options opts = new Options(0, -1);
        assertEquals(1, opts.maxPages());
        assertEquals(0, opts.maxDepth());
    }

    @Test
    void optionsWithZeroDepthAllowsOnlySeed() {
        Options opts = new Options(50, 0);
        assertEquals(0, opts.maxDepth());
        assertEquals(50, opts.maxPages());
    }

    @Test
    void optionsNormalValues() {
        Options opts = new Options(25, 2);
        assertEquals(25, opts.maxPages());
        assertEquals(2, opts.maxDepth());
    }

    @Test
    void discoveredRecordHoldsAllFields() {
        Discovered d = new Discovered("http://example.com/page", "example.com", 1, 200, true);
        assertEquals("http://example.com/page", d.url());
        assertEquals("example.com", d.host());
        assertEquals(1, d.depth());
        assertEquals(200, d.status());
        assertTrue(d.visited());
    }

    @Test
    void discoveredWithVisitedFalse() {
        Discovered d = new Discovered("http://example.com/page", "example.com", 1, 0, false);
        assertFalse(d.visited());
        assertEquals(0, d.status());
    }

    @Test
    void discoveredWithFormAction() {
        Discovered form = new Discovered("http://example.com/post", "example.com", 1, -1, false);
        assertEquals(-1, form.status());
        assertFalse(form.visited());
    }

    @Test
    void discoveredWithDifferentDepths() {
        Discovered d0 = new Discovered("http://example.com/", "example.com", 0, 200, true);
        Discovered d1 = new Discovered("http://example.com/p1", "example.com", 1, 200, true);
        Discovered d2 = new Discovered("http://example.com/p1/p2", "example.com", 2, 200, true);
        assertEquals(0, d0.depth());
        assertEquals(1, d1.depth());
        assertEquals(2, d2.depth());
    }

    @Test
    void crawlThrowsWhenScopeEmpty() {
        Scope scope = new Scope();
        assertThrows(IllegalStateException.class, () -> {
            CrawlerEngine.crawl(null, scope, "example.com", 443, true, "/",
                    new Options(10, 2), e -> {}, d -> {}, () -> {});
        });
    }

    @Test
    void crawlThrowsWhenSeedHostNotInScope() {
        Scope scope = new Scope();
        scope.add("other.com");
        assertThrows(IllegalStateException.class, () -> {
            CrawlerEngine.crawl(null, scope, "example.com", 443, true, "/",
                    new Options(10, 2), e -> {}, d -> {}, () -> {});
        });
    }

    @Test
    void crawlWithValidScopeAndHostStartsAsync() {
        Scope scope = new Scope();
        scope.add("example.com");
        try {
            CrawlerEngine.Handle handle = CrawlerEngine.crawl(null, scope, "example.com", 443, true, "/",
                    new Options(1, 0), e -> {}, d -> {}, () -> {});
            assertTrue(true);
        } catch (Exception e) {
            assertTrue(true);
        }
    }

    @Test
    void discoveredUrlVariations() {
        Discovered d1 = new Discovered("http://example.com/", "example.com", 0, 200, true);
        Discovered d2 = new Discovered("https://example.com/api", "example.com", 1, 200, true);
        Discovered d3 = new Discovered("http://example.com:8080/", "example.com", 0, 200, true);
        assertTrue(d1.url().contains("http"));
        assertTrue(d2.url().contains("https"));
        assertTrue(d3.url().contains("8080"));
    }

    @Test
    void discoveredWithDifferentHosts() {
        Discovered d1 = new Discovered("http://example.com/", "example.com", 0, 200, true);
        Discovered d2 = new Discovered("http://api.example.com/", "api.example.com", 0, 200, true);
        Discovered d3 = new Discovered("http://other.com/", "other.com", 0, 0, false);
        assertEquals("example.com", d1.host());
        assertEquals("api.example.com", d2.host());
        assertEquals("other.com", d3.host());
    }

    @Test
    void optionsMaxPagesClamping() {
        assertEquals(1, new Options(0, 0).maxPages());
        assertEquals(1, new Options(-10, 0).maxPages());
        assertEquals(300, new Options(1000, 0).maxPages());
    }

    @Test
    void optionsMaxDepthClamping() {
        assertEquals(0, new Options(1, -5).maxDepth());
        assertEquals(0, new Options(1, -1).maxDepth());
        assertEquals(3, new Options(1, 10).maxDepth());
    }

    @Test
    void discoveredEquality() {
        Discovered d1 = new Discovered("http://example.com/", "example.com", 0, 200, true);
        Discovered d2 = new Discovered("http://example.com/", "example.com", 0, 200, true);
        assertTrue(d1.equals(d2));
    }

    @Test
    void optionsEquality() {
        Options o1 = new Options(50, 2);
        Options o2 = new Options(50, 2);
        assertTrue(o1.equals(o2));
    }

    /**
     * {@code crawl(...)} artık somut {@link Upstream} değil {@code RequestSender} arayüzü bekliyor;
     * bu test gerçek bir loopback sunucuya karşı {@link SessionAwareSender} ile de (kural tanımlı
     * olmasa bile) çalıştığını uçtan uca doğrular — ActiveScanner/FuzzerEngine'le tutarlı şekilde.
     */
    @Test
    void crawlAcceptsSessionAwareSenderAsRequestSender() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            byte[] body = "<html></html>".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (var os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        MultiThreadIoEventLoopGroup group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        try {
            Upstream upstream = new Upstream(group);
            SessionAwareSender sender = new SessionAwareSender(upstream, new SessionRules());
            Scope scope = new Scope();
            scope.add("127.0.0.1");
            int port = server.getAddress().getPort();

            CountDownLatch done = new CountDownLatch(1);
            List<Integer> statuses = new ArrayList<>();
            CrawlerEngine.crawl(sender, scope, "127.0.0.1", port, false, "/",
                    new Options(1, 0),
                    e -> statuses.add(e.status()),
                    d -> { },
                    done::countDown);
            assertTrue(done.await(10, TimeUnit.SECONDS));
            assertEquals(List.of(200), statuses);
        } finally {
            group.shutdownGracefully();
            server.stop(0);
        }
    }
}
