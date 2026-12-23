package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.Upstream;
import com.harpoon.core.scan.ScanControl;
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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** False positives and false negatives of the active scanner, each against a small local application. */
class ActiveScannerAccuracyTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private int port;
    private final List<String> queries = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    // ---- which parameter is probed ----

    @Test
    void aProbeGoesIntoItsOwnParameterEvenWhenAnotherNameEndsTheSame() throws Exception {
        page("/item", "text/html", q -> "ok");
        // %31 is "1" written in a form the scanner would not write itself, so the value is not found as text.
        scan("/item?xid=1&id=%31");
        assertEquals(1, queries.stream().filter(q -> q.matches("xid=1&id=mzk[0-9a-f]+")).count() / 2,
                "id must get its own reflection pair: " + queries);
        assertEquals(1, queries.stream().filter(q -> q.matches("xid=mzk[0-9a-f]+&id=%31")).count() / 2,
                "xid must not receive the probes meant for id: " + queries);
    }

    // ---- helpers ----

    private void page(String path, String type, UnaryOperator<String> body) {
        server.createContext(path, ex -> {
            String raw = ex.getRequestURI().getRawQuery();
            queries.add(String.valueOf(raw));
            String q = raw == null || !raw.startsWith("q=") ? "" : URLDecoder.decode(raw.substring(2), StandardCharsets.UTF_8);
            respond(ex, type, body.apply(q));
        });
    }

    private List<Issue> scan(String target) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        byte[] req = ("GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, 0, false, "127.0.0.1", port, "GET", target, 200, req, null, 0);
        return new ActiveScanner(new Upstream(group), scope)
                .scanBlocking(entry, ScanControl.politeDelay(0), List.of("GET"), 0);
    }

    private static void respond(HttpExchange ex, String type, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(200, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
