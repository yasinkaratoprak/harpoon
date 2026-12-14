package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Severity;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ActiveScanner'ın kapsam/metot güvenlik kapılarını ve yerel bir test sunucusuna karşı
 * yansıma + hata imzası kontrollerini doğrular. Gerçek bir ağ hedefi kullanılmaz.
 */
class ActiveScannerTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/test", ex -> {
            String rawQuery = ex.getRequestURI().getRawQuery();
            String q = param(rawQuery, "q");
            String body = (q != null && q.contains("'"))
                    ? "ERROR: SQL syntax error near '" + q + "'"
                    : "<html>result: " + q + "</html>";
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        // A PostgreSQL-backed search with a string parameter: only the quoted pg_sleep payload delays it,
        // and a double quote (not a single one) breaks its query.
        server.createContext("/pg", ex -> {
            String q = param(ex.getRequestURI().getRawQuery(), "q");
            String body = "<html>found nothing</html>";
            if (q != null && q.contains("' AND 1=(SELECT 1 FROM PG_SLEEP(5))-- -")) {
                try {
                    Thread.sleep(4_300);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else if (q != null && q.endsWith("\"")) {
                body = "ERROR: unterminated quoted identifier; syntax error at or near \"\"\"";
            }
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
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
    void refusesOutOfScopeHost() {
        Scope scope = new Scope(); // boş kapsam: hiçbir host kapsamda değil
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        Entry entry = getEntry("q=test");

        ExecutionException ex = assertThrows(ExecutionException.class,
                () -> scanner.scan(entry).get(5, TimeUnit.SECONDS));
        assertInstanceOf(IllegalStateException.class, ex.getCause());
    }

    @Test
    void skipsStateChangingMethodsWithoutAnyRequest() throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        byte[] req = ("POST /test HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port,
                "POST", "/test", 0, req, null, 0);

        List<Issue> issues = scanner.scan(entry).get(5, TimeUnit.SECONDS);
        assertEquals(1, issues.size());
        assertEquals(Severity.INFO, issues.get(0).severity());
        assertEquals("Active scan skipped", issues.get(0).title());
    }

    @Test
    void findsReflectedParameterAndErrorSignature() throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        Entry entry = getEntry("q=test");

        List<Issue> issues = scanner.scan(entry).get(30, TimeUnit.SECONDS);

        assertTrue(issues.stream().anyMatch(i -> i.title().startsWith("Reflected parameter")),
                "expected a reflection finding: " + issues);
        assertTrue(issues.stream().anyMatch(i -> i.title().startsWith("Error-based injection indicator")),
                "expected an error-signature finding: " + issues);
    }

    /**
     * {@code ActiveScanner}'ın kurucusu artık somut {@link Upstream} değil {@code RequestSender}
     * arayüzü bekliyor; bu test {@link SessionAwareSender}'ın da (kural tanımlı olmasa bile) kabul
     * edildiğini ve gerçek bir taramayı uçtan uca tamamladığını doğrular.
     */
    @Test
    void acceptsSessionAwareSenderAsRequestSender() throws Exception {
        SessionAwareSender sender = new SessionAwareSender(upstream, new SessionRules());
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(sender, scope);
        Entry entry = getEntry("q=test");

        List<Issue> issues = scanner.scan(entry).get(30, TimeUnit.SECONDS);
        assertTrue(issues.stream().anyMatch(i -> i.title().startsWith("Reflected parameter")),
                "expected a reflection finding: " + issues);
    }

    @Test
    void findsAPostgresTimeDelayAndADoubleQuoteErrorInAStringParameter() throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        Entry entry = getEntry("/pg", "q=books");

        List<Issue> issues = scanner.scan(entry).get(90, TimeUnit.SECONDS);

        Issue timing = issues.stream().filter(i -> i.title().equals("Time-based injection indicator: q"))
                .findFirst().orElseThrow(() -> new AssertionError("expected a time-based finding: " + issues));
        assertTrue(timing.detail().contains("PostgreSQL delay (string context)"), timing.detail());
        Issue error = issues.stream().filter(i -> i.title().equals("Error-based injection indicator: q"))
                .findFirst().orElseThrow(() -> new AssertionError("expected an error finding: " + issues));
        assertTrue(error.detail().contains("a double quote"), error.detail());
    }

    private Entry getEntry(String query) {
        return getEntry("/test", query);
    }

    private Entry getEntry(String path, String query) {
        byte[] req = ("GET " + path + "?" + query + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port,
                "GET", path + "?" + query, 0, req, null, 0);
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
}
