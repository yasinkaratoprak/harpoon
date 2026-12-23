package com.harpoon;

import com.harpoon.core.AccessControlChecker;
import com.harpoon.core.Entry;
import com.harpoon.core.Identity;
import com.harpoon.core.Scope;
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
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** AccessControlChecker'ın kapsam/metot güvenlik kapılarını ve IDOR tespiti mantığını doğrular. */
class AccessControlCheckerTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/orders/42", ex -> {
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean ok = "session=A".equals(cookie) || "session=B".equals(cookie);
            String body = ok ? "{\"order\":42,\"owner\":\"A\"}" : "{\"error\":\"yetkisiz\"}";
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(ok ? 200 : 401, b.length);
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
        server.stop(0);
        group.shutdownGracefully();
    }

    /** Every Cookie line is replaced: a leftover one would keep the first user's session and fake an IDOR. */
    @Test
    void anIdentityReplacesEveryHeaderOfThatName() throws Exception {
        server.createContext("/two", ex -> {
            boolean owner = ex.getRequestHeaders().getOrDefault("Cookie", List.of()).toString().contains("session=A");
            byte[] b = (owner ? "{\"order\":42}" : "{}").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(owner ? 200 : 401, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        byte[] req = "GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: lang=en\r\nCookie: session=A\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        AccessControlChecker.Report r = new AccessControlChecker(upstream, scope)
                .check(new Entry(1, 0, false, "127.0.0.1", port, "GET", "/two", 200, req, null, 0),
                        List.of(new Identity("C", "Cookie: session=C"))).get(10, TimeUnit.SECONDS);
        assertEquals(200, r.baselineStatus());
        assertEquals(401, r.perIdentity().get(0).status());
        assertFalse(r.perIdentity().get(0).suspiciousAccess(), r.perIdentity().get(0).note());
    }

    private Entry baseline() {
        byte[] req = ("GET /orders/42 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: session=A\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port,
                "GET", "/orders/42", 0, req, null, 0);
    }

    @Test
    void refusesOutOfScopeHost() {
        AccessControlChecker checker = new AccessControlChecker(upstream, new Scope());
        ExecutionException ex = assertThrows(ExecutionException.class,
                () -> checker.check(baseline(), List.of()).get(5, TimeUnit.SECONDS));
        assertInstanceOf(IllegalStateException.class, ex.getCause());
    }

    @Test
    void skipsStateChangingMethodsWithoutAnyRequest() throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        AccessControlChecker checker = new AccessControlChecker(upstream, scope);
        byte[] req = "POST /orders/42 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port,
                "POST", "/orders/42", 0, req, null, 0);

        AccessControlChecker.Report report = checker.check(entry, List.of()).get(5, TimeUnit.SECONDS);
        assertEquals(1, report.perIdentity().size());
        assertEquals("(skipped)", report.perIdentity().get(0).identityName());
    }

    @Test
    void flagsIdorWhenOtherIdentityAlsoSucceeds() throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        AccessControlChecker checker = new AccessControlChecker(upstream, scope);

        List<Identity> identities = List.of(
                new Identity("User B", "Cookie: session=B"),
                new Identity("Unauthenticated", "Cookie: session=invalid"));

        AccessControlChecker.Report report = checker.check(baseline(), identities).get(10, TimeUnit.SECONDS);
        assertEquals(200, report.baselineStatus());

        var userB = report.perIdentity().get(0);
        assertTrue(userB.suspiciousAccess(), "User B also got a successful response, so it should be flagged suspicious");

        var anon = report.perIdentity().get(1);
        assertFalse(anon.suspiciousAccess());
        assertEquals(401, anon.status());
    }

    @Test
    void flagsIdorEvenWhenOtherIdentityReceivesSignificantlyLarger200Body() throws Exception {
        server.createContext("/admin/users", ex -> {
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            if ("session=A".equals(cookie)) {
                byte[] b = "{\"self\":\"A\"}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                try (var os = ex.getResponseBody()) {
                    os.write(b);
                }
            } else if ("session=B".equals(cookie)) {
                // Boyutu baseline'dan >%20 çok daha büyük bir 200 OK yanıtı (tüm kullanıcı listesi sızıntısı)
                byte[] b = ("{\"users\":[" + "\"user_record_data\",".repeat(30) + "\"end\"]}").getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                try (var os = ex.getResponseBody()) {
                    os.write(b);
                }
            } else if ("session=softdeny".equals(cookie)) {
                byte[] b = "{\"status\":\"error\",\"message\":\"Access Denied: unauthorized\"}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                try (var os = ex.getResponseBody()) {
                    os.write(b);
                }
            } else {
                ex.sendResponseHeaders(200, -1);
            }
        });

        Scope scope = new Scope();
        scope.add("127.0.0.1");
        AccessControlChecker checker = new AccessControlChecker((com.harpoon.core.RequestSender) upstream, scope);
        byte[] req = "GET /admin/users HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: session=A\r\nConnection: close\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(2, System.currentTimeMillis(), false, "127.0.0.1", port,
                "GET", "/admin/users", 0, req, null, 0);

        List<Identity> identities = List.of(
                new Identity("User B (large body)", "Cookie: session=B"),
                new Identity("Soft 200 Denial", "Cookie: session=softdeny"),
                new Identity("Empty 200", "Cookie: session=empty"));

        AccessControlChecker.Report report = checker.check(entry, identities).get(10, TimeUnit.SECONDS);
        assertTrue(report.perIdentity().get(0).suspiciousAccess(),
                "200 OK with >20% larger body must still be flagged as suspicious access");
        assertFalse(report.perIdentity().get(1).suspiciousAccess(),
                "Soft-200 denial containing 'Access Denied' should not be flagged as suspicious");
        assertFalse(report.perIdentity().get(2).suspiciousAccess(),
                "Empty 200 body when baseline is non-empty should not be flagged as suspicious");
    }
}
