package com.harpoon;

import com.harpoon.core.AccessControlChecker;
import com.harpoon.core.Entry;
import com.harpoon.core.Identity;
import com.harpoon.core.IdentityMatrix;
import com.harpoon.core.IdentityMatrix.IdentitySpec;
import com.harpoon.core.Macro;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the access control test and the identity matrix make of the same answers: user A owns the page, B asks for it. */
class AccessControlAccuracyTest {

    private static final String LAYOUT = "<!doctype html><nav>" + "<a href=/x>menu item</a>".repeat(20) + "</nav>";
    private static final String ORDER = "<h1>Order 42</h1><p>Ada Lovelace, 12 Example Street, London, total 310.50</p>";

    @Test
    void aLoginPageWithoutAnyKnownPhraseIsADenial() throws Exception {
        assertFinding(false, r -> page(owner(r) ? LAYOUT + ORDER
                : LAYOUT + "<form><input name=user><input name=pw type=\"password\"><button>Log in</button></form>"));
    }

    @Test
    void aDenialIsRecognisedEvenWhenTheOwnersPageHasAnotherOfThePhrases() throws Exception {
        assertFinding(false, r -> page(owner(r) ? LAYOUT + ORDER + "<a>Sign in history</a>"
                : LAYOUT + "<h1>Access denied</h1>"));
    }

    @Test
    void aSignInLinkNextToTheOwnersDataIsNotADenial() throws Exception {
        assertFinding(true, r -> page((owner(r) ? "<a href=/out>Sign out</a>" : "<a href=/in>Sign in</a>") + LAYOUT + ORDER));
        // The same link on a page without the data is a denial.
        assertFinding(false, r -> page((owner(r) ? "<a href=/out>Sign out</a>" : "<a href=/in>Sign in</a>") + LAYOUT
                + (owner(r) ? ORDER : "")));
    }

    @Test
    void aCacheValidatorInTheRecordedRequestDoesNotHideTheAnswer() throws Exception {
        assertFinding(true, r -> r.contains("If-None-Match") ? "HTTP/1.1 304 Not Modified\r\n\r\n" : page(ORDER));
    }

    @Test
    void anExpiredBaselineSessionIsNotReportedAsAWorkingDenial() throws Exception {
        RequestSender sender = fake(r -> "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n");
        AccessControlChecker.IdentityResult r = check(sender, 80);
        assertFalse(r.suspiciousAccess());
        assertTrue(r.note().startsWith("Inconclusive"), r.note());
    }

    @Test
    void aSessionRuleDoesNotLogTheOtherIdentityInAsTheOwner() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/order", ex -> {
            boolean owner = "session=A".equals(ex.getRequestHeaders().getFirst("Cookie"));
            byte[] body = (owner ? ORDER : "no").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(owner ? 200 : 401, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/login", ex -> {
            ex.getResponseHeaders().set("Set-Cookie", "session=A");
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        MultiThreadIoEventLoopGroup group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        SessionRules rules = new SessionRules();
        rules.add(new Macro("login", List.of(
                new Macro.Step("GET /login HTTP/1.1\nHost: 127.0.0.1\n\n", "session=(\\w+)", "s"))));
        rules.add(new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401", "127.0.0.1", "login", "s",
                SessionRule.InjectTarget.COOKIE, "session"));
        try (SessionAwareSender sender = new SessionAwareSender(new Upstream(group), rules)) {
            int port = server.getAddress().getPort();
            AccessControlChecker.IdentityResult r = check(sender, port);
            assertEquals(401, r.status(), "B must be judged by its own session: " + r.note());
            assertFalse(r.suspiciousAccess(), r.note());
            assertTrue(matrix(sender, port).isEmpty());
        } finally {
            server.stop(0);
            group.shutdownGracefully();
        }
    }

    // ---- helpers ----

    private static void assertFinding(boolean expected, Function<String, String> answer) throws Exception {
        AccessControlChecker.IdentityResult r = check(fake(answer), 80);
        assertEquals(expected, r.suspiciousAccess(), "access control: " + r.status() + " " + r.note());
        List<IdentityMatrix.Cell> cells = matrix(fake(answer), 80);
        assertEquals(expected, !cells.isEmpty(), "identity matrix: " + cells);
    }

    private static AccessControlChecker.IdentityResult check(RequestSender sender, int port) throws Exception {
        return new AccessControlChecker(sender, scope()).check(entry(port), List.of(new Identity("B", "Cookie: session=B")))
                .get(20, TimeUnit.SECONDS).perIdentity().get(0);
    }

    private static List<IdentityMatrix.Cell> matrix(RequestSender sender, int port) throws Exception {
        List<IdentitySpec> ids = List.of(new IdentitySpec("A", "", false, "", false),
                new IdentitySpec("B", "Cookie: session=B", false, "", true));
        return IdentityMatrix.findingCells(new IdentityMatrix(sender, scope(), new SessionRules())
                .run(entry(port), ids, IdentityMatrix.Options.defaults().withRun(true).withDelay(0))
                .get(20, TimeUnit.SECONDS), ids);
    }

    private static RequestSender fake(Function<String, String> answer) {
        return (host, port, tls, request) -> CompletableFuture.completedFuture(
                answer.apply(new String(request, StandardCharsets.ISO_8859_1)).getBytes(StandardCharsets.UTF_8));
    }

    private static boolean owner(String request) {
        return request.contains("session=A");
    }

    private static String page(String body) {
        return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + body;
    }

    private static Scope scope() {
        Scope s = new Scope();
        s.addTransient("127.0.0.1");
        return s;
    }

    private static Entry entry(int port) {
        byte[] request = ("GET /order HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: session=A\r\nIf-None-Match: \"v1\"\r\n"
                + "Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, 0, false, "127.0.0.1", port, "GET", "/order", 200, request, null, 0);
    }
}
