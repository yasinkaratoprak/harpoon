package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.IdentityMatrix;
import com.harpoon.core.IdentityMatrix.Cell;
import com.harpoon.core.IdentityMatrix.IdentitySpec;
import com.harpoon.core.IdentityMatrix.Options;
import com.harpoon.core.IdentityMatrix.Outcome;
import com.harpoon.core.IdentityMatrix.Result;
import com.harpoon.core.Macro;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.SessionRules;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdentityMatrixTest {

    private static final Options RUN = Options.defaults().withRun(true).withDelay(0);

    private static byte[] resp(int status, String body) {
        return ("HTTP/1.1 " + status + " X\r\nContent-Type: application/json\r\nContent-Length: " + body.length()
                + "\r\n\r\n" + body).getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    private static Entry entry(String method) {
        byte[] req = (method + " /api/orders/7 HTTP/1.1\r\nHost: t.example\r\nAuthorization: Bearer OWNER\r\n"
                + "Cookie: sid=owner\r\nAccept: */*\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, 0, false, "t.example", 80, method, "/api/orders/7", 0, req, null, 0);
    }

    private static Scope scope() {
        Scope s = new Scope();
        s.addTransient("t.example");
        return s;
    }

    /** Fake target: the answer depends on who is asking, judged by the request text. */
    private static final class Fake implements RequestSender {
        final List<String> seen = Collections.synchronizedList(new ArrayList<>());
        final Function<String, byte[]> answer;

        Fake(Function<String, byte[]> answer) {
            this.answer = answer;
        }

        @Override
        public CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] request) {
            String t = text(request);
            seen.add(t);
            return CompletableFuture.completedFuture(answer.apply(t));
        }
    }

    private static Result run(Fake fake, List<IdentitySpec> ids, Options o, Entry e) throws Exception {
        return new IdentityMatrix(fake, scope(), new SessionRules()).run(e, ids, o).get(20, TimeUnit.SECONDS);
    }

    private static IdentitySpec bearer(String name, String token, boolean expectDenied) {
        return new IdentitySpec(name, "Authorization: Bearer " + token, false, "", expectDenied);
    }

    // ---- normalisation ----

    @Test
    void normalisationRemovesVolatileFieldsButKeepsRealDifferences() {
        IdentityMatrix.Normalizer n = IdentityMatrix.Normalizer.defaults();
        String a = "{\"id\":7,\"total\":10,\"ts\":\"2026-11-03T10:15:30Z\",\"requestId\":\"abcd1234ef\","
                + "\"csrf_token\":\"Zm9vYmFy\",\"u\":\"123e4567-e89b-12d3-a456-426614174000\",\"at\":1762164930}";
        String b = "{\"id\":7,\"total\":10,\"ts\":\"2027-01-01T00:00:01.123Z\",\"requestId\":\"zzzz9999yy\","
                + "\"csrf_token\":\"QUJDREVG\",\"u\":\"223e4567-e89b-12d3-a456-426614174999\",\"at\":1799999999}";
        assertEquals(n.normalize(resp(200, a)), n.normalize(resp(200, b)));
        String c = a.replace("\"total\":10", "\"total\":99");
        assertTrue(!n.normalize(resp(200, a)).equals(n.normalize(resp(200, c))));
        assertFalse(n.normalize(resp(200, a)).contains("2026-11-03"));
        assertTrue(n.normalize(resp(200, a)).contains("\"total\":10"));
        // whitespace-only differences do not matter either
        assertEquals(n.normalize(resp(200, "{ \"a\": 1 }")), n.normalize(resp(200, "{\n  \"a\":   1\n}")));
    }

    @Test
    void normaliserIsConfigurable() {
        IdentityMatrix.Normalizer custom = new IdentityMatrix.Normalizer(List.of("order-\\d+"), List.of());
        assertEquals(custom.normalize(resp(200, "order-1 ok")), custom.normalize(resp(200, "order-2 ok")));
        assertThrows(IllegalArgumentException.class, () -> new IdentityMatrix.Normalizer(List.of("("), List.of()));
    }

    // ---- classification: every outcome ----

    @Test
    void everyOutcomeIsClassifiedFromRealExchanges() throws Exception {
        Fake fake = new Fake(req -> {
            if (req.contains("Bearer OWNER") || req.contains("Bearer SAME")) {
                return resp(200, "{\"order\":7,\"ts\":\"" + (req.contains("OWNER") ? "2026-11-03T10:00:00Z" : "2026-11-04T11:11:11Z") + "\"}");
            }
            if (req.contains("Bearer DENY")) {
                return resp(403, "no");
            }
            if (req.contains("Bearer SOFT")) {
                return resp(200, "{\"error\":\"Access denied\"}");
            }
            if (req.contains("Bearer OTHER")) {
                return resp(200, "{\"order\":8,\"owner\":\"someone else\"}");
            }
            if (req.contains("Bearer BROKEN")) {
                return resp(500, "oops");
            }
            return resp(401, "login");     // anonymous
        });
        List<IdentitySpec> ids = List.of(bearer("Owner", "OWNER", false), bearer("Same", "SAME", true),
                bearer("Deny", "DENY", true), bearer("Soft", "SOFT", true), bearer("Other", "OTHER", true),
                bearer("Broken", "BROKEN", true), IdentitySpec.builtInAnonymous());
        Result r = run(fake, ids, RUN, entry("GET"));
        assertFalse(r.dryRun());
        assertEquals(Outcome.ALLOWED, r.outcome("Owner", "Same"));            // timestamps normalised away
        assertEquals(Outcome.DENIED, r.outcome("Owner", "Deny"));
        assertEquals(Outcome.SOFT_DENIED, r.outcome("Owner", "Soft"));
        assertEquals(Outcome.DIFFERENT_DATA, r.outcome("Owner", "Other"));
        assertEquals(Outcome.INCONCLUSIVE, r.outcome("Owner", "Broken"));
        assertEquals(Outcome.DENIED, r.outcome("Owner", "Anonymous"));
        assertEquals(7 * 6, r.cells().size());                                  // every ordered pair
        // the reference failing makes the pair inconclusive, not a finding
        assertEquals(Outcome.INCONCLUSIVE, r.outcome("Broken", "Same"));
        // evidence is the raw exchange
        assertEquals(403, r.exchange("Deny").status());
        assertTrue(text(r.exchange("Same").request()).contains("Authorization: Bearer SAME"));
        assertTrue(text(r.exchange("Same").response()).startsWith("HTTP/1.1 200"));
    }

    @Test
    void emptyBodyAndHtmlInsteadOfJsonAreInconclusive() {
        IdentityMatrix.Normalizer n = IdentityMatrix.Normalizer.defaults();
        IdentityMatrix.Exchange ref = new IdentityMatrix.Exchange("A", null, resp(200, "{\"a\":1}"), 200, n.normalize(resp(200, "{\"a\":1}")), null);
        IdentityMatrix.Exchange empty = new IdentityMatrix.Exchange("B", null, resp(200, ""), 200, "", null);
        IdentityMatrix.Exchange html = new IdentityMatrix.Exchange("C", null, resp(200, "<html>x</html>"), 200,
                n.normalize(resp(200, "<html>x</html>")), null);
        assertEquals(Outcome.INCONCLUSIVE, IdentityMatrix.classify(ref, empty).outcome());
        assertEquals(Outcome.INCONCLUSIVE, IdentityMatrix.classify(ref, html).outcome());
    }

    // ---- identity application ----

    @Test
    void anonymousStripsCredentialsAndHeaderLinesReplaceOrAdd() throws Exception {
        Fake fake = new Fake(req -> resp(200, "{}"));
        List<IdentitySpec> ids = List.of(bearer("Owner", "OWNER", false), IdentitySpec.builtInAnonymous(),
                new IdentitySpec("Eve", "Cookie: sid=eve\nX-Tenant: 9", false, "", true));
        Result r = run(fake, ids, RUN, entry("GET"));
        String anon = text(r.exchange("Anonymous").request());
        assertFalse(anon.contains("Authorization"), anon);
        assertFalse(anon.contains("Cookie"), anon);
        assertTrue(anon.contains("Accept: */*"), anon);
        String eve = text(r.exchange("Eve").request());
        assertTrue(eve.contains("Cookie: sid=eve") && !eve.contains("sid=owner"), eve);
        assertTrue(eve.contains("X-Tenant: 9"), eve);
        assertTrue(eve.contains("Authorization: Bearer OWNER"), "a header line replaces only what it names");
    }

    // ---- macro-based identity switching ----

    @Test
    void anIdentityCanLogInThroughANamedMacroAndUseItsVariable() throws Exception {
        SessionRules rules = new SessionRules();
        rules.add(new Macro("login-bob", List.of(new Macro.Step(
                "POST /login HTTP/1.1\nHost: t.example\n\nuser=bob", "token=([a-z0-9]+)", "token"))));
        Fake fake = new Fake(req -> {
            if (req.startsWith("POST /login")) {
                return resp(200, "token=bobtoken1");
            }
            return req.contains("Bearer bobtoken1") ? resp(200, "{\"mine\":true}") : resp(200, "{\"owner\":true}");
        });
        List<IdentitySpec> ids = List.of(bearer("Owner", "OWNER", false),
                new IdentitySpec("Bob", "Authorization: Bearer {{token}}", false, "login-bob", true));
        Result r = new IdentityMatrix(fake, scope(), rules).run(entry("GET"), ids, RUN).get(20, TimeUnit.SECONDS);
        assertTrue(text(r.exchange("Bob").request()).contains("Authorization: Bearer bobtoken1"));
        assertTrue(fake.seen.stream().anyMatch(s -> s.startsWith("POST /login")), "the login macro really ran");
        assertEquals(Outcome.DIFFERENT_DATA, r.outcome("Owner", "Bob"));

        // an unknown macro fails that identity only, the rest of the matrix still runs
        List<IdentitySpec> broken = List.of(bearer("Owner", "OWNER", false),
                new IdentitySpec("Ghost", "", false, "no-such-macro", true));
        Result r2 = new IdentityMatrix(fake, scope(), rules).run(entry("GET"), broken, RUN).get(20, TimeUnit.SECONDS);
        assertNotNull(r2.exchange("Ghost").error());
        assertEquals(Outcome.INCONCLUSIVE, r2.outcome("Owner", "Ghost"));
    }

    // ---- gates ----

    @Test
    void stateChangingMethodsNeedConfirmationAndDryRunSendsNothing() throws Exception {
        List<IdentitySpec> ids = List.of(bearer("Owner", "OWNER", false), IdentitySpec.builtInAnonymous());
        for (String method : new String[] {"POST", "PUT", "PATCH", "DELETE"}) {
            Fake fake = new Fake(req -> resp(200, "{}"));
            // run requested but no confirmation: refused before anything is sent
            ExecutionException refused = assertThrows(ExecutionException.class,
                    () -> new IdentityMatrix(fake, scope(), new SessionRules())
                            .run(entry(method), ids, new Options(false, false, 0, IdentityMatrix.Normalizer.defaults())).get());
            assertTrue(refused.getCause() instanceof IllegalStateException);
            assertTrue(refused.getCause().getMessage().contains("state"), refused.getCause().getMessage());
            assertTrue(fake.seen.isEmpty(), method + " must not be sent without confirmation");

            // the default is a dry run: requests are prepared, nothing leaves
            Result preview = new IdentityMatrix(fake, scope(), new SessionRules())
                    .run(entry(method), ids, Options.defaults()).get(20, TimeUnit.SECONDS);
            assertTrue(preview.dryRun());
            assertTrue(fake.seen.isEmpty());
            assertTrue(text(preview.exchange("Owner").request()).startsWith(method + " /api/orders/7"));
            assertFalse(text(preview.exchange("Anonymous").request()).contains("Authorization"));
            assertNull(preview.exchange("Owner").response());
            assertTrue(preview.cells().isEmpty());

            // confirmed run sends one request per identity
            Result sent = new IdentityMatrix(fake, scope(), new SessionRules())
                    .run(entry(method), ids, RUN).get(20, TimeUnit.SECONDS);
            assertEquals(2, fake.seen.size());
            assertFalse(sent.dryRun());
        }
    }

    @Test
    void safeMethodsRunWithoutConfirmationButDefaultsStillPreview() throws Exception {
        Fake fake = new Fake(req -> resp(200, "{}"));
        List<IdentitySpec> ids = List.of(bearer("A", "A", false), bearer("B", "B", true));
        Options noConfirm = new Options(false, false, 0, IdentityMatrix.Normalizer.defaults());
        new IdentityMatrix(fake, scope(), null).run(entry("GET"), ids, noConfirm).get(20, TimeUnit.SECONDS);
        assertEquals(2, fake.seen.size());
        assertFalse(IdentityMatrix.isStateChanging("head"));
        assertTrue(IdentityMatrix.isStateChanging("post"));
    }

    @Test
    void scopeAndIdentityCountGatesApply() {
        Fake fake = new Fake(req -> resp(200, "{}"));
        List<IdentitySpec> ids = List.of(bearer("A", "A", false), bearer("B", "B", true));
        Scope empty = new Scope();
        assertTrue(assertThrows(ExecutionException.class, () -> new IdentityMatrix(fake, empty, null)
                .run(entry("GET"), ids, RUN).get()).getCause().getMessage().contains("Scope"));
        Scope other = new Scope();
        other.addTransient("other.example");
        assertThrows(ExecutionException.class, () -> new IdentityMatrix(fake, other, null).run(entry("GET"), ids, RUN).get());
        assertThrows(ExecutionException.class, () -> new IdentityMatrix(fake, scope(), null)
                .run(entry("GET"), List.of(bearer("A", "A", false)), RUN).get());
        assertTrue(fake.seen.isEmpty());
    }

    // ---- findings ----

    @Test
    void findingsAreOffered_forAllowedWhenExpectedDeniedAndForDifferentData() throws Exception {
        Fake fake = new Fake(req -> {
            if (req.contains("Bearer OWNER") || req.contains("Bearer LEAK")) {
                return resp(200, "{\"order\":7}");
            }
            if (req.contains("Bearer FINE")) {
                return resp(200, "{\"order\":7}");
            }
            if (req.contains("Bearer OTHER")) {
                return resp(200, "{\"order\":8}");
            }
            return resp(403, "no");
        });
        List<IdentitySpec> ids = List.of(bearer("Owner", "OWNER", false), bearer("Leak", "LEAK", true),
                bearer("Fine", "FINE", false), bearer("Other", "OTHER", true), bearer("Deny", "DENY", true));
        Result r = run(fake, ids, RUN, entry("GET"));
        List<Cell> cells = IdentityMatrix.findingCells(r, ids);
        assertEquals(List.of("Leak", "Other"), cells.stream().map(Cell::other).toList());
        Issue issue = IdentityMatrix.toIssue(cells.get(0), entry("GET"));
        assertTrue(issue.title().contains("Leak") && issue.title().contains("ALLOWED"));
        assertFalse(issue.detail().contains("LEAK") || issue.detail().contains("OWNER"), "no credentials in a finding");
        assertTrue(IdentityMatrix.findingCells(new Result(true, "GET", List.of(), List.of()), ids).isEmpty());
    }
}
