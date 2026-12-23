package com.harpoon.query;

import com.harpoon.core.Annotations;
import com.harpoon.core.Entry;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpQueryTest {

    private static final ZoneId ZONE = ZoneId.of("UTC");
    private static final long NOW = Instant.parse("2026-11-03T12:00:00Z").toEpochMilli();

    private final Map<Long, Annotations.Note> notes = new HashMap<>();
    private final Set<String> scope = Set.of("in.example");

    private final QueryContext ctx = new QueryContext() {
        @Override
        public Annotations.Note note(long id) {
            return notes.getOrDefault(id, new Annotations.Note(id, "", ""));
        }

        @Override
        public boolean inScope(String host) {
            return scope.contains(host);
        }

        @Override
        public long now() {
            return NOW;
        }

        @Override
        public ZoneId zone() {
            return ZONE;
        }
    };

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static Entry entry(long id, String method, String host, String path, int status, boolean tls, int port,
                               long time, long ms, String request, String response) {
        return new Entry(id, time, tls, host, port, method, path, status, request == null ? null : bytes(request),
                response == null ? null : bytes(response), ms);
    }

    private static Entry simple(long id, String method, String host, String path, int status) {
        return entry(id, method, host, path, status, false, 80, NOW, 10,
                method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
                status > 0 ? "HTTP/1.1 " + status + " X\r\nContent-Length: 2\r\n\r\nok" : null);
    }

    private Predicate<Entry> q(String text) {
        HttpQuery.Result r = HttpQuery.parse(text, ctx);
        assertEquals(HttpQuery.Kind.QUERY, r.kind(), text + " -> " + r.kind() + " " + r.message());
        return r.predicate();
    }

    private final Entry getApi = simple(1, "GET", "api.example.com", "/v1/users?id=7", 200);
    private final Entry postLogin = simple(2, "POST", "www.example.com", "/login", 401);
    private final Entry deleteGone = simple(3, "DELETE", "api.example.com", "/v1/users/9", 404);
    private final Entry server500 = simple(4, "GET", "in.example", "/boom", 500);
    private final Entry noResponse = simple(5, "GET", "slow.example", "/wait", 0);
    private final Entry dropped = simple(6, "GET", "drop.example", "/d", Entry.STATUS_DROPPED);
    private final List<Entry> all = List.of(getApi, postLogin, deleteGone, server500, noResponse, dropped);

    private List<Long> ids(Predicate<Entry> p) {
        return all.stream().filter(p).map(Entry::id).toList();
    }

    // ---- plain text / parity with the old filter ----

    /** The filter History and Logger used before the language existed. */
    private static Predicate<Entry> legacy(String text) {
        String q = text.trim().toLowerCase(java.util.Locale.ROOT);
        return e -> q.isEmpty() || e.host().toLowerCase(java.util.Locale.ROOT).contains(q)
                || e.path().toLowerCase(java.util.Locale.ROOT).contains(q)
                || e.method().toLowerCase(java.util.Locale.ROOT).contains(q);
    }

    @Test
    void emptyAndBlankMatchEverything() {
        for (String text : new String[] {null, "", "   "}) {
            HttpQuery.Result r = HttpQuery.parse(text, ctx);
            assertEquals(HttpQuery.Kind.EMPTY, r.kind());
            assertEquals(all.size(), ids(r.predicate()).size());
            assertFalse(r.heavy());
        }
    }

    @Test
    void plainTextMatchesExactlyLikeTheOldSubstringFilter() {
        String[] texts = {"api", "API.Example", "v1/users", "get", "POST", " login ", "foo bar", "users?id=7",
                "http://api.example.com/v1", "id=5", "a:b", "status", "x>y", "and", "or", "not found", "é",
                "slow", "/d", "example", "unknown:field", "123"};
        for (String text : texts) {
            HttpQuery.Result r = HttpQuery.parse(text, ctx);
            assertEquals(HttpQuery.Kind.PLAIN, r.kind(), text);
            for (Entry e : all) {
                assertEquals(legacy(text).test(e), r.predicate().test(e), "'" + text + "' on " + e.path());
            }
        }
    }

    @Test
    void wholePlainTextIsOneSubstringSpacesIncluded() {
        Entry spaced = simple(9, "GET", "h.example", "/a b", 200);
        assertTrue(HttpQuery.parse("a b", ctx).predicate().test(spaced));
        assertFalse(HttpQuery.parse("a b", ctx).predicate().test(simple(10, "GET", "a.example", "/b", 200)));
    }

    // ---- fields ----

    @Test
    void methodIsExactAndCaseInsensitive() {
        assertEquals(List.of(2L), ids(q("method:post")));
        assertEquals(List.of(1L, 4L, 5L, 6L), ids(q("method:GET")));
        assertEquals(List.of(), ids(q("method:PO")));
        assertEquals(List.of(1L, 2L, 3L, 4L, 5L, 6L), ids(q("method:re:\"^(GET|POST|DELETE)$\"")));
    }

    @Test
    void hostAndPathAreSubstrings() {
        assertEquals(List.of(1L, 3L), ids(q("host:API.example")));
        assertEquals(List.of(1L, 3L), ids(q("path:/v1/users")));
        assertEquals(List.of(1L), ids(q("path:id=7")));
        assertEquals(List.of(1L, 3L), ids(q("path:re:\"users(/\\d+|\\?id)\"")));
        assertEquals(List.of(1L, 3L), ids(q("host:re:^api\\.")));
    }

    @Test
    void schemeAndPort() {
        Entry https = entry(20, "GET", "s.example", "/", 200, true, 8443, NOW, 5, "GET / HTTP/1.1\r\n\r\n", null);
        assertTrue(q("scheme:https").test(https));
        assertFalse(q("scheme:http").test(https));
        assertTrue(q("scheme:HTTP").test(getApi));
        assertTrue(q("port:8443").test(https));
        assertTrue(q("port>8000").test(https));
        assertFalse(q("port<=80").test(https));
        assertTrue(q("port!=80").test(https));
    }

    @Test
    void statusExactClassRangeAndComparisons() {
        assertEquals(List.of(1L), ids(q("status:200")));
        assertEquals(List.of(1L), ids(q("status=200")));
        assertEquals(List.of(2L, 3L), ids(q("status:4xx")));
        assertEquals(List.of(1L, 2L, 3L), ids(q("status:200..404")));
        assertEquals(List.of(2L, 3L, 4L), ids(q("status>=400")));
        assertEquals(List.of(2L, 3L, 4L), ids(q("status>399")));
        assertEquals(List.of(1L), ids(q("status<401")));
        assertEquals(List.of(1L, 2L), ids(q("status<=401")));
        assertEquals(List.of(2L, 3L, 4L), ids(q("status!=200")));
        // no response (0) and dropped (-1) have no status to compare
        assertFalse(q("status<100").test(noResponse));
        assertFalse(q("status!=200").test(dropped));
    }

    @Test
    void durationDroppedAndInScope() {
        Entry slow = entry(30, "GET", "x", "/", 200, false, 80, NOW, 900, "GET / HTTP/1.1\r\n\r\n", null);
        assertTrue(q("ms>500").test(slow));
        assertFalse(q("ms<=500").test(slow));
        assertEquals(List.of(6L), ids(q("dropped:true")));
        assertEquals(List.of(1L, 2L, 3L, 4L, 5L), ids(q("dropped:false")));
        assertEquals(List.of(4L), ids(q("inscope:true")));
        assertEquals(List.of(1L, 2L, 3L, 5L, 6L), ids(q("inscope:no")));
    }

    @Test
    void notesAndColours() {
        notes.put(2L, new Annotations.Note(2, "red", "check this login"));
        notes.put(3L, new Annotations.Note(3, "Blue", ""));
        assertEquals(List.of(2L), ids(q("hasNote:true")));
        assertEquals(List.of(1L, 3L, 4L, 5L, 6L), ids(q("hasnote:false")));
        assertEquals(List.of(2L), ids(q("note:LOGIN")));
        assertEquals(List.of(2L), ids(q("colour:red")));
        assertEquals(List.of(3L), ids(q("color:blue")));
        assertEquals(List.of(1L, 4L, 5L, 6L), ids(q("colour:none")));
        assertTrue(HttpQuery.parse("hasNote:true", ctx).usesNotes());
        assertFalse(HttpQuery.parse("method:GET", ctx).usesNotes());
    }

    @Test
    void headerAndBodySearchBothSidesOrOne() {
        Entry e = entry(40, "POST", "b.example", "/submit", 200, false, 80, NOW, 1,
                "POST /submit HTTP/1.1\r\nHost: b.example\r\nX-Token: SeCrEt\r\nContent-Length: 999\r\n\r\nuser=alice&id=42",
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc\r\nContent-Type: application/json\r\n\r\n{\"error\":\"Boom\"}");
        assertTrue(q("header:x-token").test(e));
        assertTrue(q("req.header:secret").test(e));
        assertFalse(q("res.header:secret").test(e));
        assertTrue(q("res.header:set-cookie").test(e));
        assertFalse(q("req.header:set-cookie").test(e));
        assertTrue(q("body:ALICE").test(e));
        assertTrue(q("req.body:alice").test(e));
        assertFalse(q("res.body:alice").test(e));
        assertTrue(q("res.body:boom").test(e));
        assertFalse(q("body:host:").test(e));                 // header text is not body text
        assertFalse(q("header:alice").test(e));               // body text is not header text
        assertTrue(q("body:re:id=\\d{2}$").test(e));
        assertTrue(q("header:\"content-type: application/json\"").test(e));
        assertFalse(q("body:re:^zzz").test(e));
        assertTrue(HttpQuery.parse("body:x", ctx).heavy());
        assertTrue(HttpQuery.parse("method:GET AND body:x", ctx).heavy());
        assertFalse(HttpQuery.parse("method:GET", ctx).heavy());
        // messages with no body / no response / bare LF line endings must not throw
        assertFalse(q("body:x").test(noResponse));
        Entry lf = entry(41, "GET", "lf", "/", 200, false, 80, NOW, 1, "GET / HTTP/1.1\nHost: lf\n\nneedle", null);
        assertTrue(q("body:needle").test(lf));
        assertFalse(q("header:needle").test(lf));
    }

    @Test
    void bareRegexSearchesHostPathAndMethod() {
        assertEquals(List.of(1L, 3L), ids(q("re:^/v1/")));
        assertEquals(List.of(2L), ids(q("re:^POST$")));
    }

    // ---- time ----

    @Test
    void timeComparisonsRelativeAbsoluteAndClock() {
        long tenAm = Instant.parse("2026-11-03T10:15:30Z").toEpochMilli();
        long yesterdayNoon = Instant.parse("2026-11-02T11:00:00Z").toEpochMilli();
        Entry recent = entry(50, "GET", "t", "/", 200, false, 80, NOW - 5 * 60_000L, 1, "GET / HTTP/1.1\r\n\r\n", null);
        Entry morning = entry(51, "GET", "t", "/", 200, false, 80, tenAm, 1, "GET / HTTP/1.1\r\n\r\n", null);
        Entry old = entry(52, "GET", "t", "/", 200, false, 80, yesterdayNoon, 1, "GET / HTTP/1.1\r\n\r\n", null);

        assertTrue(q("after:15m").test(recent));
        assertFalse(q("after:15m").test(morning));
        assertTrue(q("before:2m").test(recent));
        assertFalse(q("before:10m").test(recent));
        assertTrue(q("after:1d").test(morning));
        assertFalse(q("after:1d").test(old));
        assertTrue(q("after:2026-11-03").test(morning));
        assertFalse(q("after:2026-11-03").test(old));
        assertTrue(q("before:2026-11-03").test(old));
        assertTrue(q("after:2026-11-03T10:15").test(morning));
        assertTrue(q("after:\"2026-11-03 10:15:30\"").test(morning));
        assertFalse(q("after:2026-11-03T10:15:31").test(morning));
        assertTrue(q("after:09:30").test(morning));
        assertFalse(q("after:10:16").test(morning));
        assertTrue(q("after:9:30").test(morning));
        assertTrue(q("after:today").test(morning));
        assertFalse(q("after:today").test(old));
        assertTrue(q("after:yesterday").test(old));
        assertTrue(q("before:today").test(old));
        assertTrue(q("time>=10:00 AND time<11:00").test(morning));
        assertFalse(q("time>=10:00 AND time<11:00").test(old));
        assertTrue(q("time<2026-11-03").test(old));
    }

    // ---- boolean structure ----

    @Test
    void neighboursAreAndedAndOperatorsHaveTheUsualPrecedence() {
        assertEquals(List.of(3L), ids(q("host:api status:404")));
        assertEquals(List.of(3L), ids(q("host:api AND status:404")));
        assertEquals(List.of(1L, 2L), ids(q("status:200 OR status:401")));
        assertEquals(List.of(2L, 3L, 4L), ids(q("NOT status:200 AND status>=400")));
        // AND binds tighter than OR: method:POST OR (host:api AND status:404)
        assertEquals(List.of(2L, 3L), ids(q("method:POST OR host:api AND status:404")));
        assertEquals(List.of(1L, 3L), ids(q("(method:POST OR host:api) AND NOT status:401")));
        assertEquals(List.of(1L, 3L, 4L, 5L, 6L), ids(q("NOT method:POST")));
        assertEquals(List.of(2L), ids(q("NOT NOT method:POST")));
        assertEquals(List.of(1L), ids(q("((method:GET) (host:api))")));
        assertEquals(List.of(1L), ids(q("\"users?id=7\" method:GET")));
    }

    @Test
    void quotedTextIsASubstringWithTheQuotesRemoved() {
        Entry spaced = simple(60, "GET", "h.example", "/a b", 200);
        assertTrue(q("\"a b\"").test(spaced));
        assertTrue(q("path:\"a b\"").test(spaced));
        assertTrue(q("path:\"/a b\" AND method:GET").test(spaced));
        assertTrue(q("\"say \\\"hi\\\"\" OR method:GET").test(spaced));
    }

    // ---- invalid input degrades to plain text ----

    @Test
    void invalidQueriesFallBackToPlainTextWithAReason() {
        String[] invalid = {"status>=abc", "(method:GET", "method:GET)", "method:GET AND", "NOT", "OR method:GET",
                "method:", "path:re:[", "path:re:", "after:someday", "scheme:ftp", "hasNote:maybe", "host>=a",
                "status:300..200", "port:x", "AND", "\"unterminated", "method:GET AND (", "()", "status:200 AND OR status:404"};
        for (String text : invalid) {
            HttpQuery.Result r = HttpQuery.parse(text, ctx);
            assertEquals(HttpQuery.Kind.FALLBACK, r.kind(), text);
            assertNotNull(r.message(), text);
            assertFalse(r.heavy(), text);
            // the fallback is the old substring filter over the whole text
            for (Entry e : all) {
                assertEquals(legacy(text).test(e), r.predicate().test(e), text);
            }
        }
    }

    @Test
    void fallbackStillFindsTheLiteralTextSomeoneTyped() {
        Entry odd = simple(70, "GET", "odd.example", "/x?status>=abc", 200);
        HttpQuery.Result r = HttpQuery.parse("status>=abc", ctx);
        assertEquals(HttpQuery.Kind.FALLBACK, r.kind());
        assertTrue(r.predicate().test(odd));
        assertFalse(r.predicate().test(getApi));
    }

    @Test
    void unknownFieldsAloneStayPlainButMixedWithKnownOnesAreAnErrorOnly_whenTheyAreKnownFields() {
        assertEquals(HttpQuery.Kind.PLAIN, HttpQuery.parse("foo:bar", ctx).kind());
        assertEquals(HttpQuery.Kind.PLAIN, HttpQuery.parse("https://x.example/a?b=c", ctx).kind());
        // a known field makes the whole text a query, and then an unknown field is reported
        HttpQuery.Result mixed = HttpQuery.parse("method:GET foo:bar", ctx);
        assertEquals(HttpQuery.Kind.FALLBACK, mixed.kind());
        assertTrue(mixed.message().contains("foo"), mixed.message());
    }

    @Test
    void garbageNeverThrows() {
        Random random = new Random(42);
        String alphabet = "abcAND OR NOT()\":<>=!.\\re/ 0123456789xmethodstatus-_[]{}*+?^$|\t";
        for (int i = 0; i < 4_000; i++) {
            StringBuilder sb = new StringBuilder();
            int len = random.nextInt(40);
            for (int k = 0; k < len; k++) {
                sb.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            String text = sb.toString();
            HttpQuery.Result r = assertDoesNotThrow(() -> HttpQuery.parse(text, ctx), text);
            assertNotNull(r.predicate());
            assertDoesNotThrow(() -> all.forEach(e -> r.predicate().test(e)), text);
            if (r.kind() != HttpQuery.Kind.FALLBACK) {
                assertNull(r.message(), text);
            }
        }
    }

    @Test
    void deepNestingAndHugeQueriesDoNotOverflowTheStack() {
        String deep = "(".repeat(900) + "method:GET" + ")".repeat(900);
        HttpQuery.Result nested = HttpQuery.parse(deep, ctx);
        assertEquals(HttpQuery.Kind.FALLBACK, nested.kind());
        assertTrue(nested.message().contains("nested"), nested.message());
        assertEquals(HttpQuery.Kind.FALLBACK, HttpQuery.parse("(".repeat(5_000) + "method:GET" + ")".repeat(5_000), ctx).kind());
        String nots = "NOT ".repeat(1_000) + "method:GET";
        assertEquals(HttpQuery.Kind.FALLBACK, HttpQuery.parse(nots, ctx).kind());
        String huge = "method:GET OR ".repeat(300) + "method:POST";
        HttpQuery.Result r = HttpQuery.parse(huge, ctx);
        assertEquals(HttpQuery.Kind.FALLBACK, r.kind());
        assertTrue(r.message().contains("longer"));
    }

    @Test
    void aCatastrophicRegexIsCutOffInsteadOfHangingTheFilter() {
        String body = "a".repeat(40) + "b";
        Entry e = entry(80, "POST", "r", "/", 200, false, 80, NOW, 1, "POST / HTTP/1.1\r\n\r\n" + body, null);
        Predicate<Entry> evil = q("body:re:\"(a+)+$\"");
        long start = System.nanoTime();
        assertFalse(evil.test(e));
        assertTrue((System.nanoTime() - start) / 1_000_000 < 5_000, "regex must be abandoned quickly");
    }

    @Test
    void nonAsciiTextIsFoundInAnyCase() {
        Entry e = entry(1, "GET", "h", "/", 200, false, 80, NOW, 1, "GET / HTTP/1.1\r\nX-Ad: I\u015f\u0131k\r\n\r\n",
                "HTTP/1.1 200 OK\r\n\r\n{\"alan\":\"\u015eifre\",\"durum\":\"\u00d6DEME\",\"\u015fehir\":\"\u0130zmir\"}");
        for (String found : List.of("body:\u015eifre", "body:\u015fifre", "body:\u015e\u0130FRE", "body:\u015eIFRE", "body:\u00f6deme",
                "body:\"\u00d6deme\"", "res.body:\u0130zmir", "req.header:I\u015f\u0131k")) {
            assertTrue(q(found).test(e), found);
        }
        assertFalse(q("body:\u015eifreli").test(e));
        assertFalse(q("req.body:\u015eifre").test(e));
    }
}
