package com.harpoon;

import com.harpoon.core.CookieJar;
import com.harpoon.core.CookieJar.Cookie;
import com.harpoon.core.CookieJar.SameSite;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/** Rules from RFC 6265bis (draft-ietf-httpbis-rfc6265bis-22), §5.1, §5.6, §5.7 and §5.8.3. */
class CookieJarTest {
    private static final long NOW = Instant.parse("2026-11-08T12:00:00Z").toEpochMilli();
    private static final long DAY = 24 * 3600 * 1000L;

    @TempDir Path dir;

    private static Optional<Cookie> parse(String header, String host, String path, boolean secure) {
        return CookieJar.parse(header, host, path, secure, NOW);
    }

    @Test
    void realWorldSetCookieHeadersParseIntoTheStorageModel() {
        Cookie gh = parse("_gh_sess=abc%2Fdef; path=/; secure; HttpOnly; SameSite=Lax", "github.com", "/login", true).orElseThrow();
        assertEquals("_gh_sess", gh.name());
        assertEquals("abc%2Fdef", gh.value(), "percent-encoding is not decoded");
        assertTrue(gh.hostOnly() && gh.secure() && gh.httpOnly());
        assertEquals("github.com", gh.domain());
        assertEquals(SameSite.LAX, gh.sameSite());
        assertFalse(gh.persistent());

        Cookie loggedIn = parse("logged_in=no; Path=/; Domain=github.com; Expires=Mon, 08 Nov 2027 10:00:00 GMT; HttpOnly; Secure; SameSite=Lax",
                "github.com", "/", true).orElseThrow();
        assertFalse(loggedIn.hostOnly());
        assertEquals(Instant.parse("2027-11-08T10:00:00Z").toEpochMilli(), loggedIn.expiresAt());

        Cookie nid = parse("NID=511=xyz==; expires=Sat, 09-May-2026 10:00:00 GMT; path=/; domain=.google.com; HttpOnly",
                "www.google.com", "/search", false).orElseThrow();
        assertEquals("511=xyz==", nid.value(), "only the first = splits name and value");
        assertEquals("google.com", nid.domain(), "the leading dot is dropped");
        assertTrue(nid.expired(NOW), "an Expires date in the past");

        Cookie capped = parse("long=1; Expires=Fri, 31 Dec 9999 23:59:59 GMT", "a.example", "/", false).orElseThrow();
        assertEquals(NOW + CookieJar.MAX_LIFETIME_SECONDS * 1000, capped.expiresAt(), "lifetime capped at 400 days");

        Cookie maxAge = parse("id=1; Max-Age=3600; Expires=Wed, 21 Oct 2015 07:28:00 GMT", "a.example", "/", false).orElseThrow();
        assertEquals(NOW + 3600_000, maxAge.expiresAt(), "Max-Age wins over Expires");
        assertTrue(parse("id=1; Max-Age=0", "a.example", "/", false).orElseThrow().expired(NOW));
        assertTrue(parse("id=1; Max-Age=-5", "a.example", "/", false).orElseThrow().expired(NOW));
        Cookie badMaxAge = parse("id=1; Max-Age=12a; Expires=Sun, 06 Nov 1994 08:49:37 GMT", "a.example", "/", false).orElseThrow();
        assertTrue(badMaxAge.expired(NOW), "an invalid Max-Age is ignored, Expires applies");

        Cookie nameless = parse("justvalue", "a.example", "/", false).orElseThrow();
        assertEquals("", nameless.name());
        assertEquals("justvalue", nameless.value());
        assertEquals("v a l", parse("  n  =  v a l  ; Path=/", "a.example", "/", false).orElseThrow().value(), "outer whitespace trimmed");
    }

    @Test
    void cookieDatesFollowTheTokenAlgorithm() {
        long rfc1123 = Instant.parse("1994-11-06T08:49:37Z").toEpochMilli();
        assertEquals(rfc1123, CookieJar.cookieDate("Sun, 06 Nov 1994 08:49:37 GMT"));
        assertEquals(rfc1123, CookieJar.cookieDate("Sunday, 06-Nov-94 08:49:37 GMT"));
        assertEquals(rfc1123, CookieJar.cookieDate("Sun Nov  6 08:49:37 1994"));
        assertEquals(Instant.parse("2069-01-01T00:00:00Z").toEpochMilli(), CookieJar.cookieDate("1 Jan 69 00:00:00"));
        assertNull(CookieJar.cookieDate("Sun, 32 Nov 1994 08:49:37 GMT"));
        assertNull(CookieJar.cookieDate("Sun, 06 Nov 1994"), "no time");
        assertNull(CookieJar.cookieDate("31 Feb 2026 00:00:00"), "no such date");
        assertNull(CookieJar.cookieDate("06 Nov 1500 08:49:37"), "before 1601");
    }

    @Test
    void domainAndPathRules() {
        assertTrue(parse("a=1; Domain=example.com", "app.example.com", "/", false).isPresent());
        assertTrue(parse("a=1; Domain=other.com", "app.example.com", "/", false).isEmpty(), "Domain must domain-match the host");
        assertTrue(parse("a=1; Domain=xample.com", "app.example.com", "/", false).isEmpty(), "label boundary");
        assertTrue(parse("a=1; Domain=com", "app.example.com", "/", false).isEmpty(), "single label stands in for a public suffix");
        Cookie local = parse("a=1; Domain=localhost", "localhost", "/", false).orElseThrow();
        assertTrue(local.hostOnly(), "a public-suffix Domain equal to the host becomes host-only");
        assertTrue(parse("a=1; Domain=10.0.0.1", "10.0.0.1", "/", false).isPresent());
        assertTrue(parse("a=1; Domain=0.0.1", "10.0.0.1", "/", false).isEmpty(), "IP addresses only match exactly");
        assertTrue(parse("a=1; Domain=exämple.com", "exämple.com", "/", false).isEmpty(), "non-ASCII Domain attribute");
        assertEquals("app.example.com", parse("a=1", "APP.Example.com.", "/", false).orElseThrow().domain());
        assertEquals("xn--exmple-cua.test", parse("a=1", "exämple.test", "/", false).orElseThrow().domain(), "IDN to A-label");

        assertEquals("/a/b", parse("a=1", "h.test", "/a/b/c?q=1", false).orElseThrow().path(), "default-path");
        assertEquals("/", parse("a=1", "h.test", "/a", false).orElseThrow().path());
        assertEquals("/a/b", parse("a=1; Path=relative", "h.test", "/a/b/c", false).orElseThrow().path(), "a path not starting with / uses the default");
        assertTrue(CookieJar.pathMatches("/docs/web", "/docs"));
        assertTrue(CookieJar.pathMatches("/docs/", "/docs/"));
        assertFalse(CookieJar.pathMatches("/docsets", "/docs"));
        assertFalse(CookieJar.pathMatches("/fr/docs", "/docs"));
    }

    @Test
    void secureSameSiteAndPrefixRules() {
        assertTrue(parse("s=1; Secure", "h.test", "/", false).isEmpty(), "Secure only from a secure origin");
        assertEquals(SameSite.STRICT, parse("s=1; SameSite=STRICT", "h.test", "/", false).orElseThrow().sameSite());
        assertEquals(SameSite.DEFAULT, parse("s=1; SameSite=bogus", "h.test", "/", false).orElseThrow().sameSite());
        assertTrue(parse("s=1; SameSite=None", "h.test", "/", true).isEmpty(), "SameSite=None needs Secure");
        assertEquals(SameSite.NONE, parse("s=1; SameSite=none; Secure", "h.test", "/", true).orElseThrow().sameSite());
        // the rejected and accepted examples of §5.4, from a secure origin
        for (String rejected : List.of("__Secure-SID=12345; Domain=site.example", "__secure-SID=12345; Domain=site.example",
                "__SECURE-SID=12345; Domain=site.example", "__Host-SID=12345", "__host-SID=12345; Secure",
                "__host-SID=12345; Domain=site.example", "__HOST-SID=12345; Domain=site.example; Path=/",
                "__Host-SID=12345; Secure; Domain=site.example; Path=/", "=__Host-SID")) {
            assertTrue(parse(rejected, "site.example", "/", true).isEmpty(), rejected);
        }
        for (String accepted : List.of("__Secure-SID=12345; Domain=site.example; Secure", "__secure-SID=12345; Domain=site.example; Secure",
                "__Host-SID=12345; Secure; Path=/", "__HOST-SID=12345; Secure; Path=/")) {
            assertTrue(parse(accepted, "site.example", "/", true).isPresent(), accepted);
        }
        assertTrue(parse("bad=a\u0001b", "h.test", "/", false).isEmpty(), "control characters");
        assertTrue(parse("tab=a\tb", "h.test", "/", false).isPresent(), "HTAB is allowed");
        assertTrue(parse("big=" + "x".repeat(4094), "h.test", "/", false).isEmpty(), "name + value over 4096 octets");
        assertTrue(parse("big=" + "x".repeat(4093), "h.test", "/", false).isPresent(), "exactly 4096 octets is fine");
        assertEquals("/", parse("p=1; Path=/" + "a".repeat(1100), "h.test", "/", false).orElseThrow().path(), "attribute values over 1024 octets are ignored");
    }

    @Test
    void theStoreReplacesDeletesAndProtectsSecureCookies() {
        CookieJar jar = CookieJar.inMemory();
        assertTrue(jar.receive("sid=one", "h.test", "/", false, NOW));
        assertTrue(jar.receive("sid=two", "h.test", "/", false, NOW + 1000));
        assertEquals(1, jar.all().size());
        assertEquals("two", jar.all().getFirst().value());
        assertEquals(NOW, jar.all().getFirst().createdAt(), "a replacement keeps the creation time");
        assertTrue(jar.receive("sid=gone; Max-Age=0", "h.test", "/", false, NOW + 2000), "an expired cookie deletes the stored one");
        assertTrue(jar.all().isEmpty());

        assertTrue(jar.receive("token=secure; Secure; Path=/login", "h.test", "/", true, NOW));
        assertFalse(jar.receive("token=evil; Path=/login/en", "h.test", "/", false, NOW), "a non-secure origin cannot shadow a secure cookie");
        assertTrue(jar.receive("token=other; Path=/", "h.test", "/", false, NOW), "a different, unrelated path is allowed");

        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nX-Other: 1\r\nset-cookie: b=2\r\nSET-COOKIE: c=3; Secure\r\n\r\nSet-Cookie: body=ignored";
        CookieJar observed = CookieJar.inMemory();
        assertEquals(3, observed.observe("app.test", "/x", true, response.getBytes(StandardCharsets.ISO_8859_1), NOW));
        assertEquals(List.of("a", "b", "c"), observed.all().stream().map(Cookie::name).toList());
        assertEquals(0, CookieJar.inMemory().observe("app.test", "/", true, "HTTP/1.1 103 Early Hints\r\nSet-Cookie: x=1\r\n\r\n".getBytes(), NOW));
        assertEquals("ş", observedValue("HTTP/1.1 200 OK\r\nSet-Cookie: u=" + new String("ş".getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1) + "\r\n\r\n"));
    }

    private static String observedValue(String response) {
        CookieJar jar = CookieJar.inMemory();
        jar.observe("h.test", "/", false, response.getBytes(StandardCharsets.ISO_8859_1), NOW);
        return jar.all().getFirst().value();
    }

    @Test
    void applicationAddsTheMatchingSubsetWithoutDuplicatesAndKeepsEveryOtherByte() {
        CookieJar jar = CookieJar.inMemory();
        jar.receive("wide=1; Domain=example.com; Path=/", "example.com", "/", true, NOW);
        jar.receive("host=2; Path=/", "app.example.com", "/", true, NOW + 1);
        jar.receive("admin=3; Path=/admin", "app.example.com", "/admin/x", true, NOW + 2);
        jar.receive("secret=4; Secure; Path=/", "app.example.com", "/", true, NOW + 3);
        jar.receive("sid=jar; Path=/", "app.example.com", "/", true, NOW + 4);
        jar.receive("other=5", "other.example.com", "/", true, NOW + 5);
        jar.receive("old=6; Max-Age=1", "app.example.com", "/", true, NOW - 10_000);

        assertEquals(List.of("admin", "wide", "host", "secret", "sid"),
                jar.matching("app.example.com", "/admin/users", true, NOW).stream().map(Cookie::name).toList(),
                "longest path first, then oldest; host-only and other-host cookies filtered; expired excluded");

        // Plain HTTP, a typed sid that wins, a deliberately wrong Content-Length and mixed line endings
        byte[] typed = "POST /admin/users?x=1 HTTP/1.1\r\nHost: app.example.com\nCookie: sid=typed\r\nContent-Length: 999\r\n\r\nbody"
                .getBytes(StandardCharsets.ISO_8859_1);
        CookieJar.Applied applied = jar.apply(typed, "app.example.com", false, NOW);
        assertEquals(List.of("admin", "wide", "host"), applied.added(), "Secure cookies are not sent over plain HTTP; sid stays as typed");
        assertEquals("POST /admin/users?x=1 HTTP/1.1\r\nHost: app.example.com\nCookie: sid=typed; admin=3; wide=1; host=2\r\nContent-Length: 999\r\n\r\nbody",
                new String(applied.wire(), StandardCharsets.ISO_8859_1));

        byte[] noCookie = "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        assertEquals("GET / HTTP/1.1\r\nHost: app.example.com\r\nCookie: wide=1; host=2; secret=4; sid=jar\r\n\r\n",
                new String(jar.apply(noCookie, "app.example.com", true, NOW).wire(), StandardCharsets.ISO_8859_1));
        assertSame(noCookie, jar.apply(noCookie, "nothing.test", true, NOW).wire(), "nothing matched: the request is untouched");
        byte[] all = "GET /admin HTTP/1.1\r\nCookie: admin=a; wide=b; host=c; secret=d; sid=e\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        assertSame(all, jar.apply(all, "app.example.com", true, NOW).wire(), "every name already present");
        assertEquals("GET http://app.example.com/admin/ HTTP/1.1\r\nCookie: x=1; admin=3; wide=1; host=2; sid=jar\r\n\r\n",
                new String(jar.apply("GET http://app.example.com/admin/ HTTP/1.1\r\nCookie: x=1\r\n\r\n".getBytes(), "app.example.com", false, NOW).wire(),
                        StandardCharsets.ISO_8859_1), "absolute-form targets match on their path");
    }

    @Test
    void theJarPersistsReloadsAndValidatesEdits() {
        Path file = dir.resolve(CookieJar.FILE_NAME);
        long now = System.currentTimeMillis(); // edits evict by the real clock
        CookieJar jar = CookieJar.open(file);
        jar.receive("a=1; Domain=example.com; Path=/p; Max-Age=600; Secure; HttpOnly; SameSite=Strict", "www.example.com", "/p", true, now);
        jar.put(new Cookie("manual", "v", "lab.test", true, "/", Long.MAX_VALUE, false, false, false, SameSite.DEFAULT, now));
        jar.flush();
        CookieJar reloaded = CookieJar.open(file);
        assertEquals(jar.all(), reloaded.all());
        assertEquals(2, reloaded.all().size());
        assertEquals(1, reloaded.clearExpired(now + 601_000));
        reloaded.flush();
        assertEquals(List.of("manual"), CookieJar.open(file).all().stream().map(Cookie::name).toList());
        assertThrows(IllegalArgumentException.class, () -> jar.put(new Cookie("a;b", "v", "lab.test", true, "/", 0, false, false, false, null, NOW)));
        assertThrows(IllegalArgumentException.class, () -> jar.put(new Cookie("a", "v", "bad host!", true, "/", 0, false, false, false, null, NOW)));
        assertThrows(IllegalArgumentException.class, () -> jar.put(new Cookie("a", "v", "lab.test", true, "rel", 0, false, false, false, null, NOW)));
        assertTrue(jar.delete(jar.all().getFirst()));
    }
}
