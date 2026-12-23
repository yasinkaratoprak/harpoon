package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PassiveScannerTest {

    private static Entry entry(boolean tls, String responseWire) {
        byte[] response = responseWire == null ? null : responseWire.getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1L, 0L, tls, "ornek.test", tls ? 443 : 80, "GET", "/sayfa", 200,
                "GET /sayfa HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), response, 0L);
    }

    private static boolean has(List<Issue> issues, String titlePart) {
        return issues.stream().anyMatch(i -> i.title().contains(titlePart));
    }

    @Test
    void completeSecurityHeadersProduceNoIssue() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "Content-Security-Policy: default-src 'self'\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "X-Frame-Options: DENY\r\n"
                + "Strict-Transport-Security: max-age=31536000\r\n"
                + "Set-Cookie: sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax\r\n"
                + "\r\n"
                + "<html></html>";
        List<Issue> issues = PassiveScanner.scan(entry(true, wire));
        assertTrue(issues.isEmpty(), issues.toString());
    }

    @Test
    void missingSecurityHeadersProduceIssues() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "\r\n"
                + "<html></html>";
        List<Issue> issues = PassiveScanner.scan(entry(false, wire));
        assertTrue(has(issues, "Content-Security-Policy"), issues.toString());
        assertTrue(has(issues, "X-Content-Type-Options"), issues.toString());
        assertTrue(has(issues, "X-Frame-Options"), issues.toString());
    }

    @Test
    void insecureCookieProducesIssue() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json\r\n"
                + "Set-Cookie: sid=abc; Path=/\r\n"
                + "\r\n"
                + "{}";
        List<Issue> issues = PassiveScanner.scan(entry(true, wire));
        assertTrue(has(issues, "Secure"), issues.toString());
        assertTrue(has(issues, "HttpOnly"), issues.toString());
        assertTrue(issues.stream().anyMatch(i -> i.detail().contains("sid")), issues.toString());
    }

    @Test
    void cspFrameAncestorsReplacesXFrameOptions() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html\r\n"
                + "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "\r\n<html></html>";
        assertFalse(has(PassiveScanner.scan(entry(false, wire)), "X-Frame-Options"));

        String reportOnly = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html\r\n"
                + "Content-Security-Policy-Report-Only: frame-ancestors 'none'\r\n"
                + "\r\n<html></html>";
        assertTrue(has(PassiveScanner.scan(entry(false, reportOnly)), "X-Frame-Options"),
                "a report-only policy does not block framing");
    }

    @Test
    void sameSiteIsChecked() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json\r\n"
                + "Set-Cookie: a=1; Secure; HttpOnly\r\n"
                + "Set-Cookie: b=2; Secure; HttpOnly; SameSite=None\r\n"
                + "Set-Cookie: c=3; HttpOnly; samesite=none\r\n"
                + "Set-Cookie: d=4; Secure; HttpOnly; SameSite=Strict\r\n"
                + "\r\n{}";
        List<Issue> issues = PassiveScanner.scan(entry(false, wire));
        assertTrue(issues.stream().anyMatch(i -> i.title().equals("Cookie without SameSite attribute")
                && i.severity() == Severity.INFO && i.detail().contains("\"a\"")), issues.toString());
        assertTrue(issues.stream().anyMatch(i -> i.title().equals("Cookie with SameSite=None")
                && i.detail().contains("\"b\"") && i.detail().endsWith("(CSRF exposure).")), issues.toString());
        assertTrue(issues.stream().anyMatch(i -> i.title().equals("Cookie with SameSite=None")
                && i.detail().contains("\"c\"") && i.detail().contains("browsers reject it")), issues.toString());
        assertFalse(issues.stream().anyMatch(i -> i.detail().contains("\"d\"")), issues.toString());
    }

    @Test
    void deletedCookiesAreNotReported() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json\r\n"
                + "Set-Cookie: sid=; Path=/; Max-Age=0\r\n"
                + "Set-Cookie: old=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n"
                + "\r\n{}";
        List<Issue> issues = PassiveScanner.scan(entry(true, wire));
        assertFalse(issues.stream().anyMatch(i -> i.title().toLowerCase().contains("cookie")), issues.toString());
    }

    private static List<Issue> html(boolean tls, String statusLine, String headers, String body) {
        return PassiveScanner.scan(entry(tls, "HTTP/1.1 " + statusLine + "\r\nContent-Type: text/html\r\n" + headers
                + "\r\n" + body));
    }

    @Test
    void aHeaderThatSwitchesTheProtectionOffIsReported() {
        assertTrue(has(html(true, "200 OK", "Strict-Transport-Security: max-age=0\r\n", "<p>x"), "Strict-Transport"));
        assertTrue(has(html(true, "200 OK", "Strict-Transport-Security: includeSubDomains\r\n", "<p>x"),
                "Strict-Transport"), "max-age is mandatory");
        assertFalse(has(html(true, "200 OK", "Strict-Transport-Security: includeSubDomains; Max-Age=\"600\"\r\n", "<p>x"),
                "Strict-Transport"));
        assertTrue(has(html(true, "200 OK", "X-Frame-Options: ALLOW-FROM https://a.example\r\n", "<p>x"),
                "X-Frame-Options"), "browsers ignore ALLOW-FROM");
        assertFalse(has(html(true, "200 OK", "X-Frame-Options: sameorigin\r\n", "<p>x"), "X-Frame-Options"));
    }

    @Test
    void pageHeadersAreNotExpectedOnResponsesThatShowNoPage() {
        for (String status : List.of("302 Found", "304 Not Modified")) {
            List<Issue> issues = html(false, status, "Location: /home\r\n", "");
            assertTrue(issues.isEmpty(), status + ": " + issues);
        }
        assertTrue(has(html(false, "404 Not Found", "", "<p>x"), "Content-Security-Policy"), "an error page is a page");
    }

    @Test
    void aPolicyInAMetaElementCounts() {
        String meta = "<head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; frame-ancestors 'none'\">";
        List<Issue> issues = html(false, "200 OK", "", meta);
        assertFalse(has(issues, "Content-Security-Policy"), issues.toString());
        assertTrue(has(issues, "X-Frame-Options"), "frame-ancestors is ignored in a meta element");
    }

    @Test
    void aCookieDeletedWithTheOldDateFormatIsNotReported() {
        for (String expires : List.of("Thu, 01-Jan-1970 00:00:01 GMT", "Thursday, 01-Jan-70 00:00:01 GMT")) {
            List<Issue> issues = PassiveScanner.scan(entry(true, "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=9\r\n"
                    + "Set-Cookie: sid=deleted; expires=" + expires + "\r\n\r\n"));
            assertTrue(issues.isEmpty(), issues.toString());
        }
    }

    private static Severity severity(List<Issue> issues, String title) {
        return issues.stream().filter(i -> i.title().equals(title)).map(Issue::severity).findFirst().orElse(null);
    }

    @Test
    void errorOutputIsReported() {
        for (String body : List.of(
                "<pre>java.lang.NullPointerException\n\tat com.shop.web.CartServlet.doGet(CartServlet.java:42)</pre>",
                "Traceback (most recent call last):\n  File \"/srv/app.py\", line 3",
                "<b>Fatal error</b>: Uncaught Error in <b>/var/www/html/index.php</b> on line <b>12</b>",
                "<h1>Server Error in '/shop' Application.</h1>",
                "TypeError: x is undefined\n    at Object.<anonymous> (/srv/app/server.js:10:5)",
                "You have an error in your SQL syntax; check the manual")) {
            assertEquals(Severity.MEDIUM, severity(html(false, "500 Internal Server Error", "", body),
                    "Error details disclosed"), body);
        }
        assertEquals(Severity.LOW, severity(html(false, "200 OK", "", "at com.a.b.C.run(C.java:1)"),
                "Error details disclosed"), "a page about stack traces is not certain");
        assertNull(severity(html(false, "500 Internal Server Error", "",
                "<p>Something went wrong at the office (see news). Warning: be careful on line 3</p>"), "Error details disclosed"));
    }

    @Test
    void directoryListingsAreReported() {
        assertEquals(Severity.LOW, severity(html(false, "200 OK", "", "<title>Index of /backup</title>"), "Directory listing"));
        assertNull(severity(html(false, "200 OK", "", "<title>Index of articles</title>"), "Directory listing"));
    }

    @Test
    void credentialsSentInClearTextAreReported() {
        String form = "<form action=\"/login\"><input name=p type=\"password\"></form>";
        assertEquals(Severity.MEDIUM, severity(html(false, "200 OK", "", form), "Password form over HTTP"));
        assertNull(severity(html(true, "200 OK", "", form), "Password form over HTTP"));
        assertEquals(Severity.MEDIUM, severity(html(true, "200 OK", "", form.replace("/login", "http://a.example/login")),
                "Password form over HTTP"));
        assertEquals(Severity.LOW, severity(html(true, "200 OK", "", "<script src=\"http://cdn.example/a.js\"></script>"),
                "Mixed active content"));
        assertNull(severity(html(true, "200 OK", "", "<a href=\"http://a.example/\">a</a>"), "Mixed active content"));

        byte[] ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] req = "GET /a?access_token=s3cr3t-value-1 HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic dTpw\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        List<Issue> issues = PassiveScanner.scan(new Entry(1, 0, false, "a.example", 80, "GET",
                "/a?access_token=s3cr3t-value-1", 200, req, ok, 0));
        assertEquals(Severity.MEDIUM, severity(issues, "Basic authentication over HTTP"), issues.toString());
        assertEquals(Severity.LOW, severity(issues, "Session token in URL"), issues.toString());
        assertTrue(issues.stream().noneMatch(i -> i.detail().contains("s3cr3t")), "the token itself is not repeated");
    }

    /** The live scanner runs these on every response, so a hostile page must not be able to stall it. */
    @Test
    void contentChecksStayFastOnHostilePages() {
        for (String piece : List.of("<input ", "<form ", "at a.", "at a (", "Warning: ", ") in ", "<meta ")) {
            String body = piece.repeat(4 * 1024 * 1024 / piece.length());
            org.junit.jupiter.api.Assertions.assertTimeout(java.time.Duration.ofSeconds(5),
                    () -> html(false, "200 OK", "", body), piece);
        }
    }

    @Test
    void infoLeakHeaders() {
        String wire = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json\r\n"
                + "Server: nginx/1.25.1\r\n"
                + "X-Powered-By: PHP/8.2\r\n"
                + "\r\n"
                + "{}";
        List<Issue> issues = PassiveScanner.scan(entry(false, wire));
        assertTrue(has(issues, "Server"), issues.toString());
        assertTrue(has(issues, "X-Powered-By"), issues.toString());
        assertTrue(issues.stream().anyMatch(i -> i.severity() == Severity.INFO), issues.toString());
    }

    @Test
    void noResponseGivesEmptyList() {
        assertTrue(PassiveScanner.scan(entry(true, null)).isEmpty());
    }

    @Test
    void malformedResponseGivesEmptyList() {
        List<Issue> issues = PassiveScanner.scan(entry(true, "bu gecerli bir yanit degil"));
        assertFalse(issues == null);
        assertTrue(issues.isEmpty(), issues.toString());
    }

    @Test
    void anotherFormSentOverHttpDoesNotMakeThePasswordFormInsecure() {
        String login = "<form action=\"https://a.example/login\"><input type=password name=p></form>";
        String search = "<form action=\"http://a.example/search\"><input name=q></form>";
        assertNull(severity(html(true, "200 OK", "", login + search), "Password form over HTTP"));
        assertNull(severity(html(true, "200 OK", "", search + login), "Password form over HTTP"));
        assertEquals(Severity.MEDIUM, severity(html(true, "200 OK", "", search
                + login.replace("https:", "http:")), "Password form over HTTP"));
    }

    @Test
    void directoryListingsOfMoreServersAreRecognised() {
        for (String page : List.of("<title>Directory Listing For [/docs/]</title>", "<title>Directory: /docs/</title>",
                "<title>listing directory /public</title>", "<body><h1>Index of /pub/</h1>")) {
            assertTrue(has(PassiveScanner.scan(html(200, page)), "Directory listing"), page);
        }
        for (String page : List.of("<title>Index of economic freedom</title>", "<title>Business directory: Berlin</title>")) {
            assertFalse(has(PassiveScanner.scan(html(200, page)), "Directory listing"), page);
        }
    }

    @Test
    void errorOutputOfMoreRuntimesIsRecognised() {
        for (String error : List.of("Fatal error: Uncaught Error: x in /var/www/a.php:12\nStack trace:\n#0 {main}\n  thrown "
                        + "in <b>/var/www/a.php</b> on line <b>12</b>", "\tat java.base/java.lang.Thread.run(Thread.java:1583)",
                "Error: x\n    at /srv/app/index.js:3:9", "app/models/user.rb:12:in `find'",
                "goroutine 1 [running]:\nmain.main()")) {
            assertTrue(has(PassiveScanner.scan(html(500, "<pre>" + error + "</pre>")), "Error details"), error);
        }
    }

    private static Entry html(int status, String body) {
        return entry(true, "HTTP/1.1 " + status + " X\r\nContent-Type: text/html\r\n\r\n" + body);
    }
}
