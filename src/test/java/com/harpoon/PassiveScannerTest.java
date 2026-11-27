package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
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
                + "Set-Cookie: sid=abc; Path=/; Secure; HttpOnly\r\n"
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
}
