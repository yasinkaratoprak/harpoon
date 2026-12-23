package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.SecretScanner;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretScannerTest {

    private static Entry entry(String responseBody) {
        byte[] req = "GET /api/data HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        String res = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + responseBody.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + responseBody;
        return new Entry(1, 0, true, "api.example.com", 443, "GET", "/api/data", 200,
                req, res.getBytes(StandardCharsets.ISO_8859_1), 10);
    }

    @Test
    void detectsAwsAccessKey() {
        List<Issue> issues = SecretScanner.scan(entry("config: AKIAABCDEFGHIJKLMNOP done"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("AWS") && i.severity() == Severity.HIGH));
    }

    @Test
    void detectsPrivateKeyBlock() {
        List<Issue> issues = SecretScanner.scan(entry("-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END-----"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("Private key")));
    }

    @Test
    void detectsHighEntropyGenericSecret() {
        List<Issue> issues = SecretScanner.scan(entry("api_key=Qx7zP2mK9rT4vL8nW1sJ6yB3h"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("high-entropy")));
    }

    /** JSON, the usual place for a leaked key, puts a quote between the key name and the colon. */
    @Test
    void detectsASecretInJsonAndInAnHtmlAttribute() {
        List<Issue> issues = SecretScanner.scan(entry("{\"client_secret\": \"Qx7zP2mK9rT4vL8nW1sJ6yB3h\"}"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("high-entropy")
                && i.detail().contains("client_secret")), "JSON: " + issues);
        issues = SecretScanner.scan(entry("var c = {'apiKey' : 'Qx7zP2mK9rT4vL8nW1sJ6yB3h'};"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("high-entropy")), "script: " + issues);
        issues = SecretScanner.scan(entry("{\\\"access_token\\\":\\\"Qx7zP2mK9rT4vL8nW1sJ6yB3h\\\"}"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("high-entropy")), "JSON inside a string: " + issues);
    }

    @Test
    void detectsTemporaryAwsKeysAndFineGrainedGitHubTokens() {
        List<Issue> issues = SecretScanner.scan(entry("id=ASIAABCDEFGHIJKLMNOP tok=github_pat_" + "a1B2".repeat(5) + "xy_"
                + "Z9y8".repeat(14) + "Z9x"));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("AWS")), "temporary key: " + issues);
        assertTrue(SecretScanner.scan(entry("?X-Amz-Credential=ASIAABCDEFGHIJKLMNOP/20261223/eu-west-1/s3/aws4_request"))
                .stream().anyMatch(i -> i.title().contains("AWS")), "a presigned URL");
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("GitHub")), "fine-grained token: " + issues);
    }

    @Test
    void aKeyLikeRunInsideALongerTokenIsNotAnAwsKey() {
        List<Issue> issues = SecretScanner.scan(entry("data:image/png;base64,iVBOR0KGgoAKIAABCDEFGHIJKLMNOPQRSTUVW9k="));
        assertTrue(issues.stream().noneMatch(i -> i.title().contains("AWS")), issues.toString());
    }

    @Test
    void doesNotFlagOrdinaryText() {
        List<Issue> issues = SecretScanner.scan(entry("<html><body>Merhaba dunya, hic bir sir yok</body></html>"));
        assertEquals(0, issues.size());
    }

    @Test
    void masksSecretValueInDetail() {
        List<Issue> issues = SecretScanner.scan(entry("key: AKIAABCDEFGHIJKLMNOP"));
        Issue found = issues.stream().filter(i -> i.title().contains("AWS")).findFirst().orElseThrow();
        assertTrue(!found.detail().contains("AKIAABCDEFGHIJKLMNOP"), "tam secret rapora sizmamali: " + found.detail());
    }

    @Test
    void scansRequestToo() {
        byte[] req = ("GET /x HTTP/1.1\r\nHost: api.example.com\r\n"
                + "Authorization: AKIAABCDEFGHIJKLMNOP\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        Entry e = new Entry(1, 0, true, "api.example.com", 443, "GET", "/x", 0, req, null, 0);
        assertTrue(SecretScanner.scan(e).stream().anyMatch(i -> i.title().contains("AWS")));
    }

    @Test
    void detectsAnOrdinaryJwt() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
                + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        List<Issue> issues = SecretScanner.scan(entry("Authorization: Bearer " + jwt));
        assertTrue(issues.stream().anyMatch(i -> i.title().contains("JWT")));
    }

    /**
     * Regresyon: JWT deseni eskiden sınırsız {@code {10,}} grupları kullanıyordu — "eyJ" ile
     * başlayıp nokta içermeyen bir gövdede bu, 4MB'lık bir girdide ~35 saniyeye kadar çıkan
     * ÖLÇÜLMÜŞ bir ReDoS'a (kuadratik backtracking) yol açıyordu (bkz. git geçmişindeki HATALAR.md, Alan 5,
     * Critical). Gruplar artık sınırlı; bu test saldırgan bir 8MB'lık girdinin (uygulamanın kendi
     * {@code MAX_DISPLAY_BODY} sınırı) makul bir sürede bitmesini doğrular.
     */
    @Test
    void doesNotHangOnAdversarialNearMissInput() {
        StringBuilder body = new StringBuilder(8 * 1024 * 1024);
        while (body.length() < 8 * 1024 * 1024) {
            body.append("eyJ");
            for (int i = 0; i < 997 && body.length() < 8 * 1024 * 1024; i++) {
                body.append('A');
            }
        }
        long start = System.nanoTime();
        List<Issue> issues = SecretScanner.scan(entry(body.toString()));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsedMs < 5000, "SecretScanner.scan() should finish quickly, took " + elapsedMs + "ms");
        assertEquals(0, issues.stream().filter(i -> i.title().contains("JWT")).count(),
                "this adversarial input contains no real dots, so it should not match as a JWT");
    }

    @Test
    void wordsNextToASecretNameAreNotSecrets() {
        for (String body : List.of("{\"forgot_password\":\"/account/forgot-password/reset\"}",
                "{\"password\":\"forgotPasswordResetInstructions\"}", "data-secret=\"toggle-password-visibility-button-2\"",
                "api_key=YOUR_API_KEY_GOES_HERE_PLEASE", "{\"api_key\":\"/api/v2/documentation/authentication\"}")) {
            assertTrue(SecretScanner.scan(entry(body)).isEmpty(), body + ": " + SecretScanner.scan(entry(body)));
        }
        for (String body : List.of("password=SuperSecretProd2026Pass", "secret=9f8b7c6d-5e4f-3a2b-1c0d-9e8f7a6b5c4d")) {
            assertFalse(SecretScanner.scan(entry(body)).isEmpty(), body);
        }
    }
}
