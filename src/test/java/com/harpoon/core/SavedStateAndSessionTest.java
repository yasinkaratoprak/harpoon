package com.harpoon.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SavedStateAndSessionTest {

    private static final String EXTENSION = """
            import com.harpoon.core.HarpoonExtensionV2;
            public class Kept implements HarpoonExtensionV2 {
                public String name() { return "Kept"; }
            }
            """;

    @TempDir
    Path dir;

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static CookieJar.Cookie cookie(String domain) {
        return new CookieJar.Cookie("sid", "1", domain, true, "/", Long.MAX_VALUE, true, false, false,
                CookieJar.SameSite.DEFAULT, 1);
    }

    private boolean keptAside(String name) throws Exception {
        try (var files = Files.list(dir)) {
            return files.anyMatch(f -> f.getFileName().toString().startsWith(name + ".corrupt-"));
        }
    }

    @Test
    void anEditedExtensionKeepsItsSettings() throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path source = dir.resolve("Kept.java");
        Files.writeString(source, EXTENSION);
        try (ExtensionManager m = new ExtensionManager(manifest, 3, ExtensionApprovals.inMemory())) {
            m.load(source);
            m.flush();
            List<ExtensionManifest.Entry> saved = ExtensionManifest.read(manifest);
            ExtensionManifest.Entry e = saved.getFirst();
            ExtensionManifest.write(manifest, List.of(new ExtensionManifest.Entry(e.name(), e.path(), e.sha256(), e.enabled(),
                    e.approved(), e.apiVersion(), java.util.Map.of("apiKey", "abc"), null)));
        }
        try (ExtensionManager m = new ExtensionManager(manifest, 3, ExtensionApprovals.inMemory())) {
            Files.writeString(source, EXTENSION + "// edited\n");
            m.load(source);
            assertEquals("abc", m.settings("Kept").get("apiKey"));
        }
    }

    @Test
    void aManifestCannotGrantWhatTheExtensionDoesNotAskFor() throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path source = dir.resolve("Kept.java");
        Files.writeString(source, EXTENSION);
        ExtensionApprovals approvals = ExtensionApprovals.inMemory();
        String hash = ExtensionManifest.sha256(source);
        approvals.approve(source, hash);
        ExtensionManifest.write(manifest, List.of(new ExtensionManifest.Entry("Kept", source.toString(), hash, true,
                java.util.EnumSet.of(ExtensionContext.Capability.READ_SCOPE), 2, java.util.Map.of(), null)));
        try (ExtensionManager m = new ExtensionManager(manifest, 3, approvals)) {
            m.restore();
            assertEquals(1, m.loaded().size());
            m.flush();
            m.load(source);     // writes the manifest again
            m.flush();
        }
        assertTrue(ExtensionManifest.read(manifest).getFirst().approved().isEmpty());
    }

    @Test
    void aDamagedManifestIsKeptAside() throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Files.writeString(manifest, "<<<<<<< HEAD");
        assertTrue(ExtensionManifest.read(manifest).isEmpty());
        assertTrue(keptAside(ExtensionManifest.FILE_NAME));
    }

    @Test
    void cookiesOfALockedDatabaseAreNotReplaced() throws Exception {
        Path file = dir.resolve("cookiejar.db");
        CookieJar first = CookieJar.open(file);
        first.put(cookie("a.example"));
        first.flush();
        CookieJar session;
        try (var other = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file); var s = other.createStatement()) {
            s.execute("PRAGMA locking_mode=EXCLUSIVE");
            s.execute("BEGIN EXCLUSIVE");
            session = CookieJar.open(file);
            s.execute("ROLLBACK");
        }
        session.put(cookie("b.example"));
        session.flush();
        assertEquals(List.of("a.example"), CookieJar.open(file).all().stream().map(CookieJar.Cookie::domain).toList());
    }

    @Test
    void damagedOAuthSecretsAreKeptAside() throws Exception {
        Path rules = dir.resolve("session.rules");
        new SessionRules().save(rules);
        Files.writeString(dir.resolve(SessionRules.SECRETS_FILE), "{\"api\":{\"refreshToken\":\"R");
        SessionRules.loadOrCreate(rules).save(rules);
        assertTrue(keptAside(SessionRules.SECRETS_FILE));
    }

    @Test
    void theJarFindsTheHeadOfARequestWithBareLineFeeds() {
        CookieJar jar = CookieJar.inMemory();
        jar.put(cookie("a.example"));
        String body = "--X\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\ndata\r\n--X--\r\n";
        String sent = text(jar.apply(bytes("POST / HTTP/1.1\nHost: a.example\n\n" + body), "a.example", false, 10).wire());
        assertEquals("POST / HTTP/1.1\nHost: a.example\nCookie: sid=1\n\n" + body, sent);
        assertEquals(0, jar.observe("a.example", "/", false,
                bytes("HTTP/1.1 200 OK\nA: b\n\nx\r\nSet-Cookie: evil=1\r\n\r\n"), 10));
    }

    @Test
    void cookiesTypedForAnotherSpellingOfTheHostAreSent() {
        for (String[] spelling : new String[][] {{"b\u00fccher.example", "xn--bcher-kva.example"}, {"example.com.", "example.com"}}) {
            CookieJar jar = CookieJar.inMemory();
            jar.put(cookie(spelling[0]));
            assertEquals(1, jar.matching(spelling[1], "/", false, 10).size(), spelling[0]);
        }
    }

    @Test
    void aSessionRuleReplacesTheCredentialInEveryHeaderLine() {
        SessionRule cookie = new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401", "a.example", "login", "s",
                SessionRule.InjectTarget.COOKIE, "sid");
        String sent = text(cookie.inject(bytes("GET / HTTP/1.1\r\nHost: a.example\r\nCookie: theme=dark\r\n"
                + "Cookie: sid=EXPIRED\r\nCookie: a=1; sid=EXPIRED\r\n\r\n"), "NEW"));
        assertFalse(sent.contains("EXPIRED"), sent);
        assertTrue(sent.contains("theme=dark; sid=NEW") && sent.contains("a=1"), sent);

        SessionRule header = new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401", "a.example", "login", "s",
                SessionRule.InjectTarget.HEADER, "Authorization");
        sent = text(header.inject(bytes("GET / HTTP/1.1\r\nAuthorization: OLD1\r\nX: y\r\nauthorization: OLD2\r\n\r\n"), "NEW"));
        assertEquals("GET / HTTP/1.1\r\nAuthorization: NEW\r\nX: y\r\n\r\n", sent);
    }

    @Test
    void aRefreshAnsweredWithAnHtmlErrorFallsBackToClientCredentials() {
        OAuth2TokenAcquirer a = new OAuth2TokenAcquirer(new OAuth2TokenAcquirer.Config("api", "http://127.0.0.1:1/token",
                OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, "id", "", OAuth2TokenAcquirer.ClientAuth.BASIC, "token", true),
                "secret", "stale");
        RequestSender endpoint = (host, port, tls, wire) -> CompletableFuture.completedFuture(bytes(
                text(wire).contains("grant_type=refresh_token")
                        ? "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\n<html>"
                        : "HTTP/1.1 200 OK\r\nContent-Length: 43\r\n\r\n{\"access_token\":\"T\",\"token_type\":\"Bearer\"}  "));
        a.acquire(endpoint);
    }

    @Test
    void theOobUrlShowsWhereTheListenerReallyIs() throws Exception {
        try (OobServer server = new OobServer("oob.test", 0, 0, "127.0.0.1", "192.0.2.1")) {  // an address no local interface has
            server.start();
            assertTrue(server.httpUrl("ignored", "t").startsWith("http://" + server.boundAddress() + ":"), server.httpUrl("x", "t"));
        }
    }

    @Test
    void longTokenSignaturesAreMaskedInDiagnostics() {
        String head = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.";
        for (String signature : List.of("A".repeat(342), "A".repeat(100) + "-" + "B".repeat(241), "A".repeat(683), "A".repeat(42) + "-")) {
            assertEquals("failed for [REDACTED_JWT] at 1", DiagnosticsRedactor.redact("failed for " + head + signature + " at 1"));
        }
    }
}
