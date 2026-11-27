package com.harpoon.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** OAuth2 client_credentials / refresh_token against a local stub token endpoint, and the session-rule wiring. */
class OAuth2TokenAcquirerTest {

    @TempDir
    Path tmp;

    private HttpServer server;
    private int port;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private final List<Map<String, String>> tokenRequests = new CopyOnWriteArrayList<>();
    private final List<String> authHeaders = new CopyOnWriteArrayList<>();
    private final AtomicInteger issued = new AtomicInteger();
    /** Refresh tokens the stub still accepts. */
    private final List<String> validRefresh = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", this::token);
        server.createContext("/api", ex -> {
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            boolean ok = auth != null && auth.equals("Bearer AT" + issued.get());
            respond(ex, ok ? 200 : 401, ok ? "{\"ok\":true}" : "{\"error\":\"unauthorized\"}");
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

    private void token(HttpExchange ex) throws IOException {
        Map<String, String> form = new LinkedHashMap<>();
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        for (String kv : body.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0) {
                form.put(URLDecoder.decode(kv.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(kv.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        tokenRequests.add(form);
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        authHeaders.add(auth == null ? "" : auth);
        String expectedBasic = "Basic " + Base64.getEncoder().encodeToString("my+client:s%26cret".getBytes(StandardCharsets.UTF_8));
        boolean clientOk = expectedBasic.equals(auth)
                || ("my client".equals(form.get("client_id")) && "s&cret".equals(form.get("client_secret")));
        if (!clientOk) {
            respond(ex, 401, "{\"error\":\"invalid_client\",\"error_description\":\"bad client\"}");
            return;
        }
        String grant = form.get("grant_type");
        if ("refresh_token".equals(grant) && !validRefresh.remove(form.get("refresh_token"))) {
            respond(ex, 400, "{\"error\":\"invalid_grant\"}");
            return;
        }
        if (!"client_credentials".equals(grant) && !"refresh_token".equals(grant)) {
            respond(ex, 400, "{\"error\":\"unsupported_grant_type\"}");
            return;
        }
        int n = issued.incrementAndGet();
        String rt = "RT" + n;
        validRefresh.add(rt);
        respond(ex, 200, "{\"access_token\":\"AT" + n + "\",\"token_type\":\"bearer\",\"expires_in\":3600,"
                + "\"refresh_token\":\"" + rt + "\",\"scope\":\"" + form.getOrDefault("scope", "") + "\"}");
    }

    private static void respond(HttpExchange ex, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }

    private OAuth2TokenAcquirer acquirer(OAuth2TokenAcquirer.Grant grant, OAuth2TokenAcquirer.ClientAuth auth, String refresh) {
        return new OAuth2TokenAcquirer(new OAuth2TokenAcquirer.Config("api", "http://127.0.0.1:" + port + "/token", grant,
                "my client", "read write", auth, "token", true), "s&cret", refresh);
    }

    @Test
    void clientCredentialsWithBasicAuthThenRefreshWithRotation() {
        OAuth2TokenAcquirer a = acquirer(OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, OAuth2TokenAcquirer.ClientAuth.BASIC, null);
        AtomicInteger rotations = new AtomicInteger();
        a.onRotate(rotations::incrementAndGet);

        OAuth2TokenAcquirer.Token t1 = a.acquire(upstream);
        assertEquals("AT1", t1.accessToken());
        Map<String, String> first = tokenRequests.get(0);
        assertEquals("client_credentials", first.get("grant_type"));
        assertEquals("read write", first.get("scope"));
        assertFalse(first.containsKey("client_secret"), "Basic auth keeps the secret out of the body");
        assertTrue(authHeaders.get(0).startsWith("Basic "), "RFC 6749 2.3.1 client_secret_basic");
        assertEquals("RT1", a.refreshToken());
        assertEquals(1, rotations.get());

        assertEquals("AT1", a.acquire(upstream).accessToken(), "a token just acquired is reused (single flight)");
        assertEquals(1, tokenRequests.size());

        a.invalidate();
        OAuth2TokenAcquirer.Token t2 = a.acquire(upstream);
        assertEquals("AT2", t2.accessToken());
        assertEquals("refresh_token", tokenRequests.get(1).get("grant_type"));
        assertEquals("RT1", tokenRequests.get(1).get("refresh_token"));
        assertEquals("RT2", a.refreshToken(), "the rotated refresh token replaces the old one");
        assertEquals(2, rotations.get());

        Map<String, String> vars = a.run(upstream, "ignored", 1, false);
        assertEquals("Bearer AT2", vars.get("token"));
        assertEquals("AT2", vars.get("access_token"));
        assertFalse(t2.toString().contains("AT2"), "Token.toString masks the value: " + t2);
    }

    @Test
    void failedRefreshFallsBackToClientCredentials() {
        OAuth2TokenAcquirer a = acquirer(OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, OAuth2TokenAcquirer.ClientAuth.POST, "revoked");
        assertEquals("AT1", a.acquire(upstream).accessToken());
        assertEquals("refresh_token", tokenRequests.get(0).get("grant_type"));
        assertEquals("client_credentials", tokenRequests.get(1).get("grant_type"));
        assertEquals("my client", tokenRequests.get(1).get("client_id"), "client_secret_post puts the client in the body");
        assertEquals("", authHeaders.get(1));
    }

    @Test
    void refreshGrantProfile() {
        validRefresh.add("RT-start");
        OAuth2TokenAcquirer a = acquirer(OAuth2TokenAcquirer.Grant.REFRESH_TOKEN, OAuth2TokenAcquirer.ClientAuth.BASIC, "RT-start");
        assertEquals("AT1", a.acquire(upstream).accessToken());
        assertEquals("RT-start", tokenRequests.get(0).get("refresh_token"));

        OAuth2TokenAcquirer none = acquirer(OAuth2TokenAcquirer.Grant.REFRESH_TOKEN, OAuth2TokenAcquirer.ClientAuth.BASIC, null);
        assertThrows(IllegalStateException.class, () -> none.acquire(upstream));

        OAuth2TokenAcquirer bad = acquirer(OAuth2TokenAcquirer.Grant.REFRESH_TOKEN, OAuth2TokenAcquirer.ClientAuth.BASIC, "nope");
        OAuth2TokenAcquirer.OAuth2Exception e = assertThrows(OAuth2TokenAcquirer.OAuth2Exception.class, () -> bad.acquire(upstream));
        assertEquals("invalid_grant", e.error(), "a refresh_token profile does not silently fall back");
    }

    @Test
    void endpointErrorsCarryTheCodeButNoSecret() {
        OAuth2TokenAcquirer wrong = new OAuth2TokenAcquirer(new OAuth2TokenAcquirer.Config("api",
                "http://127.0.0.1:" + port + "/token", OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, "my client", "",
                OAuth2TokenAcquirer.ClientAuth.BASIC, "token", false), "wrong-secret-value", null);
        OAuth2TokenAcquirer.OAuth2Exception e = assertThrows(OAuth2TokenAcquirer.OAuth2Exception.class, () -> wrong.acquire(upstream));
        assertEquals("invalid_client", e.error());
        assertTrue(e.getMessage().contains("HTTP 401"), e.getMessage());
        assertFalse(e.getMessage().contains("wrong-secret-value"));
        assertThrows(IllegalArgumentException.class, () -> new OAuth2TokenAcquirer.Config("x", "ftp://host/token",
                null, "", "", null, "", true));
        assertThrows(IllegalArgumentException.class, () -> new OAuth2TokenAcquirer.Config("", "https://host/token",
                null, "", "", null, "", true));
    }

    @Test
    void sessionRuleAcquiresTheTokenAndRetriesTheRequest() throws Exception {
        SessionRules rules = new SessionRules();
        rules.add(acquirer(OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, OAuth2TokenAcquirer.ClientAuth.BASIC, null));
        rules.add(new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401", "127.0.0.1", "api", "token",
                SessionRule.InjectTarget.HEADER, "Authorization"));
        assertTrue(rules.findAction("api").isPresent());
        try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
            byte[] req = ("GET /api HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1);
            byte[] res = sender.send("127.0.0.1", port, false, req).get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals(200, RawHttp.responseStatus(res), "the 401 triggers the OAuth2 profile, the retry carries the token");
            assertEquals(1, tokenRequests.size());
        }
    }

    @Test
    void profilesPersistWithSecretsOwnerOnlyAndOutOfSessionTxt() throws Exception {
        Path file = tmp.resolve("session.txt");
        SessionRules rules = new SessionRules();
        OAuth2TokenAcquirer a = acquirer(OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS, OAuth2TokenAcquirer.ClientAuth.POST, "RT-saved");
        rules.add(a);
        rules.add(new Macro("login", List.of()));
        rules.save(file);

        String text = Files.readString(file);
        assertTrue(text.startsWith("## OAUTH2\n"), "the OAuth2 section comes first so older versions skip it:\n" + text);
        assertFalse(text.contains("s&cret") || text.contains("RT-saved"), "no secret in session.txt");
        Path secrets = tmp.resolve(SessionRules.SECRETS_FILE);
        assertTrue(Files.readString(secrets).contains("RT-saved"));
        if (Files.getFileStore(secrets).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(secrets)));
        }

        SessionRules back = SessionRules.loadOrCreate(file);
        OAuth2TokenAcquirer b = back.findOAuth2("api").orElseThrow();
        assertEquals(a.config(), b.config());
        assertEquals("s&cret", b.clientSecret());
        assertEquals("RT-saved", b.refreshToken());
        assertTrue(back.findMacro("login").isPresent());

        // Without profiles the file is exactly what older versions wrote, and the secrets file is removed.
        back.remove(b);
        back.save(file);
        assertTrue(Files.readString(file).startsWith("## MACROS"));
        assertFalse(Files.exists(secrets));
        SessionRules none = new SessionRules();
        assertNull(none.findAction("api").orElse(null));
    }
}
