package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Erişim token'ı alan bir oturum eylemi (RFC 6749): {@code client_credentials} (4.4) ve {@code refresh_token}
 * (6) grant'ları. Bir {@link SessionRule} bunu bir macro gibi adıyla seçer; tetiklenince token alınır ve kuralın
 * değişkenine (varsayılan {@code Bearer <token>} biçiminde) yazılıp isteğe enjekte edilir. Ayrı bir mekanizma
 * yoktur: kural, tetikleyici ve enjeksiyon {@link SessionAwareSender}'ın macro'larla kullandığı yoldur.
 *
 * <p>İstek, kuralın göndericisiyle (kaynak {@code MACRO}) gider; yani Scope guard ve upstream proxy ayarları
 * geçerlidir. İstemci sırrı ve refresh token proje klasöründeki sahip-yalnız {@code oauth2.secrets} dosyasında
 * tutulur ({@link SessionRules}); hiçbir hata mesajında, {@link #toString()}'de ya da {@link Token#toString()}'de
 * görünmezler.
 *
 * <p>Kısa sürede art arda tetiklenen kurallar (aynı anda birçok 401) tek bir token isteğinde birleşir: bir
 * token {@value #REUSE_MS} ms içinde alındıysa ve süresi dolmadıysa yeniden kullanılır.
 */
public final class OAuth2TokenAcquirer implements SessionAction {

    public enum Grant { CLIENT_CREDENTIALS, REFRESH_TOKEN }

    /** RFC 6749 2.3.1: HTTP Basic ({@code client_secret_basic}, önerilen) ya da gövde parametreleri ({@code client_secret_post}). */
    public enum ClientAuth { BASIC, POST }

    /**
     * @param variable      kuralın enjekte edeceği değişken adı (ör. {@code token})
     * @param bearerPrefix  {@code true}: değer {@code "<token_type> <access_token>"} (Authorization başlığı için);
     *                      {@code false}: yalnızca token
     */
    public record Config(String name, String tokenUrl, Grant grant, String clientId, String scope,
                         ClientAuth clientAuth, String variable, boolean bearerPrefix) {
        public Config {
            name = name == null ? "" : name.strip();
            tokenUrl = tokenUrl == null ? "" : tokenUrl.strip();
            grant = grant == null ? Grant.CLIENT_CREDENTIALS : grant;
            clientId = clientId == null ? "" : clientId.strip();
            scope = scope == null ? "" : scope.strip();
            clientAuth = clientAuth == null ? ClientAuth.BASIC : clientAuth;
            variable = variable == null || variable.isBlank() ? "token" : variable.strip();
            if (name.isEmpty()) {
                throw new IllegalArgumentException("An OAuth2 profile needs a name.");
            }
            endpoint(tokenUrl); // erken ve açık hata
        }
    }

    /** A token response. {@link #toString()} masks the token values. */
    public record Token(String accessToken, String tokenType, long expiresAtMillis, String refreshToken, String scope) {
        public boolean expired(long now) {
            return expiresAtMillis > 0 && now >= expiresAtMillis;
        }

        @Override
        public String toString() {
            return "Token[type=" + tokenType + ", access=" + mask(accessToken) + ", refresh="
                    + (refreshToken == null ? "none" : mask(refreshToken)) + ", expiresAt=" + expiresAtMillis
                    + ", scope=" + scope + "]";
        }
    }

    /** What went wrong at the token endpoint; carries the OAuth2 {@code error} code, never a secret. */
    public static final class OAuth2Exception extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private final String error;

        OAuth2Exception(String message, String error) {
            super(message);
            this.error = error;
        }

        public String error() {
            return error == null ? "" : error;
        }
    }

    static final long REUSE_MS = 5_000;
    /** Expiry is treated as this much earlier, so a token is not used right at the edge. */
    static final long EXPIRY_SKEW_MS = 30_000;
    private static final int MAX_DESCRIPTION = 200;

    private final Config config;
    private volatile String clientSecret;
    private volatile String refreshToken;
    private volatile Runnable onRotate = () -> { };
    // guarded by this
    private Token current;
    private long acquiredAt;

    public OAuth2TokenAcquirer(Config config, String clientSecret, String refreshToken) {
        this.config = config;
        this.clientSecret = clientSecret == null ? "" : clientSecret;
        this.refreshToken = refreshToken == null || refreshToken.isBlank() ? null : refreshToken;
    }

    public Config config() {
        return config;
    }

    @Override
    public String name() {
        return config.name();
    }

    public String clientSecret() {
        return clientSecret;
    }

    /** The refresh token in use (configured, or the latest one the server rotated to); {@code null} when none. */
    public String refreshToken() {
        return refreshToken;
    }

    public boolean hasClientSecret() {
        return !clientSecret.isEmpty();
    }

    /** Called when the server hands out a new refresh token (so {@link SessionRules} can persist it). */
    public void onRotate(Runnable hook) {
        this.onRotate = hook == null ? () -> { } : hook;
    }

    /** Drops the cached token, so the next {@link #acquire} asks the endpoint again. */
    public synchronized void invalidate() {
        current = null;
        acquiredAt = 0;
    }

    /** The last token, or {@code null}. */
    public synchronized Token current() {
        return current;
    }

    @Override
    public Map<String, String> run(RequestSender sender, String host, int port, boolean tls) {
        Token t = acquire(sender);
        Map<String, String> out = new LinkedHashMap<>();
        String type = t.tokenType() == null || t.tokenType().isBlank() ? "Bearer" : capitalize(t.tokenType());
        out.put(config.variable(), config.bearerPrefix() ? type + " " + t.accessToken() : t.accessToken());
        out.put("access_token", t.accessToken());
        return out;
    }

    /**
     * Returns a fresh access token. A refresh token (configured or rotated) is tried first; for a
     * client_credentials profile a failed refresh falls back to the client_credentials grant.
     *
     * @throws OAuth2Exception the endpoint refused (status and OAuth2 error code in the message)
     * @throws IllegalStateException the endpoint could not be reached or answered something that is not a token
     */
    public synchronized Token acquire(RequestSender sender) {
        long now = System.currentTimeMillis();
        if (current != null && now - acquiredAt < REUSE_MS && !current.expired(now)) {
            return current;
        }
        Token t;
        String rt = refreshToken;
        if (rt != null) {
            try {
                t = request(sender, refreshBody(rt));
            } catch (IllegalStateException e) {     // refused, or an error page of a gateway instead of JSON
                if (config.grant() != Grant.CLIENT_CREDENTIALS) {
                    throw e;
                }
                t = request(sender, clientCredentialsBody());
            }
        } else if (config.grant() == Grant.REFRESH_TOKEN) {
            throw new IllegalStateException("The " + config.name() + " profile has no refresh token; paste one first.");
        } else {
            t = request(sender, clientCredentialsBody());
        }
        if (t.refreshToken() != null && !t.refreshToken().equals(refreshToken)) {
            refreshToken = t.refreshToken();
            onRotate.run();
        }
        current = t;
        acquiredAt = System.currentTimeMillis();
        return t;
    }

    // ---- request / response ----

    private Map<String, String> clientCredentialsBody() {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("grant_type", "client_credentials");
        if (!config.scope().isEmpty()) {
            p.put("scope", config.scope());
        }
        return p;
    }

    private Map<String, String> refreshBody(String rt) {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("grant_type", "refresh_token");
        p.put("refresh_token", rt);
        if (!config.scope().isEmpty()) {
            p.put("scope", config.scope());
        }
        return p;
    }

    /** The token request exactly as it goes out (tests and the "Test" button show it with the secret masked). */
    byte[] requestWire(Map<String, String> params) {
        Endpoint ep = endpoint(config.tokenUrl());
        Map<String, String> body = new LinkedHashMap<>(params);
        String authHeader = null;
        boolean basic = config.clientAuth() == ClientAuth.BASIC && hasClientSecret();
        if (basic) {
            // RFC 6749 2.3.1: id ve sır önce form-urlencoded, sonra "id:sır" Base64.
            String pair = form(config.clientId()) + ":" + form(clientSecret);
            authHeader = "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
        } else {
            if (!config.clientId().isEmpty()) {
                body.put("client_id", config.clientId());
            }
            if (hasClientSecret()) {
                body.put("client_secret", clientSecret);
            }
        }
        StringBuilder form = new StringBuilder();
        body.forEach((k, v) -> {
            if (form.length() > 0) {
                form.append('&');
            }
            form.append(form(k)).append('=').append(form(v));
        });
        byte[] bodyBytes = form.toString().getBytes(StandardCharsets.UTF_8);
        StringBuilder head = new StringBuilder();
        head.append("POST ").append(ep.target()).append(" HTTP/1.1\r\n");
        head.append("Host: ").append(ep.hostHeader()).append("\r\n");
        head.append("Content-Type: application/x-www-form-urlencoded\r\n");
        head.append("Accept: application/json\r\n");
        if (authHeader != null) {
            head.append("Authorization: ").append(authHeader).append("\r\n");
        }
        head.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
        head.append("Connection: close\r\n\r\n");
        byte[] h = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[h.length + bodyBytes.length];
        System.arraycopy(h, 0, out, 0, h.length);
        System.arraycopy(bodyBytes, 0, out, h.length, bodyBytes.length);
        return out;
    }

    private Token request(RequestSender sender, Map<String, String> params) {
        Endpoint ep = endpoint(config.tokenUrl());
        byte[] response;
        try {
            response = sender.send(ep.host(), ep.port(), ep.tls(), requestWire(params)).join();
        } catch (RuntimeException e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            throw new IllegalStateException("Token endpoint " + ep.hostHeader() + " not reachable: " + c.getMessage(), c);
        }
        int status = RawHttp.responseStatus(response);
        String text = RawHttp.toView(response, true).text();
        int sep = text.indexOf("\n\n");
        String body = sep < 0 ? "" : text.substring(sep + 2);
        JsonNode json;
        try {
            json = Json.parse(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Token endpoint answered HTTP " + status + " without a JSON body");
        }
        if (status != 200 || json.hasNonNull("error")) {
            String error = json.path("error").asText("");
            String desc = json.path("error_description").asText("");
            if (desc.length() > MAX_DESCRIPTION) {
                desc = desc.substring(0, MAX_DESCRIPTION) + "…";
            }
            throw new OAuth2Exception("Token endpoint refused (HTTP " + status + (error.isEmpty() ? "" : ", " + error)
                    + (desc.isEmpty() ? "" : ": " + desc) + ")", error);
        }
        String access = json.path("access_token").asText("");
        if (access.isEmpty()) {
            throw new IllegalStateException("Token endpoint answered HTTP 200 without an access_token");
        }
        long expiresIn = json.path("expires_in").asLong(0);
        long expiresAt = expiresIn > 0 ? System.currentTimeMillis() + Math.max(0, expiresIn * 1000 - EXPIRY_SKEW_MS) : 0;
        String newRefresh = json.hasNonNull("refresh_token") ? json.get("refresh_token").asText() : null;
        return new Token(access, json.path("token_type").asText("Bearer"), expiresAt,
                newRefresh == null || newRefresh.isEmpty() ? null : newRefresh, json.path("scope").asText(config.scope()));
    }

    // ---- helpers ----

    record Endpoint(String host, int port, boolean tls, String target, String hostHeader) {
    }

    static Endpoint endpoint(String url) {
        URI u;
        try {
            u = new URI(url);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Token URL is not a valid URL: " + url);
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https") || u.getHost() == null || u.getHost().isBlank()) {
            throw new IllegalArgumentException("Token URL must be http(s)://host/path: " + url);
        }
        boolean tls = scheme.equals("https");
        int port = u.getPort() == -1 ? (tls ? 443 : 80) : u.getPort();
        String host = u.getHost().startsWith("[") ? u.getHost().substring(1, u.getHost().length() - 1) : u.getHost();
        String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
        String target = u.getRawQuery() == null ? path : path + "?" + u.getRawQuery();
        String hostHeader = (host.contains(":") ? "[" + host + "]" : host) + (u.getPort() == -1 ? "" : ":" + port);
        return new Endpoint(host, port, tls, target, hostHeader);
    }

    private static String form(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    private static String capitalize(String type) {
        return type.equalsIgnoreCase("bearer") ? "Bearer" : type;
    }

    static String mask(String secret) {
        if (secret == null || secret.isEmpty()) {
            return "";
        }
        return secret.length() <= 8 ? "••••" : secret.substring(0, 4) + "…" + secret.substring(secret.length() - 2);
    }

    @Override
    public String toString() {
        return "OAuth2TokenAcquirer[" + config.name() + ", " + config.grant() + ", " + config.tokenUrl() + "]";
    }
}
