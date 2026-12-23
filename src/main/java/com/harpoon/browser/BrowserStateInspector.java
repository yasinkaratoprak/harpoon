package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.archive.ArchiveCrypto;
import com.harpoon.core.CookieJar;
import com.harpoon.core.Json;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Cookies and local/session storage of one attached tab, through the shared {@link CdpClient}: read, edit, and
 * capture/reapply as an encrypted snapshot.
 *
 * <p>Safety rules: every storage edit runs a fixed JavaScript function whose arguments are ASCII-only JSON string
 * literals (never page or user text spliced into code), and the function first checks that the tab is still on the
 * origin the tester saw; otherwise it throws and nothing changes. Cookie edits re-check the origin too and only
 * accept a domain the current page could set itself. Storage is same-origin only, like the browser's own model.
 */
public final class BrowserStateInspector {
    public static final String SNAPSHOT_FORMAT = "harpoon-browser-state";
    public static final String SNAPSHOT_EXTENSION = ".hstate";
    static final int MAX_ITEMS = 5000;

    public enum Area {
        LOCAL("localStorage"), SESSION("sessionStorage");
        final String js;
        Area(String js) { this.js = js; }
    }

    /** A browser cookie as CDP reports it; {@code expires} is seconds since the epoch, -1 for a session cookie. */
    public record Cookie(String name, String value, String domain, String path, double expires, boolean secure,
                         boolean httpOnly, String sameSite) {
        public Cookie {
            name = name == null ? "" : name;
            value = value == null ? "" : value;
            domain = domain == null ? "" : domain;
            path = path == null || path.isEmpty() ? "/" : path;
            sameSite = sameSite == null ? "" : sameSite;
        }
        public boolean session() { return expires < 0; }
    }

    public record Item(String key, String value) { }

    /** What the tab holds right now; {@code storageError} explains a page where storage is not accessible. */
    public record State(String origin, String url, List<Cookie> cookies, List<Item> local, List<Item> session,
                        String storageError, Instant readAt) {
        public State { cookies = List.copyOf(cookies); local = List.copyOf(local); session = List.copyOf(session); }
    }

    private final CdpClient client;
    private final String sessionId;
    private final Duration timeout;

    public BrowserStateInspector(CdpClient client, String sessionId) {
        this(client, sessionId, CdpClient.DEFAULT_TIMEOUT);
    }

    public BrowserStateInspector(CdpClient client, String sessionId, Duration timeout) {
        this.client = client;
        this.sessionId = sessionId;
        this.timeout = timeout;
    }

    // ---- reading ----

    /** Reads through key()/getItem(): Object.entries leaves out items named like a member of Storage ("key", "length"). */
    static final String READ = "(function(){var r={origin:location.origin,href:location.href};"
            + "function all(s){var out=[];for(var i=0;i<s.length&&i<" + MAX_ITEMS + ";i++){var k=s.key(i);out.push([k,s.getItem(k)]);}return out;}"
            + "try{r.local=all(localStorage);r.session=all(sessionStorage);}"
            + "catch(e){r.error=String(e&&e.name||e);}return JSON.stringify(r);})()";

    public CompletableFuture<State> read() {
        return evaluate(READ).thenCompose(value -> {
            JsonNode page = Json.parse(value.asText());
            String origin = page.path("origin").asText(), href = page.path("href").asText();
            List<Item> local = items(page.path("local")), session = items(page.path("session"));
            String error = page.hasNonNull("error") ? "Storage is not accessible on this page (" + page.get("error").asText() + ")" : null;
            Map<String, Object> params = Map.of("urls", List.of(href));
            return client.send(sessionId, "Network.getCookies", params, timeout).thenApply(result -> {
                List<Cookie> cookies = new ArrayList<>();
                for (JsonNode c : result.path("cookies")) {
                    cookies.add(new Cookie(c.path("name").asText(), c.path("value").asText(), c.path("domain").asText(),
                            c.path("path").asText("/"), c.path("expires").asDouble(-1), c.path("secure").asBoolean(),
                            c.path("httpOnly").asBoolean(), c.path("sameSite").asText("")));
                }
                return new State(origin, href, cookies, local, session, error, Instant.now());
            });
        });
    }

    private static List<Item> items(JsonNode entries) {
        List<Item> out = new ArrayList<>();
        for (JsonNode e : entries) if (e.isArray() && e.size() == 2) out.add(new Item(e.get(0).asText(), e.get(1).asText()));
        return out;
    }

    // ---- storage edits ----

    public CompletableFuture<Void> setItem(String expectedOrigin, Area area, String key, String value) {
        return run(guarded("o", area.js + ".setItem(k,v);", "o,k,v", expectedOrigin, key, value));
    }

    public CompletableFuture<Void> removeItem(String expectedOrigin, Area area, String key) {
        return run(guarded("o", area.js + ".removeItem(k);", "o,k", expectedOrigin, key));
    }

    public CompletableFuture<Void> clear(String expectedOrigin, Area area) {
        return run(guarded("o", area.js + ".clear();", "o", expectedOrigin));
    }

    /**
     * {@code (function(o,k,v){if(location.origin!==o)throw …;BODY;return true;})("…","…","…")}: the code is a
     * constant, only the argument literals vary, and each literal comes from {@link #jsString}.
     */
    static String guarded(String originParam, String body, String params, String... args) {
        StringBuilder call = new StringBuilder("(function(").append(params).append("){")
                .append("if(location.origin!==").append(originParam)
                .append(")throw new Error('Harpoon: this tab is now on '+location.origin+', not '+").append(originParam).append(");")
                .append(body).append("return true;})(");
        for (int i = 0; i < args.length; i++) call.append(i == 0 ? "" : ",").append(jsString(args[i]));
        return call.append(")").toString();
    }

    /**
     * A JavaScript string literal for any Java string: JSON encoding with every character outside printable ASCII
     * (and {@code "}, {@code \}, {@code <}, {@code >}, {@code &}, {@code '}) as {@code \\uXXXX}, so line terminators
     * such as U+2028 or a {@code </script>} can never end the literal or the statement.
     */
    public static String jsString(String s) {
        StringBuilder out = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' && c != '\'') out.append(c);
            else out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
        }
        return out.append('"').toString();
    }

    // ---- cookies ----

    /** Adds or replaces a cookie. The domain must be the current page's host or a parent domain of it. */
    public CompletableFuture<Void> setCookie(String expectedOrigin, Cookie c) {
        return checkOrigin(expectedOrigin).thenCompose(host -> {
            String domain = c.domain().startsWith(".") ? c.domain().substring(1) : c.domain();
            if (!domain.isEmpty() && !CookieJar.domainMatches(host, domain.toLowerCase(Locale.ROOT)))
                throw new IllegalArgumentException("Cookie domain " + c.domain() + " does not belong to " + expectedOrigin);
            if (c.name().isEmpty() || c.name().contains(";") || c.name().contains("=") || c.value().contains(";"))
                throw new IllegalArgumentException("A cookie name is required; neither name nor value may contain ';' (and the name no '=')");
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("name", c.name());
            p.put("value", c.value());
            if (domain.isEmpty()) p.put("url", expectedOrigin + c.path()); else p.put("domain", c.domain());
            p.put("path", c.path());
            p.put("secure", c.secure());
            p.put("httpOnly", c.httpOnly());
            if (!c.sameSite().isEmpty()) p.put("sameSite", c.sameSite());
            if (!c.session()) p.put("expires", c.expires());
            return client.send(sessionId, "Network.setCookie", p, timeout).thenAccept(result -> {
                if (result.has("success") && !result.path("success").asBoolean())
                    throw new IllegalStateException("The browser refused the cookie (check Secure, SameSite and domain)");
            });
        });
    }

    public CompletableFuture<Void> deleteCookie(String expectedOrigin, Cookie c) {
        return checkOrigin(expectedOrigin).thenCompose(host -> client.send(sessionId, "Network.deleteCookies",
                Map.of("name", c.name(), "domain", c.domain(), "path", c.path()), timeout).thenAccept(r -> { }));
    }

    /** The current page host, failing when the tab is no longer on {@code expectedOrigin}. */
    private CompletableFuture<String> checkOrigin(String expectedOrigin) {
        return evaluate("location.origin").thenApply(v -> {
            if (!v.asText().equals(expectedOrigin))
                throw new IllegalStateException("This tab is now on " + v.asText() + ", not " + expectedOrigin + ": refresh first");
            String host = URI.create(expectedOrigin).getHost();
            if (host == null) throw new IllegalStateException("No cookies for origin " + expectedOrigin);
            return host.toLowerCase(Locale.ROOT);
        });
    }

    // ---- snapshots ----

    /** An authenticated state captured once, to reapply later into a fresh tab on the same origin. */
    public record Snapshot(String origin, String url, Instant capturedAt, List<Cookie> cookies, List<Item> local, List<Item> session) {
        public Snapshot { cookies = List.copyOf(cookies); local = List.copyOf(local); session = List.copyOf(session); }
        public static Snapshot of(State s) { return new Snapshot(s.origin(), s.url(), s.readAt(), s.cookies(), s.local(), s.session()); }
    }

    /** Encrypted with the password (AES-256-GCM, PBKDF2; the project-archive envelope). */
    public static byte[] seal(Snapshot s, char[] password) throws IOException {
        if (password == null || password.length < 8) throw new IOException("Use a password of at least 8 characters");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("format", SNAPSHOT_FORMAT);
        m.put("version", 1);
        m.put("warning", "Contains session secrets (cookies and storage) of " + s.origin());
        m.put("origin", s.origin());
        m.put("url", s.url());
        m.put("capturedAt", s.capturedAt().toString());
        m.put("cookies", s.cookies());
        m.put("localStorage", s.local());
        m.put("sessionStorage", s.session());
        byte[] plain = Json.write(m).getBytes(StandardCharsets.UTF_8);
        try {
            return ArchiveCrypto.seal(plain, password);
        } finally {
            java.util.Arrays.fill(plain, (byte) 0);
        }
    }

    public static Snapshot open(byte[] sealed, char[] password) throws IOException {
        byte[] plain = ArchiveCrypto.open(sealed, password);
        try {
            JsonNode m = Json.parse(plain);
            if (!SNAPSHOT_FORMAT.equals(m.path("format").asText()) || m.path("version").asInt() != 1)
                throw new IOException("Not a Harpoon browser state snapshot");
            List<Cookie> cookies = new ArrayList<>();
            for (JsonNode c : m.path("cookies")) {
                cookies.add(new Cookie(c.path("name").asText(), c.path("value").asText(), c.path("domain").asText(), c.path("path").asText("/"),
                        c.path("expires").asDouble(-1), c.path("secure").asBoolean(), c.path("httpOnly").asBoolean(), c.path("sameSite").asText("")));
            }
            return new Snapshot(m.path("origin").asText(), m.path("url").asText(), Instant.parse(m.path("capturedAt").asText()),
                    cookies, entries(m.path("localStorage")), entries(m.path("sessionStorage")));
        } catch (IllegalArgumentException | java.time.DateTimeException e) {
            throw new IOException("Damaged browser state snapshot");
        } finally {
            java.util.Arrays.fill(plain, (byte) 0);
        }
    }

    private static List<Item> entries(JsonNode array) {
        List<Item> out = new ArrayList<>();
        for (JsonNode i : array) out.add(new Item(i.path("key").asText(), i.path("value").asText()));
        return out;
    }

    /**
     * Reapplies a snapshot into this tab, which must already show the snapshot's origin (open it, attach, then
     * import): cookies through Network.setCookie, storage items through the guarded setter.
     */
    public CompletableFuture<Integer> apply(Snapshot s, String currentOrigin) {
        if (!s.origin().equals(currentOrigin)) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "This snapshot is for " + s.origin() + ". Open that origin in this tab, refresh, then import."));
        }
        CompletableFuture<Integer> chain = CompletableFuture.completedFuture(0);
        for (Cookie c : s.cookies()) chain = chain.thenCompose(n -> setCookie(currentOrigin, c).thenApply(v -> n + 1));
        for (Item i : s.local()) chain = chain.thenCompose(n -> setItem(currentOrigin, Area.LOCAL, i.key(), i.value()).thenApply(v -> n + 1));
        for (Item i : s.session()) chain = chain.thenCompose(n -> setItem(currentOrigin, Area.SESSION, i.key(), i.value()).thenApply(v -> n + 1));
        return chain;
    }

    // ---- CDP plumbing ----

    private CompletableFuture<JsonNode> evaluate(String expression) {
        Map<String, Object> params = Map.of("expression", expression, "returnByValue", true, "awaitPromise", false);
        return client.send(sessionId, "Runtime.evaluate", params, timeout).thenApply(result -> {
            if (result.has("exceptionDetails")) {
                JsonNode d = result.get("exceptionDetails");
                String text = d.path("exception").path("description").asText(d.path("text").asText("script error"));
                throw new CompletionException(new IllegalStateException(text.lines().findFirst().orElse(text)));
            }
            return result.path("result").path("value");
        });
    }

    private CompletableFuture<Void> run(String expression) {
        return evaluate(expression).thenAccept(v -> { });
    }
}
