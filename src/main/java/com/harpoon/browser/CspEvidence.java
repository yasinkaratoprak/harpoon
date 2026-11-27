package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Entry;
import com.harpoon.core.DiagnosticsRedactor;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.core.Json;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Severity;
import io.netty.handler.codec.http.FullHttpResponse;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

/** Opt-in, top-document CSP violation evidence, correlated only with a recent matching History response. */
public final class CspEvidence implements AutoCloseable {
    private static final String BINDING = "__harpoonCspEvidence";
    private static final int MAX_EVENT = 24_000;
    private static final int MAX_POLICY = 8_000;
    private static final int MAX_PENDING = 16;
    private static final long MAX_AGE_MS = 5 * 60_000L;
    private final CdpClient client;
    private final String session;
    private final String origin;
    private final HistoryStore history;
    private final BiConsumer<Issue, Entry> sink;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicInteger pending = new AtomicInteger();
    private final Set<String> reported = ConcurrentHashMap.newKeySet();
    private volatile String scriptId;
    private CompletableFuture<Void> closing;
    private Runnable unsubscribe = () -> {};
    private final Set<Integer> topContexts = ConcurrentHashMap.newKeySet();
    private volatile String topFrame = "";

    public record Policy(boolean reportOnly, String text) { }
    public record Violation(String documentUri, String effectiveDirective, String violatedDirective,
                            String blockedUri, String disposition, String originalPolicy, String sourceFile,
                            int lineNumber) { }

    private CspEvidence(CdpClient client, String session, String origin, HistoryStore history,
                        BiConsumer<Issue, Entry> sink) {
        this.client = client;
        this.session = session;
        this.origin = origin(origin);
        this.history = history;
        this.sink = sink;
    }

    /** Installs a listener for future documents; the tester must reload the page. */
    public static CompletableFuture<CspEvidence> start(CdpClient client, String session, String origin,
                                                        HistoryStore history, BiConsumer<Issue, Entry> sink) {
        CspEvidence service = new CspEvidence(client, session, origin, history, sink);
        Runnable binding = client.subscribe("Runtime.bindingCalled", service::event);
        Runnable context = client.subscribe("Runtime.executionContextCreated", ev -> {
            JsonNode c = ev.params().path("context");
            JsonNode aux = c.path("auxData");
            if (session.equals(ev.sessionId()) && aux.path("isDefault").asBoolean(false)
                    && service.topFrame.equals(aux.path("frameId").asText())) service.topContexts.add(c.path("id").asInt());
        });
        Runnable destroyed = client.subscribe("Runtime.executionContextDestroyed", ev -> {
            if (session.equals(ev.sessionId())) service.topContexts.remove(ev.params().path("executionContextId").asInt());
        });
        Runnable cleared = client.subscribe("Runtime.executionContextsCleared", ev -> {
            if (session.equals(ev.sessionId())) service.topContexts.clear();
        });
        service.unsubscribe = () -> { binding.run(); context.run(); destroyed.run(); cleared.run(); };
        return client.sendToSession(session, "Page.getFrameTree", Map.of())
                .thenCompose(tree -> {
                    service.topFrame = tree.path("frameTree").path("frame").path("id").asText("");
                    if (service.topFrame.isEmpty()) throw new IllegalStateException("No top frame");
                    return client.sendToSession(session, "Runtime.addBinding", Map.of("name", BINDING));
                })
                .thenCompose(ignored -> client.sendToSession(session, "Page.addScriptToEvaluateOnNewDocument",
                        Map.of("source", hook(service.origin))))
                .thenApply(result -> {
                    service.scriptId = result.path("identifier").asText("");
                    if (service.scriptId.isBlank()) throw new IllegalStateException("No CSP script identifier");
                    return service;
                }).handle((value, error) -> error == null ? CompletableFuture.completedFuture(value)
                        : service.closeAsync().handle((unused, cleanupError) -> (Void) null)
                                .thenCompose(unused -> CompletableFuture.<CspEvidence>failedFuture(error)))
                .thenCompose(future -> future);
    }

    static String hook(String origin) {
        return """
                (() => {
                  if (window !== window.top || location.origin !== %s) return;
                  const old = window.__harpoonCspStop;
                  if (typeof old === 'function') old();
                  const limit = (v, n) => String(v ?? '').slice(0, n);
                  const listener = e => {
                    if (!e.isTrusted) return;
                    try { window.__harpoonCspEvidence(JSON.stringify({
                      documentUri: limit(e.documentURI, 2048), effectiveDirective: limit(e.effectiveDirective, 128),
                      violatedDirective: limit(e.violatedDirective, 512), blockedUri: limit(e.blockedURI, 2048),
                      disposition: limit(e.disposition, 32), originalPolicy: limit(e.originalPolicy, 8000),
                      sourceFile: limit(e.sourceFile, 2048), lineNumber: e.lineNumber || 0
                    })); } catch (_) { }
                  };
                  document.addEventListener('securitypolicyviolation', listener);
                  window.__harpoonCspStop = () => document.removeEventListener('securitypolicyviolation', listener);
                })();
                """.formatted(Json.write(origin));
    }

    private void event(CdpEvent event) {
        if (closed.get() || !session.equals(event.sessionId()) || !BINDING.equals(event.params().path("name").asText())
                || !topContexts.contains(event.params().path("executionContextId").asInt(-1))) return;
        String payload = event.params().path("payload").asText("");
        if (payload.length() > MAX_EVENT) return;
        if (pending.incrementAndGet() > MAX_PENDING) {
            pending.decrementAndGet();
            return;
        }
        Violation v;
        try {
            JsonNode n = Json.parse(payload);
            v = new Violation(text(n, "documentUri", 2048), text(n, "effectiveDirective", 128),
                    text(n, "violatedDirective", 512), text(n, "blockedUri", 2048), text(n, "disposition", 32),
                    text(n, "originalPolicy", MAX_POLICY), text(n, "sourceFile", 2048), n.path("lineNumber").asInt(0));
            if (!origin.equals(origin(v.documentUri()))) throw new IllegalArgumentException();
        } catch (RuntimeException ex) {
            pending.decrementAndGet();
            return;
        }
        URI doc = URI.create(v.documentUri());
        history.pageNewest(Long.MAX_VALUE, 500, new HistoryStore.Filter(doc.getHost()), false)
                .thenCompose(rows -> rows.stream().filter(e -> matches(e, v.documentUri()))
                        .findFirst().map(e -> history.getPreview(e.id())).orElseGet(() -> CompletableFuture.completedFuture(null)))
                .thenAccept(entry -> {
                    if (closed.get() || entry == null || System.currentTimeMillis() - entry.timeMillis() > MAX_AGE_MS) return;
                    correlate(entry, v).ifPresent(issue -> {
                        String key = entry.id() + "|" + v.effectiveDirective() + "|" + v.disposition() + "|" + v.blockedUri();
                        if (reported.size() < 1000 && reported.add(key) && !closed.get()) sink.accept(issue, entry);
                    });
                }).whenComplete((unused, error) -> pending.decrementAndGet());
    }

    private static String text(JsonNode n, String key, int max) {
        String value = n.path(key).asText("");
        return value.length() > max ? value.substring(0, max) : value;
    }

    static boolean matches(Entry e, String url) {
        try {
            URI a = URI.create(e.url());
            URI b = URI.create(url);
            return "GET".equalsIgnoreCase(e.method()) && e.status() >= 200 && e.status() < 300
                    && origin(a.toString()).equals(origin(b.toString()))
                    && java.util.Objects.equals(path(a), path(b))
                    && java.util.Objects.equals(a.getRawQuery(), b.getRawQuery());
        } catch (IllegalArgumentException ex) { return false; }
    }

    private static String path(URI uri) {
        String path = uri.getRawPath();
        return path == null || path.isEmpty() ? "/" : path;
    }

    static String origin(String value) {
        URI u = URI.create(value);
        if (u.getHost() == null || u.getUserInfo() != null || !("http".equalsIgnoreCase(u.getScheme()) || "https".equalsIgnoreCase(u.getScheme())))
            throw new IllegalArgumentException("An HTTP(S) origin is required");
        String scheme = u.getScheme().toLowerCase(Locale.ROOT);
        int port = u.getPort() < 0 ? (scheme.equals("https") ? 443 : 80) : u.getPort();
        String host = u.getHost().toLowerCase(Locale.ROOT);
        return scheme + "://" + (host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host)
                + (port == (scheme.equals("https") ? 443 : 80) ? "" : ":" + port);
    }

    /** Read all enforced and report-only headers without conflating multiple independent policies. */
    public static List<Policy> policies(Entry entry) {
        if (entry == null) return List.of();
        byte[] bytes = entry.response();
        if (bytes == null) return List.of();
        int headerEnd = -1;
        for (int i = 0; i + 3 < bytes.length && i < 64 * 1024; i++) {
            if (bytes[i] == '\r' && bytes[i + 1] == '\n' && bytes[i + 2] == '\r' && bytes[i + 3] == '\n') {
                headerEnd = i + 4;
                break;
            }
        }
        if (headerEnd < 0) return List.of();
        FullHttpResponse response = null;
        try {
            response = RawHttp.parseResponse(java.util.Arrays.copyOf(bytes, headerEnd));
            List<Policy> policies = new ArrayList<>();
            for (String v : response.headers().getAll("Content-Security-Policy")) policies.add(new Policy(false, clip(v, MAX_POLICY)));
            for (String v : response.headers().getAll("Content-Security-Policy-Report-Only")) policies.add(new Policy(true, clip(v, MAX_POLICY)));
            return List.copyOf(policies);
        } catch (RuntimeException ex) { return List.of(); }
        finally { if (response != null) response.release(); }
    }

    /** Reports a TT violation or a directive mismatch; ordinary blocked violations are expected, not findings. */
    public static Optional<Issue> correlate(Entry entry, Violation v) {
        if (entry == null || v == null || !matches(entry, v.documentUri())) return Optional.empty();
        boolean reportOnly = "report".equalsIgnoreCase(v.disposition());
        if (!reportOnly && !"enforce".equalsIgnoreCase(v.disposition())) return Optional.empty();
        List<Policy> candidates = policies(entry).stream().filter(p -> p.reportOnly() == reportOnly).toList();
        if (candidates.isEmpty()) return Optional.empty();
        String directive = v.effectiveDirective().toLowerCase(Locale.ROOT).strip();
        if (!Set.of("trusted-types", "require-trusted-types-for", "script-src", "script-src-elem", "script-src-attr",
                "style-src", "style-src-elem", "style-src-attr", "worker-src", "frame-src", "child-src", "connect-src",
                "font-src", "img-src", "manifest-src", "media-src", "object-src", "prefetch-src", "base-uri",
                "form-action", "frame-ancestors", "sandbox").contains(directive)) return Optional.empty();
        boolean trusted = directive.equals("trusted-types") || directive.equals("require-trusted-types-for");
        boolean declaresTrusted = candidates.stream().anyMatch(p -> directives(p.text()).contains(directive));
        boolean covered = candidates.stream().anyMatch(p -> covers(directives(p.text()), directive));
        if (!(trusted && declaresTrusted) && covered) return Optional.empty();
        String policyText = String.join("\n", candidates.stream().map(Policy::text).toList());
        String detail = "Observed CSP violation in the attached top document. Browser events are page-observed evidence; "
                + "verify the navigation and policy manually.\nRecorded " + (reportOnly ? "report-only" : "enforced")
                + " policy:\n" + policyText + "\nViolation: directive=" + clip(v.effectiveDirective(), 128)
                + "; disposition=" + clip(v.disposition(), 32) + "; blocked=" + redactUrl(v.blockedUri())
                + "; browser policy=" + clip(v.originalPolicy(), MAX_POLICY)
                + "; source=" + redactUrl(v.sourceFile()) + ":" + Math.max(0, v.lineNumber());
        return Optional.of(new Issue(Severity.INFO, trusted && declaresTrusted ? "Trusted Types policy violation observed"
                : "CSP violation differs from recorded policy", DiagnosticsRedactor.redact(detail), entry.host(), entry.path()));
    }

    private static Set<String> directives(String policy) {
        Set<String> result = new HashSet<>();
        for (String part : policy.split(";")) {
            String[] words = part.strip().split("\\s+", 2);
            if (!words[0].isEmpty()) result.add(words[0].toLowerCase(Locale.ROOT));
        }
        return result;
    }

    private static boolean covers(Set<String> directives, String effective) {
        if (directives.contains(effective)) return true;
        String parent = switch (effective) {
            case "script-src-elem", "script-src-attr" -> "script-src";
            case "style-src-elem", "style-src-attr" -> "style-src";
            case "worker-src" -> "child-src";
            case "frame-src" -> "child-src";
            default -> "";
        };
        if (!parent.isEmpty() && directives.contains(parent)) return true;
        if (effective.equals("worker-src") && directives.contains("script-src")) return true;
        return Set.of("script-src", "script-src-elem", "script-src-attr", "style-src", "style-src-elem", "style-src-attr",
                "worker-src", "frame-src", "child-src", "connect-src", "font-src", "img-src", "manifest-src",
                "media-src", "object-src", "prefetch-src").contains(effective) && directives.contains("default-src");
    }

    private static String redactUrl(String text) {
        try {
            URI u = URI.create(text);
            if (u.getScheme() != null && u.getHost() != null) return origin(text) + (u.getRawPath() == null ? "" : u.getRawPath());
        } catch (IllegalArgumentException ignored) { }
        return clip(text, 256).replaceAll("[\\r\\n]", " ");
    }

    private static String clip(String s, int max) { return s == null ? "" : s.length() <= max ? s : s.substring(0, max) + "…"; }

    public synchronized CompletableFuture<Void> closeAsync() {
        if (closing != null) return closing;
        closed.set(true);
        unsubscribe.run();
        CompletableFuture<?> removeScript = scriptId == null || scriptId.isEmpty() ? CompletableFuture.completedFuture(null)
                : client.sendToSession(session, "Page.removeScriptToEvaluateOnNewDocument", Map.of("identifier", scriptId));
        String stop = "if (window === window.top && location.origin === " + Json.write(origin)
                + " && typeof window.__harpoonCspStop === 'function') window.__harpoonCspStop()";
        CompletableFuture<?> removeListener = client.sendToSession(session, "Runtime.evaluate", Map.of("expression", stop));
        CompletableFuture<?> removeBinding = client.sendToSession(session, "Runtime.removeBinding", Map.of("name", BINDING));
        closing = CompletableFuture.allOf(removeScript, removeListener, removeBinding);
        return closing;
    }

    @Override public void close() { closeAsync(); }
}
