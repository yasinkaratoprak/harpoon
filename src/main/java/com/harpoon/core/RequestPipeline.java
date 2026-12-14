package com.harpoon.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * The one message pipeline the proxy and the manual tools share. Stages run in a fixed order and each is switched
 * by {@link Options}:
 * <ol>
 *   <li>scope pre-check: a request the {@link ScopeGuard} is going to block skips the next three stages, so
 *       neither a rule nor an extension ever handles traffic that will not be sent. The decision itself (block,
 *       audit, one-shot override) is still made in one place, by {@link Upstream#send} at the end; {@link #send}
 *       tags the request with its {@link Source} and flow id so the guard and the audit trail know which tool sent
 *       it and which flow it was</li>
 *   <li>Rewrite Rules ({@link RewriteRules})</li>
 *   <li>extension hooks ({@link ExtensionManager}, asynchronous, fail-open)</li>
 *   <li>stale Content-Length refresh ({@link RawHttp#refreshStaleContentLength}, only fixes a length that
 *       matched the original body; a deliberately wrong one is left alone)</li>
 *   <li>sending through the session-aware sender (session rules) or the plain upstream</li>
 * </ol>
 * The proxy additionally holds the prepared request in Intercept between preparing and sending, which is why
 * {@link #prepareRequest} and {@link #prepareResponse} are separate from {@link #send}.
 *
 * <p>Defaults per {@link Source}: {@link Source#PROXY} is the proxy's behaviour, every stage on. The manual tools
 * default to what they always did: session rules on, Rewrite Rules, extensions and the length refresh off,
 * so a Requester request with a deliberately wrong Content-Length still goes out byte for byte.
 */
public final class RequestPipeline {

    public enum Source { PROXY, REQUESTER, FUZZER, TOKEN_ANALYZER }

    public record Options(boolean applyRewrite, boolean applyExtensions, boolean applySession, boolean refreshContentLength) {
        public static Options defaults(Source source) {
            return source == Source.PROXY ? new Options(true, true, true, true) : new Options(false, false, true, false);
        }

        public Options withRewrite(boolean on) {
            return new Options(on, applyExtensions, applySession, refreshContentLength);
        }

        public Options withExtensions(boolean on) {
            return new Options(applyRewrite, on, applySession, refreshContentLength);
        }

        public Options withSession(boolean on) {
            return new Options(applyRewrite, applyExtensions, on, refreshContentLength);
        }

        public Options withRefreshContentLength(boolean on) {
            return new Options(applyRewrite, applyExtensions, applySession, on);
        }
    }

    /** Where a request goes. */
    public record Destination(String host, int port, boolean tls) {
    }

    /**
     * Optional re-routing step for tool traffic. Map Remote itself is applied by {@code ProxyServer} to proxied
     * traffic only; nothing in the application installs an override, so Requester, Fuzzer and scanner requests go to
     * the destination the caller chose. Rewriting a Host header therefore never re-routes a request.
     */
    @FunctionalInterface
    public interface DestinationOverride {
        Destination apply(Destination chosen, byte[] preparedRequest);

        DestinationOverride NONE = (chosen, wire) -> chosen;
    }

    /** A message after the pipeline, and a human-readable list of the stages that ran ("changed" when they did). */
    public record Prepared(byte[] wire, Destination destination, List<String> applied) {
        public String summary() {
            return applied.isEmpty() ? "Sent as typed" : "Applied: " + String.join(", ", applied);
        }
    }

    /** A sent request: what went out (after the pipeline), what came back (after the response stages). */
    public record Exchange(byte[] request, byte[] response, Destination destination, List<String> applied) {
        public String summary() {
            return applied.isEmpty() ? "Sent as typed (no pipeline stage applied)" : "Applied: " + String.join(", ", applied);
        }
    }

    private final RewriteRules rewrite;
    private final ExtensionManager extensions;
    private final RequestSender sessionAware;
    private final RequestSender plain;
    private volatile DestinationOverride destinationOverride = DestinationOverride.NONE;
    private volatile ScopeGuard scopeGuard;
    /**
     * One id sequence for the proxy and the manual tools, so an extension can pair any request with its response.
     * It starts at the process start time (microsecond scale) instead of 0: the audit trail stores flow ids to match
     * a row to its History entry, and an id must not come back in a later session of the same project.
     */
    private static final java.util.concurrent.atomic.AtomicLong FLOW_IDS =
            new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis() * 1000L);

    /** A fresh correlation id ({@code ExtensionContext.Flow#correlationId}); never 0, never reused across runs. */
    public static long nextFlowId() {
        return FLOW_IDS.incrementAndGet();
    }

    /** The guard used for the scope pre-check; without one every request runs all its stages. */
    public void setScopeGuard(ScopeGuard guard) {
        this.scopeGuard = guard;
    }

    /**
     * True when the guard is going to block this request (and no one-shot override is pending): the caller then
     * prepares it with {@link #withoutStages}, so rules and extensions do not handle traffic that is never sent.
     * Nothing is audited or counted here; that happens when the send is refused.
     */
    public boolean willBeBlocked(Source source, String host, int port, ScopeGuard.Carried context) {
        ScopeGuard guard = scopeGuard;
        return guard != null && (context == null || !context.hasOverride())
                && !guard.peek(guardSource(source), host, port).allowed();
    }

    /** The same options with Rewrite Rules, extensions and the length refresh off. */
    public static Options withoutStages(Options o) {
        return new Options(false, false, o.applySession(), false);
    }

    /**
     * @param sessionAware the session-rule sender (usually {@link SessionAwareSender}); {@code null} allowed when
     *                     only {@link #prepareRequest}/{@link #prepareResponse} are used
     * @param plain        the upstream without session handling; may be the same object
     */
    public RequestPipeline(RewriteRules rewrite, ExtensionManager extensions, RequestSender sessionAware, RequestSender plain) {
        this.rewrite = rewrite;
        this.extensions = extensions;
        this.sessionAware = sessionAware;
        this.plain = plain;
    }

    public void setDestinationOverride(DestinationOverride override) {
        this.destinationOverride = override == null ? DestinationOverride.NONE : override;
    }

    /** Request stages (rewrite, extensions, length refresh). Never fails: a broken stage leaves its input. */
    public CompletableFuture<Prepared> prepareRequest(Options o, ExtensionContext.Flow flow, Destination d, byte[] raw) {
        List<String> applied = new ArrayList<>();
        byte[] rewritten = raw;
        if (o.applyRewrite() && rewrite != null) {
            rewritten = rewrite.applyRequest(raw);
            applied.add("Rewrite Rules" + changed(raw, rewritten));
        }
        byte[] afterRewrite = rewritten;
        CompletableFuture<ExtensionManager.Applied> ext = o.applyExtensions() && extensions != null
                ? extensions.applyRequestReporting(flow, afterRewrite).exceptionally(err -> new ExtensionManager.Applied(afterRewrite, 1))
                : CompletableFuture.completedFuture(new ExtensionManager.Applied(afterRewrite, 0));
        return ext.thenApply(result -> {
            byte[] extended = result.wire();
            if (o.applyExtensions() && extensions != null) {
                // a hook that failed or timed out is skipped (fail-open): say so instead of a bare "no change"
                String label = "extensions" + changed(afterRewrite, extended);
                applied.add(result.skippedHooks() == 0 ? label : label.substring(0, label.length() - 1) + ", "
                        + result.skippedHooks() + (result.skippedHooks() == 1 ? " hook" : " hooks") + " failed or timed out)");
            }
            byte[] wire = extended;
            if (o.refreshContentLength()) {
                wire = RawHttp.refreshStaleContentLength(raw, extended);
                if (wire != extended && !Arrays.equals(wire, extended)) {
                    applied.add("Content-Length refreshed");
                }
            }
            if (o.applySession() && sessionAware != null) {
                applied.add("session rules");
            }
            Destination dest = d == null ? null : destinationOverride.apply(d, wire);
            return new Prepared(wire, dest, List.copyOf(applied));
        });
    }

    /** Response stages (rewrite, extensions, length refresh), in the same order as for requests. */
    public CompletableFuture<byte[]> prepareResponse(Options o, ExtensionContext.Flow flow, byte[] res) {
        byte[] rewritten = o.applyRewrite() && rewrite != null ? rewrite.applyResponse(res) : res;
        CompletableFuture<byte[]> ext = o.applyExtensions() && extensions != null
                ? extensions.applyResponseAsync(flow, rewritten).exceptionally(err -> rewritten)
                : CompletableFuture.completedFuture(rewritten);
        return ext.thenApply(extended -> o.refreshContentLength() ? RawHttp.refreshStaleContentLength(res, extended) : extended);
    }

    /** The sender the options ask for. */
    public RequestSender sender(Options o) {
        return o.applySession() && sessionAware != null ? sessionAware : plain;
    }

    /** Prepare, send and post-process in one go (the manual tools). */
    public CompletableFuture<Exchange> send(Source source, Options o, String host, int port, boolean tls, byte[] raw, long correlationId) {
        String[] first = RawHttp.firstLine(raw).split(" ", 3);
        String path = first.length > 1 ? first[1] : "";
        long id = correlationId == 0 ? nextFlowId() : correlationId;   // 0 = "give me one": request and response share it
        ExtensionContext.Flow reqFlow = new ExtensionContext.Flow(ExtensionContext.Direction.REQUEST, host, port, tls, path, id);
        ExtensionContext.Flow resFlow = new ExtensionContext.Flow(ExtensionContext.Direction.RESPONSE, host, port, tls, path, id);
        // Eklentiler asenkron koşabilir: gönderim başka bir iş parçacığında olur, kapsam bağlamı (bir kerelik
        // override dahil) burada yakalanıp orada yeniden kurulur.
        ScopeGuard.Carried context = ScopeGuard.carry();
        Options stages = willBeBlocked(source, host, port, context) ? withoutStages(o) : o;
        return prepareRequest(stages, reqFlow, new Destination(host, port, tls), raw).thenCompose(prepared -> {
            Destination d = prepared.destination();
            return context.run(guardSource(source), id, () -> sender(stages).send(d.host(), d.port(), d.tls(), prepared.wire()))
                    .thenCompose(res -> prepareResponse(stages, resFlow, res))
                    .thenApply(res -> new Exchange(prepared.wire(), res, d, prepared.applied()));
        });
    }

    /**
     * A {@link RequestSender} view for engines that only know that interface (Fuzzer): every request goes through
     * the pipeline with these options.
     */
    public RequestSender asSender(Source source, Options o) {
        return (host, port, tls, wire) -> send(source, o, host, port, tls, wire, 0).thenApply(Exchange::response);
    }

    static ScopeGuard.Source guardSource(Source s) {
        return s == null ? ScopeGuard.Source.OTHER : ScopeGuard.Source.valueOf(s.name());
    }

    private static String changed(byte[] before, byte[] after) {
        return before == after || Arrays.equals(before, after) ? " (no change)" : " (changed)";
    }
}
