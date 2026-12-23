package com.harpoon.core;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * The one scope decision point for outbound target traffic. {@link Upstream#send} and {@link WebSocketTunnel} ask
 * it before they open a connection, so every tool that sends through them (Requester, Fuzzer, Token Analyzer, the
 * scanner, the crawler, access checks, macros, and anything written later) is covered without its own gate.
 *
 * <p>Who is sending travels with the call: a sender made by {@link #tag(Source, RequestSender)} sets the
 * {@link Source} for the synchronous part of {@code send}, which is where {@code Upstream} checks. Untagged
 * traffic counts as {@link Source#OTHER}, which is tool traffic, so a new feature that forgets to tag is still
 * guarded rather than let through.
 *
 * <p>Modes (per project, {@value #FILE_NAME}):
 * <ul>
 *   <li>{@link Mode#OFF}: today's behaviour, nothing is checked or audited (the default).</li>
 *   <li>{@link Mode#WARN}: out-of-scope traffic goes out and is audited.</li>
 *   <li>{@link Mode#BLOCK}: out-of-scope tool traffic is refused and audited. Browser traffic through the proxy is
 *       only blocked when "block out-of-scope proxy traffic" is also on; otherwise it is audited as WARN.</li>
 * </ul>
 * A one-shot override ({@link #withOverride}) lets exactly one blocked request through; its mandatory reason is
 * audited. Audit rows go to {@link AuditLog}; proxy rows are coalesced per host (one per
 * {@value #PROXY_AUDIT_WINDOW_MS} ms) so browsing does not flood the log, the counters still count every request.
 *
 * <p>What a decision belongs to travels with the call as well, so a row can be traced back: a tool request that
 * started from a History entry carries that entry's id ({@link #withEntry}), and a request that runs through the
 * pipeline carries its flow id ({@link #withFlow}). A proxied request has no History id yet when it is decided
 * (the entry is stored after the response), and the trail is append-only, so its row keeps the flow id and
 * {@link #linkFlow} later records which entry that flow became.
 *
 * <p>Checks never block: the decision is in memory and the audit write is queued.
 */
public final class ScopeGuard {

    private static final System.Logger LOG = System.getLogger(ScopeGuard.class.getName());

    public enum Source { PROXY, REQUESTER, FUZZER, TOKEN_ANALYZER, SCANNER, CRAWLER, ACCESS_CHECK, MACRO, OTHER }

    public enum Mode { OFF, WARN, BLOCK }

    public enum Verdict { ALLOW, WARN, BLOCK, OVERRIDE }

    public record Decision(Verdict verdict, Source source, String host, int port, Mode mode, boolean inScope,
                           String overrideReason) {
        public boolean allowed() {
            return verdict != Verdict.BLOCK;
        }

        public String message() {
            return switch (verdict) {
                case BLOCK -> "Blocked: host is out of scope (" + host + ":" + port + ", " + label(source) + "). "
                        + "Add it to Scope, switch the scope guard to Warn, or override once.";
                case WARN -> "Out of scope (" + host + ":" + port + "), sent and audited";
                case OVERRIDE -> "Out of scope, sent once by override: " + overrideReason;
                case ALLOW -> "Allowed";
            };
        }
    }

    /** What a blocked send fails with; tools show {@link #getMessage()} as is. */
    public static final class BlockedException extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private final transient Decision decision;

        public BlockedException(Decision decision) {
            super(decision.message());
            this.decision = decision;
        }

        public Decision decision() {
            return decision;
        }
    }

    public static final String FILE_NAME = "scopeguard.properties";
    static final long PROXY_AUDIT_WINDOW_MS = 60_000;
    /** Hosts remembered for the proxy audit coalescing before expired entries are dropped. */
    static final int MAX_PROXY_AUDIT_KEYS = 4096;
    public static final int MAX_REASON_LENGTH = 500;

    /** Proxy flows remembered between their audit row and their History entry before the oldest are dropped. */
    static final int MAX_PENDING_FLOWS = 4096;

    /** {@code entryId} / {@code flowId}: 0 when the call has none. */
    private record Context(Source source, AtomicReference<String> override, long entryId, long flowId) {
        static Context of(Context prev, Source source) {
            return new Context(source, prev == null ? new AtomicReference<>() : prev.override(),
                    prev == null ? 0 : prev.entryId(), prev == null ? 0 : prev.flowId());
        }
    }

    private static final ThreadLocal<Context> CONTEXT = new ThreadLocal<>();

    private final Scope scope;
    private final AuditLog audit;
    private final Path file;
    private volatile Mode mode = Mode.OFF;
    private volatile boolean blockProxyTraffic;
    private final AtomicLong blocked = new AtomicLong();
    private final AtomicLong warned = new AtomicLong();
    private final AtomicLong overridden = new AtomicLong();
    private final Map<String, Long> lastProxyAudit = new ConcurrentHashMap<>();
    /** Flow ids of proxied requests that went out with an audit row and may still get a History entry. */
    private final Map<Long, Boolean> pendingFlows = new ConcurrentHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    private ScopeGuard(Scope scope, AuditLog audit, Path file) {
        this.scope = scope;
        this.audit = audit;
        this.file = file;
    }

    /** A guard that is not persisted (tests, tools); starts OFF. */
    public static ScopeGuard inMemory(Scope scope, AuditLog audit) {
        return new ScopeGuard(scope, audit, null);
    }

    /** Reads the project's mode from {@code file} (missing or unreadable = OFF) and saves changes back to it. */
    public static ScopeGuard loadOrCreate(Scope scope, AuditLog audit, Path file) {
        ScopeGuard g = new ScopeGuard(scope, audit, file);
        if (file != null && Files.isReadable(file)) {
            Properties p = new Properties();
            try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                p.load(r);
                g.mode = parseMode(p.getProperty("mode"));
                g.blockProxyTraffic = Boolean.parseBoolean(p.getProperty("blockProxyTraffic", "false"));
            } catch (IOException | RuntimeException e) {
                // okunamadı: varsayılan (OFF) ile başla
            }
        }
        return g;
    }

    private static Mode parseMode(String s) {
        try {
            return s == null ? Mode.OFF : Mode.valueOf(s.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return Mode.OFF;
        }
    }

    // ---- settings ----

    public Mode mode() {
        return mode;
    }

    public boolean blockProxyTraffic() {
        return blockProxyTraffic;
    }

    public void setMode(Mode m) {
        mode = m == null ? Mode.OFF : m;
        save();
        changed();
    }

    public void setBlockProxyTraffic(boolean on) {
        blockProxyTraffic = on;
        save();
        changed();
    }

    public long blockedCount() {
        return blocked.get();
    }

    public long warnedCount() {
        return warned.get();
    }

    public long overriddenCount() {
        return overridden.get();
    }

    /** Called after every mode change and every WARN / BLOCK / OVERRIDE decision, from any thread. */
    public void onChange(Runnable listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public AuditLog audit() {
        return audit;
    }

    // ---- decisions ----

    /**
     * Decides one outbound request and audits it when it is out of scope and the guard is on. The audit row takes
     * the source History entry and the flow id from the current call ({@link #withEntry}, {@link #withFlow}).
     *
     * @param overrideReason a one-shot override: when non-blank and the request would be blocked, it goes out
     *                       and the reason is audited ({@link Verdict#OVERRIDE}); ignored otherwise
     */
    public Decision check(Source source, String host, int port, String overrideReason) {
        Context c = CONTEXT.get();
        return check(source, host, port, overrideReason, c == null ? 0 : c.entryId(), c == null ? 0 : c.flowId());
    }

    private Decision check(Source source, String host, int port, String overrideReason, long entryId, long flowId) {
        Source src = source == null ? Source.OTHER : source;
        Mode m = mode;
        boolean in = scope.contains(host);
        if (m == Mode.OFF || in) {
            return new Decision(Verdict.ALLOW, src, host, port, m, in, null);
        }
        boolean enforce = m == Mode.BLOCK && (src != Source.PROXY || blockProxyTraffic);
        Decision d;
        if (enforce && overrideReason != null && !overrideReason.isBlank()) {
            String reason = clip(overrideReason.strip());
            d = new Decision(Verdict.OVERRIDE, src, host, port, m, false, reason);
            overridden.incrementAndGet();
        } else if (enforce) {
            d = new Decision(Verdict.BLOCK, src, host, port, m, false, null);
            blocked.incrementAndGet();
        } else {
            d = new Decision(Verdict.WARN, src, host, port, m, false, null);
            warned.incrementAndGet();
        }
        record(d, entryId, flowId);
        changed();
        return d;
    }

    /** What {@link #check} would decide, without auditing or counting (UI pre-checks before starting a tool). */
    public Decision peek(Source source, String host, int port) {
        Source src = source == null ? Source.OTHER : source;
        Mode m = mode;
        boolean in = scope.contains(host);
        if (m == Mode.OFF || in) {
            return new Decision(Verdict.ALLOW, src, host, port, m, in, null);
        }
        boolean enforce = m == Mode.BLOCK && (src != Source.PROXY || blockProxyTraffic);
        return new Decision(enforce ? Verdict.BLOCK : Verdict.WARN, src, host, port, m, false, null);
    }

    /** {@link #check} with the source (and a pending override) of the current call; used by the senders. */
    public Decision checkCurrent(String host, int port) {
        Context c = CONTEXT.get();
        // One-shot, also when the context is carried to several threads: exactly one request takes it.
        String override = c == null ? null : c.override().getAndSet(null);
        return check(c == null ? Source.OTHER : c.source(), host, port, override,
                c == null ? 0 : c.entryId(), c == null ? 0 : c.flowId());
    }

    /**
     * Records that the proxied flow {@code flowId} was stored as History entry {@code entryId}, if that flow went
     * out with an audit row (WARN or OVERRIDE). Other flows, and blocked ones, are ignored: a blocked request was
     * never sent, so its row keeps the flow id only and points at no entry.
     */
    public void linkFlow(long flowId, long entryId) {
        if (flowId != 0 && entryId > 0 && audit != null && pendingFlows.remove(flowId) != null) {
            audit.linkFlow(flowId, entryId);
        }
    }

    // ---- call context ----

    /** Runs {@code call} with {@code source} as the sender of every request it starts synchronously. */
    public static <T> T withSource(Source source, Supplier<T> call) {
        Context prev = CONTEXT.get();
        CONTEXT.set(Context.of(prev, source));
        try {
            return call.get();
        } finally {
            restore(prev);
        }
    }

    /**
     * Runs {@code call} as work that started from History entry {@code entryId}: every request it starts
     * synchronously is audited with that id. An id of 0 or less (a request typed by hand, an imported one) leaves
     * the call as it is.
     */
    public static <T> T withEntry(long entryId, Supplier<T> call) {
        if (entryId <= 0) {
            return call.get();
        }
        Context prev = CONTEXT.get();
        CONTEXT.set(new Context(prev == null ? Source.OTHER : prev.source(),
                prev == null ? new AtomicReference<>() : prev.override(), entryId, prev == null ? 0 : prev.flowId()));
        try {
            return call.get();
        } finally {
            restore(prev);
        }
    }

    /** Runs {@code call} with the pipeline flow id its requests are audited with (0 = none). */
    public static <T> T withFlow(long flowId, Supplier<T> call) {
        Context prev = CONTEXT.get();
        CONTEXT.set(new Context(prev == null ? Source.OTHER : prev.source(),
                prev == null ? new AtomicReference<>() : prev.override(), prev == null ? 0 : prev.entryId(), flowId));
        try {
            return call.get();
        } finally {
            restore(prev);
        }
    }

    /**
     * Runs {@code call} with a one-shot override: the first request it starts uses it up, and if that request would
     * be blocked it is let through and the reason audited. Any later request of the same call (a session macro, a
     * retry) is decided normally, so an override never covers more than the one request the user approved. The
     * source stays the one of the surrounding call (or the tagged sender inside).
     *
     * @throws IllegalArgumentException when the reason is blank (an override always needs one)
     */
    public static <T> T withOverride(String reason, Supplier<T> call) {
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("An override needs a reason.");
        }
        Context prev = CONTEXT.get();
        CONTEXT.set(new Context(prev == null ? Source.OTHER : prev.source(), new AtomicReference<>(reason),
                prev == null ? 0 : prev.entryId(), prev == null ? 0 : prev.flowId()));
        try {
            return call.get();
        } finally {
            restore(prev);
        }
    }

    /**
     * The current call context (source, a pending one-shot override, the source History entry and the flow id), to
     * re-establish on another thread when a send continues asynchronously (for example after extension hooks).
     */
    public static final class Carried {
        private final Context context;

        private Carried(Context context) {
            this.context = context;
        }

        /** True when a one-shot override is waiting to be used by the next out-of-scope request. */
        public boolean hasOverride() {
            return context != null && context.override().get() != null;
        }

        /** Runs {@code call} with the carried context, its source replaced by {@code source}. */
        public <T> T run(Source source, Supplier<T> call) {
            return run(source, context == null ? 0 : context.flowId(), call);
        }

        /** The same, with the flow id replaced by {@code flowId} as well. */
        public <T> T run(Source source, long flowId, Supplier<T> call) {
            Context prev = CONTEXT.get();
            CONTEXT.set(new Context(source, context == null ? new AtomicReference<>() : context.override(),
                    context == null ? 0 : context.entryId(), flowId));
            try {
                return call.get();
            } finally {
                restore(prev);
            }
        }
    }

    public static Carried carry() {
        return new Carried(CONTEXT.get());
    }

    /** The source of the current call, {@link Source#OTHER} when nobody tagged it. */
    public static Source currentSource() {
        Context c = CONTEXT.get();
        return c == null ? Source.OTHER : c.source();
    }

    private static void restore(Context prev) {
        if (prev == null) {
            CONTEXT.remove();
        } else {
            CONTEXT.set(prev);
        }
    }

    /** The History entry the current call started from, or 0. */
    public static long currentEntryId() {
        Context c = CONTEXT.get();
        return c == null ? 0 : c.entryId();
    }

    /** A sender whose requests are audited as started from History entry {@code entryId} (0 or less: unchanged). */
    public static RequestSender tagEntry(long entryId, RequestSender delegate) {
        return entryId <= 0 ? delegate
                : (host, port, tls, wire) -> withEntry(entryId, () -> delegate.send(host, port, tls, wire));
    }

    /** A sender whose requests are attributed to {@code source} (the delegate stays untouched). */
    public static RequestSender tag(Source source, RequestSender delegate) {
        return (host, port, tls, wire) -> withSource(source, () -> delegate.send(host, port, tls, wire));
    }

    public static String label(Source s) {
        return switch (s) {
            case PROXY -> "Proxy";
            case REQUESTER -> "Requester";
            case FUZZER -> "Fuzzer";
            case TOKEN_ANALYZER -> "Token Analyzer";
            case SCANNER -> "Scanner";
            case CRAWLER -> "Crawler";
            case ACCESS_CHECK -> "Access check";
            case MACRO -> "Macro";
            case OTHER -> "Other";
        };
    }

    // ---- internals ----

    private void record(Decision d, long entryId, long flowId) {
        if (audit == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (d.source() == Source.PROXY && d.verdict() != Verdict.OVERRIDE) {
            String key = d.verdict() + "|" + d.host() + "|" + d.port();
            Long last = lastProxyAudit.get(key);
            if (last != null && now - last < PROXY_AUDIT_WINDOW_MS) {
                return;
            }
            if (lastProxyAudit.size() >= MAX_PROXY_AUDIT_KEYS) {
                // A long browsing session touches thousands of hosts; entries past their window are of no use.
                lastProxyAudit.values().removeIf(t -> now - t >= PROXY_AUDIT_WINDOW_MS);
                if (lastProxyAudit.size() >= MAX_PROXY_AUDIT_KEYS) {
                    lastProxyAudit.clear();
                }
            }
            lastProxyAudit.put(key, now);
        }
        audit.append(now, d.source().name(), d.host(), d.port(), d.verdict().name(), d.mode().name(),
                d.overrideReason(), entryId > 0 ? entryId : null, flowId != 0 ? flowId : null);
        if (d.source() == Source.PROXY && flowId != 0 && d.verdict() != Verdict.BLOCK) {
            // The request goes out, so it may be stored in History: remember the flow until linkFlow() is told.
            if (pendingFlows.size() >= MAX_PENDING_FLOWS) {
                pendingFlows.clear();
            }
            pendingFlows.put(flowId, Boolean.TRUE);
        }
    }

    private void changed() {
        for (Runnable r : listeners) {
            try {
                r.run();
            } catch (RuntimeException ex) {
                // a broken listener must not stop traffic
                LOG.log(System.Logger.Level.WARNING, "Scope listener failed", ex);
            }
        }
    }

    private void save() {
        if (file == null) {
            return;
        }
        Properties p = new Properties();
        p.setProperty("mode", mode.name());
        p.setProperty("blockProxyTraffic", Boolean.toString(blockProxyTraffic));
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
                p.store(w, "Harpoon scope guard (OFF, WARN or BLOCK)");
            }
        } catch (IOException e) {
            // kalıcılık kritik değil
        }
    }

    private static String clip(String s) {
        return s.length() <= MAX_REASON_LENGTH ? s : s.substring(0, MAX_REASON_LENGTH);
    }
}
