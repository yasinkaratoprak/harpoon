package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.query.HttpQuery;
import com.harpoon.query.QueryContext;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Intercept açıkken istekleri (ve breakpoint'e uyan yanıtları) tutar; arayüz karar verene (ilet/düşür) kadar proxy
 * bekler. Karar tamamlanınca düzenlenmiş wire baytları döner, {@code null} ise mesaj düşürülür.
 *
 * <p>Kurallar olmadan davranış eskisiyle aynıdır: intercept açıkken her istek tutulur, yanıtlar hiç tutulmaz.
 * Breakpoint'ler ({@link Rule}) History filtre dilini ({@link HttpQuery}) kullanır ve yöne göre çalışır:
 * <ul>
 *   <li>"Hold all requests" kapatılırsa yalnızca REQUEST/BOTH kuralına uyan istekler tutulur.</li>
 *   <li>Yanıtlar yalnızca RESPONSE/BOTH kuralına uyduğunda ya da tutulan istekte "yanıtını da tut" seçildiğinde
 *       tutulur. Yanıt, Rewrite Rules ve eklenti aşamasından SONRA, tarayıcıya gitmeden önce tutulur.</li>
 * </ul>
 * Tutulan mesajlar sırayla bir kuyrukta durur ({@link #pending()}); hepsi bir arada bırakılabilir, istenirse süre
 * dolunca (varsayılan kapalı) olduğu gibi iletilir, uygulama kapanırken ({@link #shutdown()}) hepsi serbest bırakılır.
 * Kurallar proje klasöründe {@value #FILE_NAME} dosyasında durur; tutulan mesajlar kalıcı değildir.
 *
 * <p>Threads: a decision ({@link Held#forward}, {@link Held#drop}, a timeout, {@link #releaseAll()}, a client that
 * went away) is <em>recorded</em> on the calling thread (the item leaves the queue and {@link Held#isDecided()} is
 * true at once), but the proxy's continuation behind the returned future runs on a separate virtual thread, never on
 * the caller (the JavaFX thread, the timer thread, a Netty event loop). Two exceptions complete inline: a listener
 * that decides while the message is still being submitted (the headless default), and {@link #shutdown()}, which must
 * not lose a release. Rules that read headers/bodies are evaluated on a small pool of their own
 * ({@code harpoon-intercept-rules}); the {@code harpoon-intercept} thread only runs the timeout timers.
 */
public final class InterceptManager {

    private static final System.Logger LOG = System.getLogger(InterceptManager.class.getName());

    public static final String FILE_NAME = "breakpoints.json";

    public enum Direction { REQUEST, RESPONSE }

    /** Which messages a breakpoint applies to. */
    public enum RuleDirection { REQUEST, RESPONSE, BOTH }

    /** A breakpoint: when enabled, messages of {@code direction} that match {@code query} (History filter syntax) are held. */
    public record Rule(boolean enabled, RuleDirection direction, String query) {
        public Rule {
            direction = direction == null ? RuleDirection.BOTH : direction;
            query = query == null ? "" : query.strip();
        }

        boolean applies(Direction d) {
            return enabled && (direction == RuleDirection.BOTH || direction.name().equals(d.name()));
        }
    }

    /**
     * How the proxy tells the manager that the client (browser) connection of a held message closed: the held
     * message is then dropped and leaves the queue instead of waiting for ever.
     */
    @FunctionalInterface
    public interface ClientLink {
        /**
         * Registers {@code action} to run (any thread, at most once matters) when the client connection closes; if it
         * is already closed the action may run at once. Returns a handle that removes the registration again (may be
         * {@code null}); the manager calls it when the message is decided.
         */
        Runnable onClose(Runnable action);
    }

    public final class Held {
        public final long id;
        public final String host;
        public final int port;
        public final boolean tls;
        /** The message being held: the request, or for {@link Direction#RESPONSE} the response. */
        public final byte[] wire;
        public final Direction direction;
        /** For a response: the request that produced it; for a request: the same bytes as {@link #wire}. */
        public final byte[] request;
        public final String method;
        public final String path;
        /** Response status, 0 for requests. */
        public final int status;
        public final long heldAtMillis;
        /** What the proxy waits on; completed off the deciding thread (see the class comment). */
        private final CompletableFuture<byte[]> decision = new CompletableFuture<>();
        private final AtomicBoolean decided = new AtomicBoolean();
        private volatile boolean holdResponse;
        private volatile long deadlineMillis;
        private ScheduledFuture<?> timer;
        /** The submitting thread while the message is being offered to the listener, else {@code null}. */
        private volatile Thread submitter;
        private volatile Runnable unlink;

        Held(long id, String host, int port, boolean tls, byte[] wire) {
            this(id, host, port, tls, wire, Direction.REQUEST, wire, 0);
        }

        Held(long id, String host, int port, boolean tls, byte[] wire, Direction direction, byte[] request, int status) {
            this.id = id;
            this.host = host;
            this.port = port;
            this.tls = tls;
            this.wire = wire;
            this.direction = direction;
            this.request = request;
            String[] first = RawHttp.firstLine(request == null ? new byte[0] : request).split(" ", 3);
            this.method = first.length > 0 ? first[0] : "";
            this.path = first.length > 1 ? first[1] : "";
            this.status = status;
            this.heldAtMillis = System.currentTimeMillis();
        }

        /**
         * Forwards the (edited) message. Safe on any thread, including the JavaFX thread: the decision is recorded
         * at once, the proxy continues on another thread. A second decision is ignored.
         */
        public void forward(byte[] edited) {
            decide(this, edited);
        }

        public void drop() {
            decide(this, null);
        }

        /** True as soon as a decision was made (possibly before the proxy has continued with it). */
        public boolean isDecided() {
            return decided.get();
        }

        /** For a held request: also hold the response to it ("Intercept the response to this request"). */
        public void holdResponse(boolean on) {
            this.holdResponse = on;
        }

        public boolean holdsResponse() {
            return holdResponse;
        }

        /** When it is forwarded automatically (epoch millis), or 0 when it waits for the user. */
        public long deadlineMillis() {
            return deadlineMillis;
        }
    }

    /** What the user decided for a held request, and whether its response should be held too. */
    public record RequestDecision(byte[] wire, boolean holdResponse) {
    }

    private final AtomicLong ids = new AtomicLong();
    private volatile boolean enabled;
    private volatile boolean holdAllRequests = true;
    private volatile long timeoutSeconds;
    private volatile Consumer<Held> listener = h -> h.forward(h.wire);
    private volatile Consumer<Held> resolvedListener = h -> { };
    private volatile QueryContext context = QueryContext.of(null, null);
    private volatile List<Compiled> compiled = List.of();
    private final List<Rule> rules = new CopyOnWriteArrayList<>();
    private final Map<Long, Held> pending = new LinkedHashMap<>();
    private final List<Runnable> ruleHooks = new CopyOnWriteArrayList<>();
    private volatile boolean shutDown;
    /** Timeout timers only; nothing slow and no proxy continuation runs on it. Guarded by {@code this} for creation. */
    private volatile ScheduledExecutorService timers;
    /** Heavy rule evaluation only. Guarded by {@code this} for creation. */
    private volatile ExecutorService rulePool;
    /** Heavy evaluations that have not answered yet, so shutdown can answer them ("no match"). */
    private final Set<CompletableFuture<Boolean>> evaluating = ConcurrentHashMap.newKeySet();
    private static final int RULE_THREADS = Math.max(2, Math.min(4, Runtime.getRuntime().availableProcessors()));

    private record Compiled(Rule rule, Predicate<Entry> predicate, boolean heavy) {
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /** İstek tutulduğunda çağrılacak dinleyici (arayüz iş parçacığına geçmek dinleyicinin işidir). */
    public void setListener(Consumer<Held> listener) {
        this.listener = listener;
    }

    /** Called (any thread) when a held message is forwarded, dropped or times out. */
    public void setResolvedListener(Consumer<Held> listener) {
        this.resolvedListener = listener == null ? h -> { } : listener;
    }

    /** Scope (and notes) for {@code inscope:} and friends in breakpoint queries. */
    public void setContext(QueryContext context) {
        this.context = context == null ? QueryContext.of(null, null) : context;
        recompile();
    }

    // ---- rules and settings ----

    public List<Rule> rules() {
        return List.copyOf(rules);
    }

    public void setRules(List<Rule> newRules) {
        rules.clear();
        if (newRules != null) {
            rules.addAll(newRules);
        }
        recompile();
        ruleHooks.forEach(Runnable::run);
    }

    /** {@code false}: only requests that match a REQUEST/BOTH breakpoint are held (responses are unaffected). */
    public boolean holdAllRequests() {
        return holdAllRequests;
    }

    public void setHoldAllRequests(boolean on) {
        holdAllRequests = on;
        ruleHooks.forEach(Runnable::run);
    }

    /** Auto-forward after this many seconds for newly held messages; 0 = never (the default). */
    public long timeoutSeconds() {
        return timeoutSeconds;
    }

    public void setTimeoutSeconds(long seconds) {
        timeoutSeconds = clampTimeout(seconds);
        ruleHooks.forEach(Runnable::run);
    }

    /** 0 (off) to one day, for the setter and for {@value #FILE_NAME} alike. */
    private static long clampTimeout(long seconds) {
        return Math.max(0, Math.min(86_400, seconds));
    }

    /** Called after rules or settings change (the app saves {@value #FILE_NAME}). */
    public void onRulesChange(Runnable hook) {
        if (hook != null) {
            ruleHooks.add(hook);
        }
    }

    private void recompile() {
        List<Compiled> out = new ArrayList<>();
        for (Rule r : rules) {
            if (!r.enabled()) {
                continue;
            }
            HttpQuery.Result q = HttpQuery.parse(r.query(), context);
            out.add(new Compiled(r, q.predicate(), q.heavy()));
        }
        compiled = List.copyOf(out);
    }

    // ---- holding ----

    /** The held messages, oldest first. */
    public List<Held> pending() {
        synchronized (pending) {
            return List.copyOf(pending.values());
        }
    }

    /** Holds a request (old entry point, kept for callers that only need the bytes). */
    public CompletableFuture<byte[]> submit(String host, int port, boolean tls, byte[] wire) {
        return submitRequest(host, port, tls, wire).thenApply(d -> d == null ? null : d.wire());
    }

    /**
     * Holds a request when intercept is on and it should be held; completes with the (edited) bytes, or with
     * {@code null} as the whole decision when the user dropped it.
     */
    public CompletableFuture<RequestDecision> submitRequest(String host, int port, boolean tls, byte[] wire) {
        return submitRequest(host, port, tls, wire, null);
    }

    /**
     * The same, tied to the client connection: when {@code client} reports that the connection closed while the
     * request is held, the request is dropped (the future completes with {@code null}, so it is never sent).
     */
    public CompletableFuture<RequestDecision> submitRequest(String host, int port, boolean tls, byte[] wire,
                                                            ClientLink client) {
        if (!enabled || shutDown) {
            return CompletableFuture.completedFuture(new RequestDecision(wire, false));
        }
        if (holdAllRequests) {
            return holdRequest(host, port, tls, wire, client);
        }
        List<Compiled> c = applicable(Direction.REQUEST);
        if (c.isEmpty()) {
            return CompletableFuture.completedFuture(new RequestDecision(wire, false));
        }
        Entry e = new Entry(0, System.currentTimeMillis(), tls, host, port, methodOf(wire), pathOf(wire), 0, wire, null, 0);
        return evaluate(c, e, match -> match
                ? holdRequest(host, port, tls, wire, client)
                : CompletableFuture.completedFuture(new RequestDecision(wire, false)));
    }

    /**
     * Holds a response (after rewrite and extensions, before it goes to the browser) when the request asked for it
     * or a RESPONSE/BOTH breakpoint matches. Completes with the (edited) response, or {@code null} when dropped.
     * Without breakpoints and without the per-request flag it completes at once with {@code response}.
     */
    public CompletableFuture<byte[]> submitResponse(String host, int port, boolean tls, byte[] request, byte[] response,
                                                    boolean holdResponse) {
        return submitResponse(host, port, tls, request, response, holdResponse, null);
    }

    /**
     * The same, tied to the client connection: when {@code client} reports that the connection closed while the
     * response is held, the response is dropped (the future completes with {@code null}).
     */
    public CompletableFuture<byte[]> submitResponse(String host, int port, boolean tls, byte[] request, byte[] response,
                                                    boolean holdResponse, ClientLink client) {
        if (!enabled || shutDown || response == null) {
            return CompletableFuture.completedFuture(response);
        }
        if (holdResponse) {
            return hold(new Held(ids.incrementAndGet(), host, port, tls, response, Direction.RESPONSE, request,
                    RawHttp.responseStatus(response)), client);
        }
        List<Compiled> c = applicable(Direction.RESPONSE);
        if (c.isEmpty()) {
            return CompletableFuture.completedFuture(response);
        }
        int status = RawHttp.responseStatus(response);
        Entry e = new Entry(0, System.currentTimeMillis(), tls, host, port, methodOf(request), pathOf(request), status,
                request, response, 0);
        return evaluate(c, e, match -> match
                ? hold(new Held(ids.incrementAndGet(), host, port, tls, response, Direction.RESPONSE, request, status), client)
                : CompletableFuture.completedFuture(response));
    }

    private CompletableFuture<RequestDecision> holdRequest(String host, int port, boolean tls, byte[] wire,
                                                           ClientLink client) {
        Held h = new Held(ids.incrementAndGet(), host, port, tls, wire);
        return hold(h, client).thenApply(out -> out == null ? null : new RequestDecision(out, h.holdsResponse()));
    }

    private CompletableFuture<byte[]> hold(Held h, ClientLink client) {
        synchronized (pending) {
            pending.put(h.id, h);
        }
        if (shutDown) {
            // shutdown() may have emptied the queue between the caller's check and the insert above: release now.
            decide(h, h.wire);
            return h.decision;
        }
        // A decision made on this thread while the message is still being submitted (the headless default listener,
        // a client that is already gone) continues right here, like before; later decisions are handed off.
        h.submitter = Thread.currentThread();
        try {
            if (client != null) {
                try {
                    Runnable unlink = client.onClose(h::drop);
                    h.unlink = unlink;
                    if (unlink != null && h.isDecided()) {
                        unlink.run(); // decided before the handle was stored
                    }
                } catch (RuntimeException ignored) {
                    // the client link is a convenience: without it the message simply waits for the user
                }
            }
            long t = timeoutSeconds;
            if (t > 0) {
                setTimeout(h, t);
            }
            if (!h.isDecided()) {
                listener.accept(h);
            }
        } finally {
            h.submitter = null;
        }
        return h.decision;
    }

    /** Records the decision on the calling thread and lets the proxy continue: inline only for the submitter or on shutdown. */
    private void decide(Held h, byte[] value) {
        Runnable done = settle(h, value);
        if (done == null) {
            return;
        }
        if (shutDown || Thread.currentThread() == h.submitter) {
            done.run();
        } else {
            deliver(done);
        }
    }

    /**
     * Marks {@code h} decided (first caller wins), takes it out of the queue, stops its timer and client link and
     * tells the resolved listener. Returns the step that completes the proxy's future, or {@code null} when
     * {@code h} was decided before.
     */
    private Runnable settle(Held h, byte[] value) {
        if (!h.decided.compareAndSet(false, true)) {
            return null;
        }
        synchronized (pending) {
            pending.remove(h.id);
        }
        synchronized (h) {
            if (h.timer != null) {
                h.timer.cancel(false);
                h.timer = null;
            }
        }
        Runnable unlink = h.unlink;
        try {
            if (unlink != null) {
                unlink.run();
            }
            resolvedListener.accept(h);
        } catch (RuntimeException ex) {
            // a failing listener must not keep the proxy waiting
            LOG.log(System.Logger.Level.WARNING, "Intercept listener failed", ex);
        }
        return () -> h.decision.complete(value);
    }

    /** Runs {@code task} off the calling thread (the proxy continuation after a decision or a heavy evaluation). */
    private static void deliver(Runnable task) {
        try {
            Thread.ofVirtual().name("harpoon-intercept-deliver").start(task);
        } catch (RuntimeException e) {
            task.run(); // never lose a decision
        }
    }

    /** Auto-forward {@code h} unchanged after {@code seconds}; 0 stops its countdown (it waits for the user). */
    public void setTimeout(Held h, long seconds) {
        if (h == null || h.isDecided()) {
            return;
        }
        synchronized (h) {
            if (h.timer != null) {
                h.timer.cancel(false);
                h.timer = null;
            }
            h.deadlineMillis = 0;
            if (seconds <= 0 || shutDown || h.isDecided()) {
                return;
            }
            ScheduledExecutorService t = timers();
            if (t == null) {
                return; // shut down
            }
            try {
                // The timer thread only records the decision; the proxy continues on another thread (see decide).
                h.timer = t.schedule(() -> h.forward(h.wire), seconds, TimeUnit.SECONDS);
                h.deadlineMillis = System.currentTimeMillis() + seconds * 1000;
            } catch (RejectedExecutionException e) {
                // shut down in between: shutdown() releases it
            }
        }
    }

    /** Forwards every held message unchanged, oldest first (toggle off, "Forward all"). */
    public void releaseAll() {
        List<Runnable> done = new ArrayList<>();
        for (Held h : pending()) {
            Runnable r = settle(h, h.wire);
            if (r != null) {
                done.add(r);
            }
        }
        if (done.isEmpty()) {
            return;
        }
        // One hand-off for the whole batch keeps the queue order for the proxy as well.
        Runnable all = () -> done.forEach(Runnable::run);
        if (shutDown) {
            all.run();
        } else {
            deliver(all);
        }
    }

    /** App exit: nothing stays held, nothing new is held, timers and rule evaluation stop. */
    public void shutdown() {
        shutDown = true;
        releaseAll();
        ScheduledExecutorService t;
        ExecutorService p;
        synchronized (this) {
            t = timers;
            p = rulePool;
        }
        if (t != null) {
            t.shutdownNow();
        }
        if (p != null) {
            p.shutdownNow();
        }
        // Evaluations that were queued or are still running answer "no match": the message passes unchanged.
        for (CompletableFuture<Boolean> f : evaluating) {
            f.complete(false);
        }
        releaseAll(); // anything a racing submit put in meanwhile (hold() re-checks as well)
    }

    private List<Compiled> applicable(Direction d) {
        List<Compiled> out = new ArrayList<>();
        for (Compiled c : compiled) {
            if (c.rule().applies(d)) {
                out.add(c);
            }
        }
        return out;
    }

    /**
     * Light rules are checked on the calling thread. Rules that read headers/bodies run on the rule pool (never on
     * the timer thread) and the answer is handed to another thread, so the pool only ever runs rule work. After
     * {@link #shutdown()}, or when the pool refuses or discards the work, the answer is "no match".
     *
     * <p>{@code then} is attached before the rule work is queued, so after a heavy evaluation it runs on the delivery
     * thread. Attaching it to a returned future instead would race: when the evaluation finished first, the
     * continuation (and the intercept listener) ran on the calling proxy thread.
     */
    private <T> CompletableFuture<T> evaluate(List<Compiled> rules, Entry e,
                                              Function<Boolean, CompletableFuture<T>> then) {
        boolean heavy = rules.stream().anyMatch(Compiled::heavy);
        if (!heavy) {
            return then.apply(matches(rules, e));
        }
        CompletableFuture<Boolean> f = new CompletableFuture<>();
        evaluating.add(f);
        f.whenComplete((v, err) -> evaluating.remove(f));
        CompletableFuture<T> result = f.thenCompose(then);
        ExecutorService pool = rulePool();
        if (pool == null) {
            f.complete(false);
            return result;
        }
        try {
            pool.execute(() -> {
                boolean m = false;
                try {
                    m = !shutDown && !f.isDone() && matches(rules, e);
                } catch (RuntimeException | StackOverflowError ex) {
                    // a broken rule must not stop traffic
                    LOG.log(System.Logger.Level.DEBUG, "Intercept rule evaluation failed", ex);
                }
                boolean match = m;
                deliver(() -> f.complete(match));
            });
        } catch (RejectedExecutionException ex) {
            f.complete(false);
        }
        if (shutDown) {
            f.complete(false); // shutdown() may have looked at "evaluating" before this one was added
        }
        return result;
    }

    private static boolean matches(List<Compiled> rules, Entry e) {
        for (Compiled c : rules) {
            try {
                if (c.predicate().test(e)) {
                    return true;
                }
            } catch (RuntimeException ex) {
                // a broken rule must not stop traffic
                LOG.log(System.Logger.Level.DEBUG, "Intercept rule failed: " + c.rule(), ex);
            }
        }
        return false;
    }

    /** The timer thread, or {@code null} after shutdown. */
    private ScheduledExecutorService timers() {
        ScheduledExecutorService t = timers;
        if (t == null) {
            synchronized (this) {
                if (timers == null && !shutDown) {
                    timers = Executors.newSingleThreadScheduledExecutor(r -> {
                        Thread th = new Thread(r, "harpoon-intercept");
                        th.setDaemon(true);
                        return th;
                    });
                }
                t = timers;
            }
        }
        return t;
    }

    /** The pool for heavy rules (a few daemon threads that go away when idle), or {@code null} after shutdown. */
    private ExecutorService rulePool() {
        ExecutorService p = rulePool;
        if (p == null) {
            synchronized (this) {
                if (rulePool == null && !shutDown) {
                    AtomicInteger n = new AtomicInteger();
                    ThreadPoolExecutor pool = new ThreadPoolExecutor(RULE_THREADS, RULE_THREADS, 30, TimeUnit.SECONDS,
                            new LinkedBlockingQueue<>(), r -> {
                                Thread th = new Thread(r, "harpoon-intercept-rules-" + n.incrementAndGet());
                                th.setDaemon(true);
                                return th;
                            });
                    pool.allowCoreThreadTimeOut(true);
                    rulePool = pool;
                }
                p = rulePool;
            }
        }
        return p;
    }

    private static String methodOf(byte[] request) {
        String[] p = RawHttp.firstLine(request == null ? new byte[0] : request).split(" ", 3);
        return p.length > 0 ? p[0] : "";
    }

    private static String pathOf(byte[] request) {
        String[] p = RawHttp.firstLine(request == null ? new byte[0] : request).split(" ", 3);
        return p.length > 1 ? p[1] : "";
    }

    // ---- persistence (breakpoints.json) ----

    public void load(Path file) {
        if (file == null || !Files.isRegularFile(file)) {
            return;
        }
        try {
            JsonNode n = Json.parse(Files.readAllBytes(file));
            List<Rule> loaded = new ArrayList<>();
            for (JsonNode r : n.path("rules")) {
                RuleDirection s;
                try {
                    s = RuleDirection.valueOf(r.path("direction").asText("BOTH").toUpperCase(Locale.ROOT));
                } catch (IllegalArgumentException e) {
                    s = RuleDirection.BOTH;
                }
                loaded.add(new Rule(r.path("enabled").asBoolean(true), s, r.path("query").asText("")));
            }
            holdAllRequests = n.path("holdAllRequests").asBoolean(true);
            timeoutSeconds = clampTimeout(n.path("timeoutSeconds").asLong(0));
            rules.clear();
            rules.addAll(loaded);
            recompile();
        } catch (IOException | RuntimeException e) {
            // okunamadı: kuralsız başla (bugünkü davranış)
        }
    }

    public void save(Path file) {
        if (file == null) {
            return;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("holdAllRequests", holdAllRequests);
        m.put("timeoutSeconds", timeoutSeconds);
        List<Map<String, Object>> list = new ArrayList<>();
        for (Rule r : rules) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("enabled", r.enabled());
            x.put("direction", r.direction().name());
            x.put("query", r.query());
            list.add(x);
        }
        m.put("rules", list);
        try {
            if (rules.isEmpty() && holdAllRequests && timeoutSeconds == 0 && !Files.exists(file)) {
                return; // varsayılan ayarlar için dosya oluşturma
            }
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            Files.writeString(file, Json.writePretty(m), StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            // kalıcılık kritik değil
        }
    }
}
