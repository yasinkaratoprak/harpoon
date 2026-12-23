package com.harpoon.core.scan;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.SecretScanner;
import com.harpoon.core.check.CheckEngine;
import com.harpoon.core.check.CheckRun;
import com.harpoon.core.check.HCheck;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * One queue for every scan job (active scans and crawls): a bounded number of jobs running at once, a per-host
 * token bucket and concurrency limit shared by all jobs ({@link HostLimiter}), a request budget per job, and pause /
 * resume / cancel that take effect at once. Jobs are persisted in {@link ScanJobStore}; after a restart unfinished
 * jobs come back PAUSED and only run again when the user resumes them.
 *
 * <p>The worker limit counts <em>running</em> jobs. A job that is paused mid-scan keeps its thread (the engine is
 * parked inside {@link ScanControl#send}) but gives its slot back, so queued jobs are not held up by paused ones;
 * when it is resumed it queues for a slot again and continues where it stopped.
 *
 * <p>The engines are unchanged in what they detect: each job runs the same {@link ActiveScanner} /
 * {@link CrawlerEngine} code as the stand-alone path, only with this scheduler's {@link ScanControl} instead of
 * the fixed courtesy delay. Every request is scope-checked again right before it goes out, so removing a host from
 * Scope stops a running job from sending to it.
 *
 * <p>Not routed through here (yet): {@code AccessControlChecker}, {@code IdentityMatrix} and
 * {@code TokenAnalyzerEngine} keep their own serial loops. They can adopt the scheduler by taking a
 * {@link ScanControl} where they now sleep between requests, the way the scanner and the crawler do.
 *
 * <p>Threads: job code runs on the scheduler's daemon workers; listeners are called from those threads (the UI
 * hops to the JavaFX thread itself). No method blocks on the network or the database.
 */
public final class ScanScheduler implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ScanScheduler.class.getName());

    public static final int DEFAULT_WORKERS = 2;
    private static final long PAUSE_POLL_MS = 250;
    private static final long RATE_POLL_MAX_MS = 100;
    static final String CLOSED_MESSAGE = "Harpoon was closed; resume to continue";

    private final ScanJobStore store;
    private final Scope scope;
    private final RequestSender sender;
    private final int workers;
    private final HostLimiter limiter;
    private final ExecutorService pool;
    private final List<Consumer<ScanJob>> listeners = new CopyOnWriteArrayList<>();
    private final Map<Long, Consumer<CrawlerEngine.Discovered>> crawlListeners = new ConcurrentHashMap<>();
    private final CompletableFuture<Void> ready = new CompletableFuture<>();

    private volatile Function<ScanProfile, ActiveScanner> scannerFactory;
    private volatile BiConsumer<List<Issue>, Entry> issueSink = (issues, entry) -> { };
    private volatile Consumer<Entry> crawlEntrySink = e -> { };
    private volatile Supplier<List<HCheck>> customChecks = List::of;
    private volatile RequestSender checkSender;
    private volatile Supplier<CheckEngine.Oob> checkOob;

    private final Object lock = new Object();
    // guarded by lock
    private final Map<Long, Job> jobs = new LinkedHashMap<>();
    private final Deque<Long> queue = new ArrayDeque<>();
    private int running;
    private long nextId = 1;
    private boolean loaded;
    private volatile boolean closed;

    /**
     * @param sender the sender every job uses (the app passes the session-aware sender, so session rules apply
     *               to scans and crawls as they always did)
     */
    public ScanScheduler(ScanJobStore store, Scope scope, RequestSender sender, int workers) {
        this(store, scope, sender, workers, new HostLimiter());
    }

    ScanScheduler(ScanJobStore store, Scope scope, RequestSender sender, int workers, HostLimiter limiter) {
        this.store = Objects.requireNonNull(store);
        this.scope = Objects.requireNonNull(scope);
        this.sender = sender;
        this.workers = Math.max(1, workers);
        this.limiter = limiter;
        AtomicInteger n = new AtomicInteger();
        // Not a fixed pool: a job paused mid-scan parks its thread, and the jobs that take over its slot need their own.
        this.pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "harpoon-scan-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        this.scannerFactory = p -> new ActiveScanner(sender, scope).withExtendedInsertionPoints(p.extendedInsertionPoints());
        store.loaded().whenComplete((stored, err) -> restore(err == null ? stored : List.of()));
    }

    // ---- wiring ----

    /** How an active scan job gets its scanner (the app adds the OOB backend); called once per job. */
    public void setScannerFactory(Function<ScanProfile, ActiveScanner> factory) {
        if (factory != null) {
            this.scannerFactory = factory;
        }
    }

    /**
     * What a job whose profile has {@link ScanProfile#customChecks() custom checks} runs besides the built-in ones.
     *
     * @param checks the enabled checks, read when a job starts (so a check switched off is not used by later jobs)
     * @param sender the scanner's scope-guarded sender, for the active checks
     * @param oob    the running out-of-band listener or null; only used by a profile that waits for callbacks
     */
    public void setCustomChecks(Supplier<List<HCheck>> checks, RequestSender sender, Supplier<CheckEngine.Oob> oob) {
        this.customChecks = checks == null ? List::of : checks;
        this.checkSender = sender;
        this.checkOob = oob;
    }

    /** Where active scan findings go (the Issues workbench); called from a worker thread. */
    public void setIssueSink(BiConsumer<List<Issue>, Entry> sink) {
        this.issueSink = sink == null ? (issues, entry) -> { } : sink;
    }

    /** Where pages a crawl job visited go (History, Site Map, passive checks); called from a worker thread. */
    public void setCrawlEntrySink(Consumer<Entry> sink) {
        this.crawlEntrySink = sink == null ? e -> { } : sink;
    }

    /** Progress events: a fresh snapshot after every state change and every request; called from any thread. */
    public void addListener(Consumer<ScanJob> listener) {
        listeners.add(listener);
    }

    public void removeListener(Consumer<ScanJob> listener) {
        listeners.remove(listener);
    }

    /** Live link list of one crawl job (the Crawler tab); dropped when the job ends. */
    public void watchCrawl(long jobId, Consumer<CrawlerEngine.Discovered> listener) {
        if (listener == null) {
            crawlListeners.remove(jobId);
        } else {
            crawlListeners.put(jobId, listener);
        }
    }

    /** Completes once the jobs of the last session are loaded (new jobs are created only after that). */
    public CompletableFuture<Void> ready() {
        return ready;
    }

    // ---- submitting ----

    /**
     * Queues an active scan of {@code entries}. Scope is checked here, before a job exists, with the same message
     * Active scan always gave; it is checked again before every request.
     *
     * @param confirmed the user confirmed a profile that {@link ScanProfile#requiresConfirmation() requires it}
     * @throws IllegalStateException a target is out of scope, or the profile needs a confirmation
     */
    public CompletableFuture<ScanJob> submitScan(String name, ScanProfile profile, List<Entry> entries, boolean confirmed) {
        Objects.requireNonNull(profile, "profile");
        if (entries == null || entries.isEmpty()) {
            throw new IllegalArgumentException("Select at least one request to scan.");
        }
        checkConfirmed(profile, confirmed);
        if (profile.sendsTraffic()) {
            for (Entry e : entries) {
                if (scope.isEmpty() || !scope.contains(e.host())) {
                    throw new IllegalStateException("Add the target to Scope before running an active scan: " + e.host());
                }
            }
        }
        List<ScanJob.Target> targets = new ArrayList<>();
        for (Entry e : entries) {
            targets.add(ScanJob.Target.of(targets.size(), e, !profile.sendsTraffic() || profile.customChecks()));
        }
        String n = name == null || name.isBlank() ? defaultName(entries) : name;
        return ready.thenApply(v -> create(ScanJob.Kind.ACTIVE_SCAN, n, profile, targets, null, targets.size()));
    }

    /**
     * Queues a crawl from {@code seed}; the page and depth caps are clamped like {@link CrawlerEngine.Options}.
     *
     * @throws IllegalStateException the start host is out of scope, the profile sends no GET, or it needs a
     *                               confirmation
     */
    public CompletableFuture<ScanJob> submitCrawl(String name, ScanProfile profile, ScanJob.Crawl seed, boolean confirmed) {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(seed, "seed");
        checkConfirmed(profile, confirmed);
        if (!profile.sendsTraffic() || !profile.allowsMethod("GET")) {
            throw new IllegalStateException("The " + profile.name() + " profile sends no GET requests; pick another profile to crawl.");
        }
        if (scope.isEmpty() || !scope.contains(seed.host())) {
            throw new IllegalStateException("Add the start host to Scope before crawling: " + seed.host());
        }
        CrawlerEngine.Options o = new CrawlerEngine.Options(seed.maxPages(), seed.maxDepth());
        String path = seed.path() == null || seed.path().isBlank() ? "/" : seed.path().strip();
        ScanJob.Crawl c = new ScanJob.Crawl(seed.host(), seed.port(), seed.tls(), path.startsWith("/") ? path : "/" + path,
                o.maxPages(), o.maxDepth());
        String n = name == null || name.isBlank() ? "Crawl " + (c.tls() ? "https://" : "http://") + c.host() + c.path() : name;
        return ready.thenApply(v -> create(ScanJob.Kind.CRAWL, n, profile, List.of(), c, c.maxPages()));
    }

    private static void checkConfirmed(ScanProfile profile, boolean confirmed) {
        if (profile.requiresConfirmation() && !confirmed) {
            throw new IllegalStateException("The " + profile.name() + " profile must be confirmed before it runs.");
        }
    }

    private static String defaultName(List<Entry> entries) {
        Entry first = entries.get(0);
        String what = first.method() + " " + first.host() + first.path();
        return entries.size() == 1 ? what : what + " + " + (entries.size() - 1) + " more";
    }

    private ScanJob create(ScanJob.Kind kind, String name, ScanProfile profile, List<ScanJob.Target> targets,
                           ScanJob.Crawl crawl, int total) {
        Job j;
        synchronized (lock) {
            if (closed) {
                throw new IllegalStateException("Scans are shut down");
            }
            j = new Job(nextId++, kind, name, profile, crawl, targets, total, System.currentTimeMillis());
            jobs.put(j.id, j);
            queue.add(j.id);
        }
        ScanJob s = j.snapshot();
        store.insert(s, targets);
        fire(s);
        dispatch();
        return s;
    }

    // ---- control ----

    /** Pauses a queued or running job; no new request leaves for it until {@link #resume}. */
    public boolean pause(long id) {
        Job j;
        synchronized (lock) {
            j = jobs.get(id);
            if (j == null) {
                return false;
            }
            synchronized (j) {
                if (j.state != ScanJob.State.QUEUED && j.state != ScanJob.State.RUNNING) {
                    return false;
                }
                j.state = ScanJob.State.PAUSED;
                j.notifyAll();
            }
            queue.remove(id);
            releaseSlot(j);
        }
        changed(j);
        dispatch();
        return true;
    }

    /** Caller holds {@code lock}. */
    private void releaseSlot(Job j) {
        if (j.slot) {
            j.slot = false;
            running--;
        }
    }

    public boolean resume(long id) {
        Job j;
        synchronized (lock) {
            j = jobs.get(id);
            if (j == null || closed) {
                return false;
            }
            synchronized (j) {
                if (j.state != ScanJob.State.PAUSED) {
                    return false;
                }
                j.message = "";
                j.state = ScanJob.State.QUEUED;     // also for a job parked on its thread: it waits for a slot
                queue.add(id);
            }
        }
        changed(j);
        dispatch();
        return true;
    }

    /** Cancels a job; a request on the wire is abandoned (its response is ignored). */
    public boolean cancel(long id) {
        Job j;
        synchronized (lock) {
            j = jobs.get(id);
            if (j == null) {
                return false;
            }
            synchronized (j) {
                if (j.state.terminal()) {
                    return false;
                }
                j.cancelRequested = true;
                j.notifyAll();
                if (!j.onWorker) {
                    j.finish(ScanJob.State.CANCELLED, "Cancelled");
                }
            }
            queue.remove(id);
        }
        j.abortInFlight();
        changed(j);
        return true;
    }

    /** Forgets a finished job (and its row in scan-jobs.db). */
    public boolean remove(long id) {
        synchronized (lock) {
            Job j = jobs.get(id);
            if (j == null || !j.snapshot().state().terminal()) {
                return false;
            }
            jobs.remove(id);
        }
        store.delete(id);
        crawlListeners.remove(id);
        return true;
    }

    public List<ScanJob> jobs() {
        List<Job> all;
        synchronized (lock) {
            all = new ArrayList<>(jobs.values());
        }
        List<ScanJob> out = new ArrayList<>(all.size());
        all.forEach(j -> out.add(j.snapshot()));
        return out;
    }

    public Optional<ScanJob> job(long id) {
        Job j;
        synchronized (lock) {
            j = jobs.get(id);
        }
        return j == null ? Optional.empty() : Optional.of(j.snapshot());
    }

    /**
     * Stops every job and the workers. Unfinished jobs are written as PAUSED before anything is aborted, so the
     * next start shows them paused (a crash has the same result: the store turns them PAUSED on load).
     */
    @Override
    public void close() {
        List<Job> all;
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            queue.clear();
            all = new ArrayList<>(jobs.values());
        }
        for (Job j : all) {
            ScanJob s = j.snapshot();
            if (!s.state().terminal()) {
                store.update(s.with(ScanJob.State.PAUSED, CLOSED_MESSAGE));
            }
        }
        store.close();
        for (Job j : all) {
            synchronized (j) {
                j.cancelRequested = true;
                j.notifyAll();
            }
            j.abortInFlight();
        }
        pool.shutdownNow();
    }

    // ---- internals ----

    private void restore(List<ScanJobStore.Stored> stored) {
        List<ScanJob> restored = new ArrayList<>();
        synchronized (lock) {
            for (ScanJobStore.Stored s : stored) {
                Job j = new Job(s.job(), s.targets());
                jobs.put(j.id, j);
                nextId = Math.max(nextId, j.id + 1);
                restored.add(j.snapshot());
            }
            loaded = true;
        }
        restored.forEach(this::fire);
        ready.complete(null);
        dispatch();
    }

    private void dispatch() {
        List<Job> start = new ArrayList<>();
        List<Job> continued = new ArrayList<>();
        synchronized (lock) {
            if (!loaded || closed) {
                return;
            }
            while (running < workers && !queue.isEmpty()) {
                Job j = jobs.get(queue.poll());
                if (j == null) {
                    continue;
                }
                synchronized (j) {
                    if (j.state != ScanJob.State.QUEUED) {
                        continue;
                    }
                    j.state = ScanJob.State.RUNNING;
                    if (j.onWorker) {
                        j.notifyAll();          // paused mid-scan and resumed: its thread is parked in the gate
                        continued.add(j);
                    } else {
                        j.onWorker = true;
                        start.add(j);
                    }
                }
                j.slot = true;
                running++;
            }
        }
        continued.forEach(this::changed);
        for (Job j : start) {
            pool.execute(() -> run(j));
        }
    }

    private void run(Job j) {
        try {
            synchronized (j) {
                if (j.startedMillis == 0) {
                    j.startedMillis = System.currentTimeMillis();
                }
            }
            changed(j);
            String note = j.kind == ScanJob.Kind.CRAWL ? runCrawl(j) : runScan(j);
            synchronized (j) {
                if (j.cancelRequested) {
                    j.finish(ScanJob.State.CANCELLED, "Cancelled");
                } else if (j.budgetHit) {
                    j.finish(ScanJob.State.DONE, "Request budget reached (" + j.profile.requestBudget() + " requests)");
                } else {
                    j.finish(ScanJob.State.DONE, note);
                }
            }
        } catch (RuntimeException | Error e) {
            synchronized (j) {
                if (j.cancelRequested) {
                    j.finish(ScanJob.State.CANCELLED, "Cancelled");
                } else {
                    j.finish(ScanJob.State.FAILED, e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
                }
            }
        } finally {
            synchronized (lock) {
                releaseSlot(j);
                queue.remove(j.id);
                synchronized (j) {
                    j.onWorker = false;
                }
            }
            changed(j);
            crawlListeners.remove(j.id);
            dispatch();
        }
    }

    private String runScan(Job j) {
        ActiveScanner scanner = j.profile.sendsTraffic() ? scannerFactory.apply(j.profile) : null;
        List<HCheck> checks = j.profile.customChecks() ? List.copyOf(customChecks.get()) : List.of();
        CheckEngine checkEngine = new CheckEngine(j.profile.oobWaitMillis() > 0 ? checkOob : null);
        Set<String> checkNotes = new LinkedHashSet<>();
        int notScanned = 0;
        String lastError = "";
        for (ScanJob.Target t : j.pendingTargets()) {
            j.awaitRunning();       // a paused job stops between targets too (the Passive profile never sends)
            if (j.cancelRequested || j.budgetHit || closed) {
                break;
            }
            Entry e = t.toEntry();
            String skip = skipReason(j.profile, t);
            List<Issue> found = List.of();
            if (skip != null) {
                synchronized (j) {
                    j.skipped++;
                }
            } else if (scanner == null) {
                found = new ArrayList<>(PassiveScanner.scan(e));
                found.addAll(SecretScanner.scan(e));
                found.addAll(runCustomChecks(checks, checkEngine, e, null, j, checkNotes));
            } else {
                if (!j.profile.allowsMethod(e.method())) {
                    synchronized (j) {
                        j.skipped++;
                    }
                }
                try {
                    found = new ArrayList<>(scanner.scanBlocking(e, j, j.profile.methods(), j.profile.oobWaitMillis()));
                    if (!checks.isEmpty() && !j.cancelRequested && !j.budgetHit) {
                        found.addAll(runCustomChecks(checks, checkEngine, e, checkSender, j, checkNotes));
                    }
                } catch (IllegalStateException ex) {
                    synchronized (j) {
                        j.errors++;
                    }
                    notScanned++;
                    lastError = ex.getMessage();
                }
            }
            if (!found.isEmpty()) {
                synchronized (j) {
                    j.issues += found.size();
                }
                issueSink.accept(found, e);
            }
            if (!j.cancelRequested && !j.budgetHit && !closed) {
                j.markDone(t.index());
                store.targetDone(j.id, t.index());
            }
            changed(j);
        }
        int skipped;
        synchronized (j) {
            skipped = j.skipped;
        }
        List<String> notes = new ArrayList<>();
        if (skipped > 0) {
            notes.add(skipped + " target(s) skipped by the " + j.profile.name() + " profile");
        }
        if (notScanned > 0) {
            notes.add(notScanned + " target(s) not scanned: " + lastError);
        }
        checkNotes.stream().limit(3).forEach(notes::add);
        return String.join("; ", notes);
    }

    private static List<Issue> runCustomChecks(List<HCheck> checks, CheckEngine engine, Entry e, RequestSender sender,
                                               Job j, Set<String> notes) {
        CheckRun.Outcome o = CheckRun.run(checks, engine, e, sender, j);
        notes.addAll(o.notes());
        return o.issues();
    }

    private String runCrawl(Job j) {
        ScanJob.Crawl c = j.crawl;
        if (c == null) {
            throw new IllegalStateException("Crawl job without a start URL");
        }
        synchronized (j) {
            j.targetsDone = 0; // bir tarama yeniden başlarsa (yeniden açılıştan sonra) başlangıç adresinden yeniden gezer
        }
        CrawlerEngine.crawlBlocking(sender, scope, c.host(), c.port(), c.tls(), c.path(),
                new CrawlerEngine.Options(c.maxPages(), c.maxDepth()), j,
                entry -> crawlEntrySink.accept(entry),
                d -> {
                    if (d.visited()) {
                        synchronized (j) {
                            j.targetsDone++;
                        }
                        changed(j);
                    }
                    Consumer<CrawlerEngine.Discovered> l = crawlListeners.get(j.id);
                    if (l != null) {
                        l.accept(d);
                    }
                });
        return "";
    }

    static String skipReason(ScanProfile p, ScanJob.Target t) {
        String limit = skipReason(p, t.path(), t.request());
        if (limit != null) {
            return limit;
        }
        if (!p.sendsTraffic() && t.response() == null) {
            return "no response to check";
        }
        return null;
    }

    /** Why the profile's skip pattern or body limit keeps a request from being scanned at all, or null. */
    public static String skipReason(ScanProfile p, String path, byte[] request) {
        if (p.skipsPath(path)) {
            return "skip pattern";
        }
        return bodyLength(request) > p.maxBodyBytes() ? "body too large" : null;
    }

    static int bodyLength(byte[] raw) {
        for (int i = 0; i + 1 < raw.length; i++) {
            if (raw[i] == '\n' && raw[i + 1] == '\n') {
                return raw.length - i - 2;
            }
            if (i + 3 < raw.length && raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                return raw.length - i - 4;
            }
        }
        return 0;
    }

    private void changed(Job j) {
        if (closed) {
            return;
        }
        ScanJob s = j.snapshot();
        store.update(s);
        fire(s);
    }

    private void fire(ScanJob s) {
        for (Consumer<ScanJob> l : listeners) {
            try {
                l.accept(s);
            } catch (RuntimeException ex) {
                // a broken listener must not stop a scan
                LOG.log(System.Logger.Level.WARNING, "Scan listener failed", ex);
            }
        }
    }

    /** Live state of one job; it is also the job's {@link ScanControl}. Mutable fields are guarded by {@code this}. */
    private final class Job implements ScanControl {
        final long id;
        final ScanJob.Kind kind;
        final String name;
        final ScanProfile profile;
        final ScanJob.Crawl crawl;
        final long createdMillis;
        final Pattern skip;
        final List<ScanJob.Target> targets;
        final Set<CompletableFuture<?>> inFlight = ConcurrentHashMap.newKeySet();
        ScanJob.State state;
        int targetsTotal;
        int targetsDone;
        long requests;
        int issues;
        int errors;
        int skipped;
        long startedMillis;
        long finishedMillis;
        String message = "";
        boolean onWorker;
        /** Counts against the worker limit right now; guarded by the scheduler's {@code lock}, not by this. */
        boolean slot;
        volatile boolean cancelRequested;
        volatile boolean budgetHit;

        Job(long id, ScanJob.Kind kind, String name, ScanProfile profile, ScanJob.Crawl crawl,
            List<ScanJob.Target> targets, int total, long created) {
            this.id = id;
            this.kind = kind;
            this.name = name;
            this.profile = profile;
            this.crawl = crawl;
            this.targets = new ArrayList<>(targets);
            this.targetsTotal = total;
            this.createdMillis = created;
            this.state = ScanJob.State.QUEUED;
            this.skip = profile.skipPathPattern().isEmpty() ? null : Pattern.compile(profile.skipPathPattern());
        }

        Job(ScanJob s, List<ScanJob.Target> targets) {
            this(s.id(), s.kind(), s.name(), s.profile(), s.crawl(), targets, s.targetsTotal(), s.createdMillis());
            this.state = s.state();
            this.targetsDone = s.targetsDone();
            this.requests = s.requests();
            this.issues = s.issues();
            this.errors = s.errors();
            this.skipped = s.skipped();
            this.startedMillis = s.startedMillis();
            this.finishedMillis = s.finishedMillis();
            this.message = s.message();
        }

        synchronized ScanJob snapshot() {
            return new ScanJob(id, kind, name, profile, state, targetsTotal, targetsDone, requests, issues, errors,
                    skipped, createdMillis, startedMillis, finishedMillis, message, crawl);
        }

        synchronized List<ScanJob.Target> pendingTargets() {
            return targets.stream().filter(t -> !t.done()).toList();
        }

        synchronized void markDone(int index) {
            for (int i = 0; i < targets.size(); i++) {
                if (targets.get(i).index() == index && !targets.get(i).done()) {
                    targets.set(i, targets.get(i).asDone());
                    targetsDone++;
                    return;
                }
            }
        }

        /** Caller holds the monitor. */
        void finish(ScanJob.State s, String msg) {
            state = s;
            message = msg == null ? "" : msg;
            finishedMillis = System.currentTimeMillis();
        }

        void abortInFlight() {
            for (CompletableFuture<?> f : inFlight) {
                f.completeExceptionally(new CancellationException("Scan job cancelled"));
            }
        }

        // ---- ScanControl ----

        @Override
        public <T> CompletableFuture<T> send(String host, Supplier<CompletableFuture<T>> request) {
            synchronized (this) {
                while (true) {
                    if (cancelRequested) {
                        throw new CancellationException("Scan job cancelled");
                    }
                    if (requests >= profile.requestBudget()) {
                        budgetHit = true;
                        throw new BudgetExhaustedException(profile.requestBudget());
                    }
                    if (state != ScanJob.State.RUNNING) {     // paused, or resumed and waiting for a worker slot
                        waitHere(PAUSE_POLL_MS);
                        continue;
                    }
                    // Checked after every wait, right before the request is reserved: a host taken out of Scope
                    // while the job was paused or rate-limited gets nothing.
                    if (!scope.contains(host)) {
                        throw new IllegalStateException("Not in Scope any more, not sent: " + host);
                    }
                    long waitNanos = limiter.tryReserve(host, profile.requestsPerSecond(), profile.burst(),
                            profile.maxConcurrentPerHost());
                    if (waitNanos == 0) {
                        break;
                    }
                    waitHere(Math.max(1, Math.min(RATE_POLL_MAX_MS, (waitNanos + 999_999) / 1_000_000)));
                }
                requests++;
            }
            changed(this);
            CompletableFuture<T> out = new CompletableFuture<>();
            // The host's concurrency slot is given back when the job stops waiting for the request, which on a cancel
            // is at once: a request that was abandoned on the wire must not keep other jobs off the host until the
            // target finally answers or times out.
            AtomicBoolean released = new AtomicBoolean();
            Runnable release = () -> {
                if (released.compareAndSet(false, true)) {
                    limiter.release(host);
                }
            };
            inFlight.add(out);
            CompletableFuture<T> real;
            try {
                real = request.get();
            } catch (RuntimeException e) {
                release.run();
                inFlight.remove(out);
                throw e;
            }
            out.whenComplete((v, err) -> {
                release.run();
                inFlight.remove(out);
            });
            real.whenComplete((v, err) -> {
                if (err != null) {
                    out.completeExceptionally(err);
                } else {
                    out.complete(v);
                }
            });
            if (cancelRequested) {
                out.completeExceptionally(new CancellationException("Scan job cancelled"));
            }
            return out;
        }

        @Override
        public void sleep(long millis) {
            long until = System.nanoTime() + millis * 1_000_000L;
            synchronized (this) {
                long left;
                while (!cancelRequested && (left = until - System.nanoTime()) > 0) {
                    waitHere(Math.max(1, left / 1_000_000L));
                }
            }
        }

        @Override
        public boolean isCancelled() {
            return cancelRequested;
        }

        /** Blocks while the job is paused (or waiting for a slot); returns at once when it is cancelled. */
        synchronized void awaitRunning() {
            while (!cancelRequested && state != ScanJob.State.RUNNING && !closed) {
                waitHere(PAUSE_POLL_MS);
            }
        }

        @Override
        public boolean allows(String method, String path) {
            return profile.allowsMethod(method) && (skip == null || path == null || !skip.matcher(path).find());
        }

        /** Caller holds the monitor; pause/resume/cancel wake it. An interrupt (shutdown) counts as cancel. */
        private void waitHere(long millis) {
            try {
                wait(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cancelRequested = true;
                throw new CancellationException("Scan job interrupted");
            }
        }
    }
}
