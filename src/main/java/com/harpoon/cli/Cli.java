package com.harpoon.cli;

import com.harpoon.browser.CrawlUrls;
import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Finding;
import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.Json;
import com.harpoon.core.PassiveScanner;
import com.harpoon.core.RequestSender;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.SecretScanner;
import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Annotations;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequesterCollections;
import com.harpoon.core.Severity;
import com.harpoon.core.action.ActionDispatcher;
import com.harpoon.core.action.ActionLog;
import com.harpoon.core.action.ActionRequest;
import com.harpoon.core.action.ActionResult;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.Actor;
import com.harpoon.core.action.HeadlessApprovalGate;
import com.harpoon.core.action.NoteAction;
import com.harpoon.core.check.CheckEngine;
import com.harpoon.core.check.CheckRun;
import com.harpoon.core.check.CheckStore;
import com.harpoon.core.check.HCheck;
import com.harpoon.core.scan.ScanProfile;
import com.harpoon.core.scan.ScanScheduler;
import com.harpoon.interop.HarImporter;
import com.harpoon.interop.OpenApiImporter;
import com.harpoon.interop.OpenApiResolver;
import com.harpoon.report.SarifExporter;

import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.Comparator;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The headless entry point behind {@code harpoon run}. It loads a {@link Plan}, builds a real {@link Engine} (no
 * JavaFX is referenced anywhere on this path), runs the ordered steps by reusing the same engines the UI uses, prints
 * machine-readable NDJSON progress on stdout and a human log on stderr, and returns a deterministic exit code:
 *
 * <ul>
 *   <li>{@code 0} — ran to completion, no policy breach.</li>
 *   <li>{@code 1} — a finding at or above {@code --fail-on} exists.</li>
 *   <li>{@code 2} — usage or plan/config error (nothing ran).</li>
 *   <li>{@code 3} — a runtime error during the run, or an {@code action} step that was denied or failed (partial
 *       artifacts are still written).</li>
 * </ul>
 *
 * <p>{@code action} steps go through the same {@link ActionDispatcher} as every other caller, as the CLI actor:
 * policy, scope, caps, the approval gate and the {@code actions.db} audit trail. There is nobody to ask in a headless
 * run, so the gate is a {@link HeadlessApprovalGate} built from {@code --auto-approve}; without that option every
 * action is denied.
 *
 * <p>{@link Cli#run} is pure of {@code System.exit} so tests can assert the code; {@link Main} wraps it.
 */
public final class Cli {

    static final String USAGE = """
            Usage: harpoon run --plan <plan.json> (--project <dir> | --temp-project) [--fail-on <high|medium|low|info>] [--auto-approve <TYPE,TYPE>] [--dry-run]
              --plan <file>     the run plan (JSON)
              --project <dir>   project folder for history/findings/CA
              --temp-project    use a throwaway project folder
              --fail-on <sev>   exit 1 if a finding at or above this severity exists
              --auto-approve <TYPE,TYPE>
                                action types the plan's "action" steps may run without a prompt
                                (e.g. ADD_NOTE,CREATE_REQUESTER_TAB); without it every action is denied
              --dry-run         print the resolved plan and exit""";

    private static final long POLITE_DELAY_MS = 150;
    /** How long the shutdown hook waits for the run loop to finish its remaining non-traffic steps after a cancel. */
    static final long SHUTDOWN_GRACE_MS = 30_000;

    private Cli() {
    }

    /**
     * The CLI keeps its CA, logs and approvals in the project folder; only the TLS profile passwords are read from
     * the app's data folder ({@code appDataDir}), where the GUI writes them.
     */
    static Engine openEngine(Path projectDir, Path appDataDir) throws Exception {
        return new Engine(projectDir, projectDir, appDataDir, e -> { });
    }

    /** Runs the CLI and returns the exit code. {@code out} gets NDJSON; {@code err} gets the human log. */
    public static int run(String[] args, PrintStream out, PrintStream err) {
        Args a;
        try {
            a = Args.parse(args);
        } catch (Args.UsageException e) {
            err.println(e.getMessage());
            err.println(USAGE);
            return 2;
        }
        if (a.help) {
            err.println(USAGE);
            return 0;
        }
        if (a.planFile == null) {
            err.println("error: --plan is required");
            err.println(USAGE);
            return 2;
        }
        Plan plan;
        try {
            plan = Plan.parse(Files.readAllBytes(a.planFile), a.planFile.getFileName().toString());
        } catch (Plan.PlanException e) {
            err.println("plan error: " + e.getMessage());
            return 2;
        } catch (Exception e) {
            err.println("cannot read plan: " + e.getMessage());
            return 2;
        }
        Severity failOn = a.failOn != null ? a.failOn : plan.failOn();

        if (a.dryRun) {
            emit(out, resolved(plan, failOn, a));
            return 0;
        }

        Path project;
        try {
            if (a.tempProject) {
                project = Files.createTempDirectory("harpoon-cli");
            } else if (a.project != null) {
                project = a.project;
                Files.createDirectories(project);
            } else {
                err.println("error: --project or --temp-project is required");
                err.println(USAGE);
                return 2;
            }
        } catch (Exception e) {
            err.println("cannot prepare project folder: " + e.getMessage());
            return 3;
        }
        return new Runner(out, err, plan, failOn, project, a.autoApprove, a.tempProject).execute();
    }

    // ---- the run ----

    private static final class Runner {
        private final PrintStream out;
        private final PrintStream err;
        private final Plan plan;
        private final Severity failOn;
        private final Path projectDir;
        private final List<Entry> collected = new ArrayList<>();
        private final BudgetControl budget;
        private final Set<ActionType> autoApprove;
        /** True for {@code --temp-project}: the folder (and its CA key) is deleted when the run ends. */
        private final boolean tempProject;
        /** Built by the first action step; a plan without one never opens actions.db. */
        private ActionDispatcher dispatcher;
        private long lastActionNanos;

        Runner(PrintStream out, PrintStream err, Plan plan, Severity failOn, Path projectDir,
               Set<ActionType> autoApprove, boolean tempProject) {
            this.autoApprove = autoApprove;
            this.out = out;
            this.err = err;
            this.plan = plan;
            this.failOn = failOn;
            this.projectDir = projectDir;
            this.tempProject = tempProject;
            this.budget = new BudgetControl(POLITE_DELAY_MS, plan.requestBudget());
        }

        int execute() {
            Engine engine;
            try {
                engine = openEngine(projectDir, Engine.defaultDataDir());
            } catch (Exception e) {
                err.println("failed to start engine: " + e.getMessage());
                return 3;
            }
            // The shutdown hook cancels the run, then waits (bounded) for the run loop to finish so passive-scan and
            // export steps still run, plan.end is emitted and the engine is closed. It never waits on itself: the
            // main thread counts the latch down from the finally block below.
            CountDownLatch finished = new CountDownLatch(1);
            Thread hook = new Thread(() -> {
                budget.cancel();
                try {
                    finished.await(SHUTDOWN_GRACE_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }, "harpoon-cli-sigint");
            Runtime.getRuntime().addShutdownHook(hook);
            boolean runtimeError = false;
            try {
                emit(out, event("plan.start", "steps", plan.steps().size(), "project", projectDir.toString(),
                        "requestBudget", plan.requestBudget(), "failOn", failOn == null ? null : failOn.label()));
                waitFindingsLoaded(engine);
                for (int i = 0; i < plan.steps().size(); i++) {
                    Plan.Step step = plan.steps().get(i);
                    emit(out, event("step.start", "index", i, "type", step.type()));
                    err.println("[step " + i + "] " + step.type());
                    budget.beginStep();   // a previous step's timeout must not carry into this one
                    ScheduledExecutorService watchdog = armTimeout(step);
                    try {
                        String detail = runStep(engine, step);
                        emit(out, event("step.end", "index", i, "type", step.type(), "status", stepStatus(),
                                "detail", detail));
                    } catch (CancellationException ce) {
                        String st = stepStatus();
                        emit(out, event("step.end", "index", i, "type", step.type(), "status", st,
                                "detail", stoppedDetail(st)));
                    } catch (ActionRefused refused) {
                        // An action that did not run is a failed step, never a silent skip.
                        runtimeError = true;
                        emit(out, event("step.end", "index", i, "type", step.type(), "status",
                                refused.denied ? "denied" : "error", "detail", refused.getMessage()));
                        err.println("  " + (refused.denied ? "denied: " : "error: ") + refused.getMessage());
                    } catch (RuntimeException | Error se) {
                        // An Error too (an import that does not fit the heap): it must end as exit 3 with a plan.end, not as 1.
                        runtimeError = true;
                        String msg = se.getMessage() == null ? se.getClass().getSimpleName() : se.getMessage();
                        emit(out, event("step.end", "index", i, "type", step.type(), "status", "error", "detail", msg));
                        err.println("  error: " + msg);
                    } finally {
                        watchdog.shutdownNow();
                    }
                }
                engine.findings.flush();
                Map<Severity, Integer> counts = severityCounts(engine.findings.all());
                boolean policyBreach = reachesFailOn(engine.findings.all());
                boolean cancelled = budget.isCancelledGlobally();
                int exit = cancelled || runtimeError ? 3 : (policyBreach ? 1 : 0);
                String status = cancelled ? "cancelled" : (runtimeError ? "error" : (policyBreach ? "fail-on" : "ok"));
                emit(out, event("plan.end", "status", status, "exit", exit, "requests", budget.used(),
                        "budgetExhausted", budget.budgetExhausted(), "findings", countsMap(counts)));
                err.println("done: " + status + " (exit " + exit + ", " + budget.used() + " requests)");
                return exit;
            } finally {
                try {
                    Runtime.getRuntime().removeShutdownHook(hook);
                } catch (IllegalStateException ignored) {
                    // already shutting down
                }
                if (dispatcher != null) {
                    dispatcher.close();   // writes the queued audit rows and closes actions.db
                }
                try {
                    engine.close();
                } catch (Exception ignored) {
                    // best effort
                }
                if (tempProject) {
                    deleteRecursively(projectDir);   // the throwaway folder holds a CA private key: do not leave it
                }
                // Release the shutdown hook only now that artifacts are written and the engine is closed.
                finished.countDown();
            }
        }

        private ScheduledExecutorService armTimeout(Plan.Step step) {
            ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "harpoon-cli-timeout");
                t.setDaemon(true);
                return t;
            });
            if (step.timeoutMs() > 0) {
                // Step-scoped: this stops only the current step; the next step clears it with beginStep().
                s.schedule(budget::timeoutStep, step.timeoutMs(), TimeUnit.MILLISECONDS);
            }
            return s;
        }

        /** The status for a step, from the budget signals: a cancel outranks a timeout outranks budget exhaustion. */
        private String stepStatus() {
            if (budget.isCancelledGlobally()) {
                return "cancelled";
            }
            if (budget.stepTimedOut()) {
                return "timeout";
            }
            if (budget.stepBudgetHit()) {
                return "budget-exhausted";
            }
            return "ok";
        }

        private String runStep(Engine engine, Plan.Step step) {
            return switch (step) {
                case Plan.Scope s -> {
                    for (String rule : s.rules()) {
                        engine.scope.add(rule);
                    }
                    yield "added " + s.rules().size() + " scope rule(s)";
                }
                case Plan.Import s -> runImport(engine, s);
                case Plan.Crawl s -> runCrawl(engine, s);
                case Plan.PassiveScan s -> runPassive(engine, s);
                case Plan.ActiveScan s -> runActive(engine, s);
                case Plan.Export s -> runExport(engine, s);
                case Plan.Wait s -> {
                    budget.sleep(s.ms());
                    yield "waited " + s.ms() + " ms";
                }
                case Plan.Action s -> runAction(engine, s);
            };
        }

        // ---- action steps: everything goes through the dispatcher ----

        private String runAction(Engine engine, Plan.Action s) {
            Entry target = resolveTarget(engine, s.target());
            ActionDispatcher d = dispatcher(engine);
            paceActions(d);
            ActionRequest request = ActionRequest.of(Actor.CLI, s.action(),
                    "plan step: " + s.action().label() + " on " + s.target(), target, s.params());
            ActionResult result;
            try {
                result = d.submit(request).get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CancellationException("interrupted");
            } catch (Exception e) {
                throw new RuntimeException("action " + s.action().name() + " could not be submitted: " + e.getMessage());
            } finally {
                lastActionNanos = System.nanoTime();
            }
            String message = result.status() == ActionResult.Status.DENIED_APPROVAL
                    ? s.action().name() + " is not in --auto-approve, so it was denied and nothing was executed"
                    + " (re-run with --auto-approve " + s.action().name() + " to allow it)"
                    : result.message();
            emit(out, event("action", "action", s.action().name(), "actor", Actor.CLI.name(), "status",
                    result.status().name(), "auditId", result.id(), "detail", message));
            if (!result.executed()) {
                throw new ActionRefused(result.denied(),
                        "action " + s.action().name() + " " + result.status().name() + ": " + message);
            }
            return s.action().name() + ": " + message;
        }

        private ActionDispatcher dispatcher(Engine engine) {
            if (dispatcher == null) {
                ActionDispatcher d = ActionDispatcher.withDefaultPolicies(new HeadlessApprovalGate(autoApprove),
                        ActionLog.open(projectDir.resolve(ActionLog.FILE_NAME)), engine.scope, engine.scopeGuard);
                d.register(ActionType.ADD_NOTE, this::addNote);
                d.register(ActionType.CREATE_REQUESTER_TAB, request -> createRequesterTab(engine, request));
                dispatcher = d;
            }
            return dispatcher;
        }

        /** The CLI policy has a rate cap; consecutive plan steps wait it out instead of being denied by it. */
        private void paceActions(ActionDispatcher d) {
            double perSecond = d.policyFor(Actor.CLI).maxPerSecond();
            if (perSecond <= 0 || lastActionNanos == 0) {
                return;
            }
            long waitNanos = (long) (1_000_000_000L / perSecond) - (System.nanoTime() - lastActionNanos);
            if (waitNanos > 0) {
                budget.sleep(TimeUnit.NANOSECONDS.toMillis(waitNanos) + 5);
            }
        }

        /** There is no window: the note goes straight into the project's annotations file. */
        private String addNote(ActionRequest request) {
            Entry t = request.target();
            if (t == null || t.id() <= 0) {
                throw new IllegalArgumentException("ADD_NOTE needs a stored history entry (select it with target.id"
                        + " or a host that is in the project's history)");
            }
            Path file = projectDir.resolve(ANNOTATIONS_FILE);
            Annotations annotations = Annotations.loadOrCreate(file);
            String done = NoteAction.apply(annotations, request);
            annotations.save(file);
            // save() is best-effort and swallows I/O errors; an action must not report a note that is not on disk.
            if (!Annotations.loadOrCreate(file).get(t.id()).equals(annotations.get(t.id()))) {
                throw new IllegalStateException("could not write " + file);
            }
            return done + " in " + ANNOTATIONS_FILE;
        }

        /** There is no window: the request is saved as a tab in the project's Requester collections store. */
        private String createRequesterTab(Engine engine, ActionRequest request) throws Exception {
            Entry t = request.target();
            byte[] wire = t == null ? null : t.request();
            if (wire == null || wire.length == 0) {
                throw new IllegalArgumentException("CREATE_REQUESTER_TAB needs a target entry with a request");
            }
            RequesterCollections store = engine.requesterCollections;
            long deadline = System.currentTimeMillis() + 10_000;
            while (!store.isLoaded()) {
                if (System.currentTimeMillis() > deadline) {
                    throw new IllegalStateException("the Requester collections store did not load");
                }
                Thread.sleep(20);
            }
            String collection = request.paramOr("collection", DEFAULT_COLLECTION).strip();
            if (collection.isEmpty()) {
                collection = DEFAULT_COLLECTION;
            }
            int index = -1;
            List<RequesterCollections.Collection> all = store.collections();
            for (int i = 0; i < all.size() && index < 0; i++) {
                if (all.get(i).name().equals(collection)) {
                    index = i;
                }
            }
            if (index < 0) {
                index = store.addCollection(collection);
            }
            String name = request.paramOr("name", "").strip();
            if (name.isEmpty()) {
                name = RawHttp.firstLine(wire);
            }
            if (name.length() > 120) {
                name = name.substring(0, 120);
            }
            store.addTab(index, new RequesterCollections.Tab(name, t.host(), t.port(), t.tls(), false, wire, List.of()));
            store.flush();
            return "saved as a Requester tab in collection \"" + store.collections().get(index).name() + "\"";
        }

        /** Finds the exchange a plan's target selector names; a selector that matches nothing fails the step. */
        private Entry resolveTarget(Engine engine, Plan.Target target) {
            try {
                if (target.id() > 0) {
                    Entry found = engine.history.getPreview(target.id()).get(30, TimeUnit.SECONDS) == null ? null
                            : engine.history.getFull(target.id()).get(30, TimeUnit.SECONDS);
                    if (found == null) {
                        throw new RuntimeException("action target: no history entry #" + target.id());
                    }
                    return found;
                }
                long after = 0;
                while (true) {
                    List<Entry> page = engine.history.page(after, 500, HistoryStore.Filter.ALL)
                            .get(30, TimeUnit.SECONDS);
                    if (page.isEmpty()) {
                        break;
                    }
                    for (Entry e : page) {
                        if (matches(target, e)) {
                            return engine.history.getFull(e.id()).get(30, TimeUnit.SECONDS);
                        }
                    }
                    after = page.get(page.size() - 1).id();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CancellationException("interrupted");
            } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException e) {
                throw new RuntimeException("action target: cannot read the project history: " + e.getMessage());
            }
            for (Entry e : collected) {
                if (matches(target, e)) {
                    return e;
                }
            }
            throw new RuntimeException("action target: nothing matches " + target);
        }

        private static boolean matches(Plan.Target target, Entry e) {
            return e.host() != null && e.host().equalsIgnoreCase(target.host())
                    && (target.method() == null || target.method().equalsIgnoreCase(e.method()))
                    && (target.path() == null || target.path().equals(e.path()));
        }

        private String runImport(Engine engine, Plan.Import s) {
            if (s.format().equals("openapi")) {
                return runOpenApiImport(s);
            }
            List<Entry> entries;
            try {
                entries = HarImporter.read(Path.of(s.file()));
            } catch (Exception e) {
                throw new RuntimeException("HAR import failed: " + e.getMessage());
            }
            collected.addAll(entries);
            return "imported " + entries.size() + " request(s) from " + s.file();
        }

        /**
         * Turns every operation of an OpenAPI document into one request (no response) for the later scan steps.
         * Parameters use the document's examples; required ones without an example get a visible placeholder.
         * Nothing is sent here: the scan steps send, through the scope guard.
         */
        private String runOpenApiImport(Plan.Import s) {
            OpenApiImporter.Document doc;
            try {
                doc = OpenApiImporter.read(Path.of(s.file()));
            } catch (Exception e) {
                throw new RuntimeException("OpenAPI import failed: " + e.getMessage());
            }
            String server = s.server();
            if (server == null) {
                server = doc.servers().stream().map(OpenApiImporter.Server::url)
                        .filter(u -> u.startsWith("http://") || u.startsWith("https://"))
                        .findFirst()
                        .orElseThrow(() -> new RuntimeException("OpenAPI import: " + s.file()
                                + " has no absolute http(s) server URL; add \"server\" to the import step"));
            }
            int imported = 0;
            int needValues = 0;
            int failed = 0;
            for (OpenApiImporter.Operation op : doc.operations()) {
                try {
                    OpenApiImporter.RequestBody body = op.bodies().isEmpty() ? null : op.bodies().get(0);
                    OpenApiResolver.Request r = OpenApiResolver.resolve(op, server, Map.of(), body, null);
                    collected.add(r.entry());
                    imported++;
                    if (r.warnings().stream().anyMatch(w -> w.startsWith("Fill required"))) {
                        needValues++;
                    }
                } catch (RuntimeException e) {
                    failed++;
                    err.println("  skipped " + op.method() + " " + op.pathTemplate() + ": " + e.getMessage());
                }
            }
            return "imported " + imported + " operation(s) from " + s.file() + " for " + server
                    + (needValues > 0 ? "; " + needValues + " use placeholders for required values without examples" : "")
                    + (failed > 0 ? "; " + failed + " skipped" : "");
        }

        private String runCrawl(Engine engine, Plan.Crawl s) {
            URI uri = URI.create(s.url());
            boolean tls = "https".equalsIgnoreCase(uri.getScheme());
            String host = CrawlUrls.host(uri);
            if (host == null) {
                throw new RuntimeException("crawl url has no host: " + s.url());
            }
            int port = CrawlUrls.port(uri);
            String path = uri.getRawPath() == null || uri.getRawPath().isBlank() ? "/" : uri.getRawPath();
            if (uri.getRawQuery() != null) {
                path += "?" + uri.getRawQuery();
            }
            RequestSender sender = engine.senderFor(ScopeGuard.Source.CRAWLER);
            int[] pages = {0};
            CrawlerEngine.crawlBlocking(sender, engine.scope, host, port, tls, path,
                    new CrawlerEngine.Options(s.maxPages(), s.maxDepth()), budget,
                    entry -> {
                        collected.add(entry);
                        pages[0]++;
                    },
                    discovered -> { });
            return "crawled " + pages[0] + " page(s) from " + host;
        }

        /** The enabled custom checks of the project; a file that does not load is named, never silently left out. */
        private List<HCheck> customChecks(String step, boolean wanted) {
            if (!wanted) {
                return List.of();
            }
            CheckStore store = CheckStore.discover(projectDir);
            for (CheckStore.Loaded l : store.all()) {
                if (!l.ok()) {
                    emit(out, event("warning", "step", step, "detail", "custom check not loaded: " + l.error()));
                    err.println("  warning: custom check not loaded: " + l.error());
                }
            }
            return store.enabled();
        }

        private List<Issue> runChecks(List<HCheck> checks, Entry entry, RequestSender sender, Set<String> notes) {
            CheckRun.Outcome o = CheckRun.run(checks, new CheckEngine(), entry, sender, budget);
            for (String note : o.notes()) {
                if (notes.add(note)) {
                    err.println("  custom check " + note);
                }
            }
            return o.issues();
        }

        private String runPassive(Engine engine, Plan.PassiveScan s) {
            int before = engine.findings.all().size();
            List<HCheck> checks = customChecks(s.type(), s.customChecks());
            Set<String> notes = new HashSet<>();
            for (Entry entry : List.copyOf(collected)) {
                List<Issue> issues = new ArrayList<>(PassiveScanner.scan(entry));
                issues.addAll(SecretScanner.scan(entry));
                issues.addAll(runChecks(checks, entry, null, notes));
                ingest(engine, issues, entry);
            }
            engine.findings.flush();
            return "passive scan added " + (engine.findings.all().size() - before) + " finding(s)";
        }

        private String runActive(Engine engine, Plan.ActiveScan s) {
            ScanProfile profile = ScanProfile.byId(s.profile());
            int before = engine.findings.all().size();
            RequestSender sender = engine.senderFor(ScopeGuard.Source.SCANNER);
            int skipped = 0;
            int failed = 0;
            List<HCheck> checks = customChecks(s.type(), s.customChecks());
            Set<String> notes = new HashSet<>();
            ActiveScanner scanner = new ActiveScanner(sender, engine.scope)
                    .withExtendedInsertionPoints(profile.extendedInsertionPoints());
            for (Entry entry : List.copyOf(collected)) {
                if (budget.isCancelled()) {
                    break;
                }
                if (engine.scope.isEmpty() || !engine.scope.contains(entry.host())) {
                    continue;   // out of scope: the scanner would refuse anyway
                }
                String skip = ScanScheduler.skipReason(profile, entry.path(), entry.request());
                if (skip != null) {
                    skipped++;      // for example a logout URL under the authenticated profile
                    continue;
                }
                try {
                    ingest(engine, scanner.scanBlocking(entry, budget, profile.methods(), profile.oobWaitMillis()), entry);
                    if (!checks.isEmpty()) {
                        ingest(engine, runChecks(checks, entry, profile.sendsTraffic() ? sender : null, notes), entry);
                    }
                } catch (IllegalStateException e) {
                    failed++;
                    err.println("  not scanned: " + entry.method() + " " + entry.url() + ": " + e.getMessage());
                }
            }
            engine.findings.flush();
            return "active scan (" + profile.name() + ") added " + (engine.findings.all().size() - before)
                    + " finding(s)"
                    + (skipped > 0 ? "; " + skipped + " request(s) skipped by the profile" : "")
                    + (failed > 0 ? "; " + failed + " request(s) not scanned (no answer or out of scope)" : "");
        }

        private String runExport(Engine engine, Plan.Export s) {
            engine.findings.flush();
            List<Finding> findings = engine.findings.all();
            String content = switch (s.format()) {
                case "json" -> IssueExport.findingsToJson(findings);
                case "csv" -> IssueExport.findingsToCsv(findings);
                case "sarif" -> SarifExporter.export(findings, false);
                default -> throw new RuntimeException("unknown export format: " + s.format());
            };
            Path target = Path.of(s.file());
            if (!target.isAbsolute()) {
                // A relative export path must stay inside the project folder: reject "../escape" after normalising.
                Path base = projectDir.toAbsolutePath().normalize();
                Path resolved = base.resolve(s.file()).normalize();
                if (!resolved.startsWith(base)) {
                    throw new RuntimeException("export path escapes the project folder: " + s.file()
                            + " (use a path inside the project, or an absolute path)");
                }
                target = resolved;
                if (tempProject) {
                    // The throwaway project is deleted at the end of the run, taking this artifact with it.
                    emit(out, event("warning", "step", "export", "detail",
                            "relative export path \"" + s.file() + "\" is written inside the temporary project and"
                            + " removed with it; use an absolute path to keep the artifact"));
                    err.println("  warning: relative export \"" + s.file() + "\" is removed with --temp-project; "
                            + "use an absolute path to keep it");
                }
            }
            try {
                if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                }
                Files.writeString(target, content);
            } catch (Exception e) {
                throw new RuntimeException("export failed: " + e.getMessage());
            }
            emit(out, event("artifact", "path", target.toString(), "format", s.format(), "findings", findings.size()));
            return "wrote " + findings.size() + " finding(s) as " + s.format() + " to " + target;
        }

        private void ingest(Engine engine, List<Issue> issues, Entry source) {
            for (Issue issue : issues) {
                var ingested = engine.findings.ingest(issue, source);
                if (ingested != null && ingested.created()) {
                    emit(out, event("finding", "severity", issue.severity().label(), "title", issue.title(),
                            "host", issue.host(), "path", issue.path()));
                }
            }
        }

        private boolean reachesFailOn(List<Finding> findings) {
            if (failOn == null) {
                return false;
            }
            return findings.stream().anyMatch(f -> f.severity().ordinal() <= failOn.ordinal());
        }
    }

    // ---- helpers ----

    private static final String ANNOTATIONS_FILE = "annotations.txt";
    /** The Requester collection CLI-created tabs go to unless the step names another. */
    private static final String DEFAULT_COLLECTION = "CLI";

    /** An action step that did not execute: denied at a gate, not wired, or failed in its handler. */
    private static final class ActionRefused extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final boolean denied;

        ActionRefused(boolean denied, String message) {
            super(message);
            this.denied = denied;
        }
    }

    /** Human detail for a step that stopped early (threw a {@link CancellationException}). */
    private static String stoppedDetail(String status) {
        return switch (status) {
            case "timeout" -> "step timed out";
            case "budget-exhausted" -> "request budget exhausted";
            case "cancelled" -> "run cancelled";
            default -> "stopped";
        };
    }

    /** Best-effort recursive delete of the throwaway {@code --temp-project} folder (it holds the run's CA key). */
    private static void deleteRecursively(Path root) {
        try {
            if (!Files.exists(root)) {
                return;
            }
            try (var walk = Files.walk(root)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                    try {
                        Files.deleteIfExists(p);
                    } catch (Exception ignored) {
                        // a locked file is left behind rather than failing the run
                    }
                });
            }
        } catch (Exception ignored) {
            // best effort: never let cleanup change the run's outcome
        }
    }

    private static void waitFindingsLoaded(Engine engine) {
        long deadline = System.currentTimeMillis() + 10_000;
        while (!engine.findings.isLoaded() && System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static Map<Severity, Integer> severityCounts(List<Finding> findings) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Finding f : findings) {
            counts.merge(f.severity(), 1, Integer::sum);
        }
        return counts;
    }

    private static Map<String, Object> countsMap(Map<Severity, Integer> counts) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            m.put(s.label().toLowerCase(Locale.ROOT), counts.getOrDefault(s, 0));
        }
        return m;
    }

    private static Map<String, Object> resolved(Plan plan, Severity failOn, Args a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("event", "plan.resolved");
        m.put("project", a.tempProject ? "(temp)" : String.valueOf(a.project));
        m.put("failOn", failOn == null ? null : failOn.label());
        m.put("requestBudget", plan.requestBudget());
        m.put("autoApprove", a.autoApprove.stream().map(Enum::name).toList());
        List<Map<String, Object>> steps = new ArrayList<>();
        for (Plan.Step s : plan.steps()) {
            Map<String, Object> step = new LinkedHashMap<>();
            step.put("type", s.type());
            step.put("timeoutMs", s.timeoutMs());
            // The resolved plan shows every field the step will actually run with, not just type/timeoutMs.
            switch (s) {
                case Plan.Scope scope -> step.put("rules", scope.rules());
                case Plan.Import imp -> {
                    step.put("format", imp.format());
                    step.put("file", imp.file());
                    if (imp.server() != null) {
                        step.put("server", imp.server());
                    }
                }
                case Plan.Crawl crawl -> {
                    step.put("url", crawl.url());
                    step.put("maxPages", crawl.maxPages());
                    step.put("maxDepth", crawl.maxDepth());
                }
                case Plan.ActiveScan scan -> {
                    step.put("profile", scan.profile());
                    step.put("customChecks", scan.customChecks());
                }
                case Plan.Export export -> {
                    step.put("format", export.format());
                    step.put("file", export.file());
                }
                case Plan.Wait wait -> step.put("ms", wait.ms());
                case Plan.Action action -> {
                    step.put("action", action.action().name());
                    step.put("target", action.target().toString());
                    step.put("params", action.params());
                    step.put("autoApproved", a.autoApprove.contains(action.action()));
                }
                case Plan.PassiveScan scan -> step.put("customChecks", scan.customChecks());
            }
            steps.add(step);
        }
        m.put("steps", steps);
        return m;
    }

    private static Map<String, Object> event(String name, Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("event", name);
        m.put("ts", System.currentTimeMillis());
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            m.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return m;
    }

    private static void emit(PrintStream out, Map<String, Object> event) {
        // ASCII only: with LC_ALL=C (common in CI) the stream would turn other characters in a path or message into '?'
        String json = Json.write(event);
        StringBuilder line = new StringBuilder(json.length());
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c < 0x7F) {
                line.append(c);
            } else {
                line.append(String.format("\\u%04x", (int) c));
            }
        }
        out.println(line);
    }

    /** Parsed command line. */
    static final class Args {
        Path planFile;
        Path project;
        Severity failOn;
        /** Action types named in {@code --auto-approve}; empty means every action step is denied. */
        final Set<ActionType> autoApprove = EnumSet.noneOf(ActionType.class);
        boolean dryRun;
        boolean tempProject;
        boolean help;

        static final class UsageException extends RuntimeException {
            private static final long serialVersionUID = 1L;

            UsageException(String message) {
                super(message);
            }
        }

        static Args parse(String[] argv) {
            Args a = new Args();
            if (argv.length == 0) {
                a.help = true;
                return a;
            }
            int i = 0;
            if (argv[0].equals("-h") || argv[0].equals("--help")) {
                a.help = true;
                return a;
            }
            if (!argv[0].equals("run")) {
                throw new UsageException("error: unknown command \"" + argv[0] + "\" (expected: run)");
            }
            i = 1;
            while (i < argv.length) {
                String arg = argv[i++];
                switch (arg) {
                    case "--plan" -> a.planFile = Path.of(requireValue(argv, i++, arg));
                    case "--project" -> a.project = Path.of(requireValue(argv, i++, arg));
                    case "--fail-on" -> a.failOn = severity(requireValue(argv, i++, arg));
                    case "--auto-approve" -> a.autoApprove.addAll(actionTypes(requireValue(argv, i++, arg)));
                    case "--dry-run" -> a.dryRun = true;
                    case "--temp-project" -> a.tempProject = true;
                    case "-h", "--help" -> a.help = true;
                    default -> throw new UsageException("error: unknown option \"" + arg + "\"");
                }
            }
            return a;
        }

        private static String requireValue(String[] argv, int index, String flag) {
            if (index >= argv.length) {
                throw new UsageException("error: " + flag + " needs a value");
            }
            return argv[index];
        }

        /** A name that is not an action type is an error: a typo must not quietly approve less than was asked. */
        private static Set<ActionType> actionTypes(String list) {
            Set<ActionType> out = EnumSet.noneOf(ActionType.class);
            for (String name : list.split(",", -1)) {
                ActionType type = Plan.actionTypeByName(name);
                if (type == null) {
                    throw new UsageException("error: --auto-approve: unknown action type \"" + name.trim()
                            + "\" (known: " + Plan.knownActionTypes() + ")");
                }
                out.add(type);
            }
            return out;
        }

        private static Severity severity(String s) {
            return switch (s.trim().toLowerCase(Locale.ROOT)) {
                case "high" -> Severity.HIGH;
                case "medium" -> Severity.MEDIUM;
                case "low" -> Severity.LOW;
                case "info" -> Severity.INFO;
                default -> throw new UsageException("error: --fail-on must be high, medium, low or info");
            };
        }
    }
}
