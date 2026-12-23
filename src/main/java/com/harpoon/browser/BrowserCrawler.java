package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.*;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Consumer;

/** Click-free, bounded BFS. Every allowed browser exchange flows through the existing Harpoon proxy. */
public final class BrowserCrawler implements AutoCloseable {
    public record Options(int maxPages, int maxDepth, boolean sameOrigin, boolean submitForms, int delayMillis,
                          int idleMillis, int pageTimeoutMillis, String executable, List<CookieJar.Cookie> cookies) {
        public Options {
            maxPages = Math.clamp(maxPages, 1, 300); maxDepth = Math.clamp(maxDepth, 0, 3);
            delayMillis = Math.clamp(delayMillis, 250, 10_000); idleMillis = Math.clamp(idleMillis, 250, 2000);
            pageTimeoutMillis = Math.clamp(pageTimeoutMillis, 1000, 30_000);
            cookies = List.copyOf(cookies);
        }
    }
    private static final int MAX_DISCOVERED = 10_000;
    /** A target whose pages all keep polling is broken for this crawl; stop instead of burning maxPages * pageTimeout. */
    static final int MAX_CONSECUTIVE_TIMEOUTS = 5;
    private static final String DOM = """
            JSON.stringify({url:location.href,
              links:Array.from(document.querySelectorAll('a[href],area[href],iframe[src],script[src]')).slice(0,500)
                .map(e=>e.href||e.src),
              forms:Array.from(document.forms).slice(0,50).map((f,index)=>({index,action:f.action,method:f.method}))})
            """;
    /*
     * Fetch interception never sees WebSocket/WebTransport/WebRTC, and Chromium ignores both
     * Network.setBlockedURLs for ws:// and a CSP added via Fetch.continueResponse. So the APIs are removed
     * before any page script runs; a WebSocket that still gets created stops the crawl (fail closed).
     */
    static final String BLOCK_UNGATED_APIS = """
            (() => {
              const deny = name => function () { throw new DOMException(name + ' is disabled during a Harpoon browser crawl.', 'SecurityError'); };
              for (const name of ['WebSocket', 'WebSocketStream', 'WebTransport', 'Worker', 'SharedWorker', 'RTCPeerConnection', 'webkitRTCPeerConnection']) {
                try { if (name in globalThis) Object.defineProperty(globalThis, name, { value: deny(name), writable: false, configurable: false }); } catch (e) { }
              }
              try {
                if (globalThis.navigator && navigator.serviceWorker)
                  Object.defineProperty(navigator.serviceWorker, 'register', { value: () => Promise.reject(new DOMException('Service workers are disabled during a Harpoon browser crawl.', 'SecurityError')) });
              } catch (e) { }
            })();
            """;
    private record Page(URI url, int depth) { }
    private final Scope scope;
    private final ScopeGuard guard;
    private final URI seed;
    private final Options options;
    private final Consumer<CrawlerEngine.Discovered> listener;
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final AtomicInteger requestCount = new AtomicInteger(), pageCount = new AtomicInteger();
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();
    private final AtomicInteger paused = new AtomicInteger();
    private final AtomicLong lastActivity = new AtomicLong();
    private final Set<String> observed = ConcurrentHashMap.newKeySet();
    private final Map<String, Integer> statuses = new ConcurrentHashMap<>();
    private final ExecutorService requests = Executors.newSingleThreadExecutor(Thread.ofVirtual().name("browser-crawl-gate").factory());
    private final Map<String, Long> lastHostSend = new HashMap<>();
    private final Set<String> discovered = new HashSet<>();
    private final Set<String> queued = new HashSet<>();
    private final Deque<Page> queue = new ArrayDeque<>();
    private volatile CrawlTransport transport;
    private volatile BrowserLauncher launcher;
    private volatile String session;
    private String primaryTarget;
    private String mainFrame;
    private volatile URI navigationUrl;
    private volatile boolean submittingForm;
    private volatile Thread runner;
    private volatile int depth;
    private int consecutiveTimeouts;
    private volatile String fatal;
    /** Bumped on every navigation and timeout recovery; a request paused under an older value belongs to a dead page. */
    private final AtomicInteger generation = new AtomicInteger();
    private final List<String> timedOut = new CopyOnWriteArrayList<>();
    private Runnable unsubscribe = () -> { };

    public BrowserCrawler(Scope scope, ScopeGuard guard, URI seed, Options options, Consumer<CrawlerEngine.Discovered> listener) {
        this.scope = scope; this.guard = guard; this.options = options; this.listener = listener;
        this.seed = CrawlUrls.normalize(seed, seed.toString()).orElseThrow(() -> new IllegalArgumentException("Invalid HTTP(S) start URL."));
        if (!CrawlUrls.allowed(this.seed, this.seed, scope, true)) throw new IllegalArgumentException("Add the start host to Scope before crawling.");
    }
    /** Blocking worker entry point. The browser and its temporary profile are owned exclusively by this run. */
    public void run(CertAuthority ca, int proxyPort) throws Exception {
        runner = Thread.currentThread();
        try {
            check();
            launcher = new BrowserLauncher(ca);
            var plan = launcher.prepareHeadless(options.executable(), proxyPort);
            check(); launcher.launch(plan, plan.command());
            var active = plan.profile().resolve("DevToolsActivePort");
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            List<String> lines = List.of();
            while (System.nanoTime() < until) {
                check();
                if (Files.exists(active)) {
                    lines = Files.readAllLines(active);
                    if (lines.size() >= 2) break;
                }
                Thread.sleep(50);
            }
            if (lines.size() < 2 || !lines.get(0).matches("[0-9]{1,5}") || !lines.get(1).startsWith("/devtools/browser/"))
                throw new IOException("Chromium did not expose a loopback CDP endpoint within 15 seconds.");
            transport = CrawlTransport.of(connectWhenReady("ws://127.0.0.1:" + lines.get(0) + lines.get(1)));
            String target = command(null, "Target.createTarget", Map.of("url", "about:blank")).path("targetId").asText();
            primaryTarget = target;
            session = command(null, "Target.attachToTarget", Map.of("targetId", target, "flatten", true)).path("sessionId").asText();
            runAttached();
        } finally { close(); runner = null; }
    }
    /**
     * Chromium writes DevToolsActivePort as soon as the port listens, but a slow machine can take longer than one
     * handshake timeout to answer the WebSocket upgrade while the browser is still starting. Retry until a fixed
     * startup deadline instead of failing the whole crawl on the first slow answer.
     */
    private CdpClient connectWhenReady(String url) throws Exception {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (true) {
            check();
            try { return CdpClient.connect(url, Duration.ofSeconds(10)); }
            catch (IOException e) {
                if (System.nanoTime() >= until) throw new IOException("Chromium did not accept a CDP connection within 30 seconds.", e);
                Thread.sleep(250);
            }
        }
    }
    /** Uses an already blank attached target; test transports need no process or network. */
    void run(CrawlTransport fake, String attachedSession) throws Exception {
        runner = Thread.currentThread(); transport = fake; session = attachedSession;
        try { runAttached(); } finally { close(); runner = null; }
    }
    private void runAttached() throws Exception {
        unsubscribe = transport.subscribe(this::event);
        command(session, "Page.enable", Map.of());
        command(session, "Page.addScriptToEvaluateOnNewDocument", Map.of("source", BLOCK_UNGATED_APIS));
        mainFrame = command(session, "Page.getFrameTree", Map.of()).path("frameTree").path("frame").path("id").asText();
        command(session, "Network.enable", Map.of());
        command(session, "Network.setCacheDisabled", Map.of("cacheDisabled", true));
        command(session, "Network.setBypassServiceWorker", Map.of("bypass", true));
        command(session, "Network.setBlockedURLs", Map.of("urls", List.of("ws://*", "wss://*")));
        command(session, "Fetch.enable", Map.of("patterns", List.of(Map.of("urlPattern", "*", "requestStage", "Request"))));
        // Child workers, OOP frames and popups remain paused and are closed: no unguarded target runs JS.
        command(null, "Target.setAutoAttach", Map.of("autoAttach", true, "waitForDebuggerOnStart", true, "flatten", true));
        command(session, "Target.setAutoAttach", Map.of("autoAttach", true, "waitForDebuggerOnStart", true, "flatten", true));
        command(null, "Browser.setDownloadBehavior", Map.of("behavior", "deny"));
        installCookies();
        enqueue(seed, 0, true, false);
        int visited = 0;
        while (!queue.isEmpty() && visited < options.maxPages() && pageCount.get() < options.maxPages()) {
            check(); Page page = queue.removeFirst(); depth = page.depth();
            if (!allowed(page.url())) continue;
            observed.clear(); inFlight.clear(); lastActivity.set(System.nanoTime());
            generation.incrementAndGet(); navigationUrl = page.url(); submittingForm = false;
            JsonNode navigation = command(session, "Page.navigate", Map.of("url", page.url().toString()));
            if (!navigation.path("errorText").asText().isEmpty()) continue;
            boolean idle = waitForIdle(); check();
            JsonNode dom;
            if (idle) {
                JsonNode result = command(session, "Runtime.evaluate", Map.of("expression", DOM, "returnByValue", true, "timeout", 2000));
                if (result.has("exceptionDetails")) throw new IOException("DOM extraction failed.");
                dom = Json.parse(result.path("result").path("value").asText("{}"));
                consecutiveTimeouts = 0;
            } else {
                // The page never went idle: keep whatever links/forms its DOM has now, but a failure here is not fatal.
                dom = Json.parse("{}");
                try {
                    JsonNode result = command(session, "Runtime.evaluate", Map.of("expression", DOM, "returnByValue", true, "timeout", 2000));
                    if (!result.has("exceptionDetails")) dom = Json.parse(result.path("result").path("value").asText("{}"));
                } catch (Exception e) { check(); }
                timedOut.add(page.url().toString()); consecutiveTimeouts++;
                recoverFromTimeout();
            }
            URI base = CrawlUrls.normalize(page.url(), dom.path("url").asText(page.url().toString())).orElse(page.url());
            visited++;
            listener.accept(new CrawlerEngine.Discovered(page.url().toString(), CrawlUrls.host(page.url()), depth,
                    statuses.getOrDefault(withoutFragment(page.url()), 0), true));
            if (consecutiveTimeouts >= MAX_CONSECUTIVE_TIMEOUTS)
                throw new IOException(consecutiveTimeouts + " pages in a row did not reach network idle within " + options.pageTimeoutMillis()
                        + " ms; browser crawl stopped (" + timedOut.size() + " pages timed out in total).");
            for (var link : dom.path("links")) CrawlUrls.normalize(base, link.asText()).ifPresent(u -> enqueue(u, depth + 1, true, false));
            Collection<String> requested = observed;
            List<String> requestedBefore = List.of();
            for (var form : dom.path("forms")) {
                var action = CrawlUrls.normalize(base, form.path("action").asText());
                if (action.isPresent()) {
                    enqueue(action.get(), depth + 1, false, true);
                    // Opt-in submission is one GET form per page, using browser validation and existing values.
                    // POST/PUT/DELETE are never generated, including by page scripts.
                    if (idle && options.submitForms() && form.path("method").asText().equalsIgnoreCase("get")
                            && allowed(action.get()) && depth < options.maxDepth()) {
                        int index = form.path("index").asInt(-1);
                        if (index >= 0 && index < 50) {
                            requestedBefore = List.copyOf(observed);
                            navigationUrl = action.get(); submittingForm = true;
                            command(session, "Runtime.evaluate", Map.of("expression", "document.forms[" + index + "]?.requestSubmit()", "timeout", 2000));
                            if (!waitForIdle()) {
                                requested = List.copyOf(requestedBefore);
                                timedOut.add(action.get().toString());
                                recoverFromTimeout();
                            }
                        }
                        break;
                    }
                }
            }
            for (String url : requested) CrawlUrls.normalize(base, url).ifPresent(u -> enqueue(u, depth + 1, false, false));
        }
    }
    private void installCookies() throws Exception {
        List<Map<String, Object>> cookies = new ArrayList<>();
        for (var c : options.cookies()) {
            if (c.expired(System.currentTimeMillis()) || !(c.hostOnly() ? CrawlUrls.host(seed).equals(c.domain()) : CookieJar.domainMatches(CrawlUrls.host(seed), c.domain()))) continue;
            Map<String, Object> value = new HashMap<>();
            value.put("name", c.name()); value.put("value", c.value()); value.put("path", c.path());
            value.put("secure", c.secure()); value.put("httpOnly", c.httpOnly());
            if (c.hostOnly()) value.put("url", seed.getScheme() + "://" + seed.getRawAuthority() + c.path()); else value.put("domain", "." + c.domain());
            if (c.persistent()) value.put("expires", c.expiresAt() / 1000.0);
            if (c.sameSite() != CookieJar.SameSite.DEFAULT) value.put("sameSite", c.sameSite().label());
            cookies.add(value);
        }
        if (!cookies.isEmpty()) command(session, "Network.setCookies", Map.of("cookies", cookies));
    }
    private boolean allowed(URI uri) { return CrawlUrls.allowed(seed, uri, scope, options.sameOrigin()); }
    private void enqueue(URI uri, int d, boolean follow, boolean form) {
        if (discovered.size() >= MAX_DISCOVERED) return;
        if (discovered.add(uri.toString())) listener.accept(new CrawlerEngine.Discovered(uri.toString(), CrawlUrls.host(uri), d, form ? -1 : 0, false));
        if (follow && d <= options.maxDepth() && allowed(uri) && queued.add(uri.toString())) queue.addLast(new Page(uri, d));
    }
    private void event(CdpEvent e) {
        if (cancelled.get()) return;
        JsonNode p = e.params();
        if (e.method().equals("Target.attachedToTarget")) {
            String child = p.path("sessionId").asText();
            String targetId = p.path("targetInfo").path("targetId").asText();
            if (!child.equals(session) && !targetId.equals(primaryTarget)) {
                transport.send(null, "Target.closeTarget", Map.of("targetId", targetId));
                // A dedicated worker's script request carries the worker's target id and never finishes once the
                // paused worker is closed; without this the page could never reach network idle.
                if (inFlight.remove(targetId)) lastActivity.set(System.nanoTime());
            }
            return;
        }
        if (!Objects.equals(session, e.sessionId())) return;
        switch (e.method()) {
            case "Fetch.requestPaused" -> {
                if (paused.incrementAndGet() > 1000) { fatal = "Too many queued browser requests."; return; }
                lastActivity.set(System.nanoTime());
                int gen = generation.get();
                try { requests.submit(() -> { try { gate(p, gen); } finally { paused.decrementAndGet(); lastActivity.set(System.nanoTime()); } }); }
                catch (RejectedExecutionException ignored) { paused.decrementAndGet(); }
            }
            case "Network.requestWillBeSent" -> {
                if (inFlight.size() < 2000) inFlight.add(p.path("requestId").asText());
                if (observed.size() < 1000) observed.add(p.path("request").path("url").asText());
                lastActivity.set(System.nanoTime());
            }
            case "Network.webSocketCreated" -> fatal = "A page opened a WebSocket despite blocking; browser crawl stopped.";
            case "Network.loadingFinished", "Network.loadingFailed" -> { inFlight.remove(p.path("requestId").asText()); lastActivity.set(System.nanoTime()); }
            case "Network.responseReceived" -> {
                var r = p.path("response");
                if (statuses.size() < MAX_DISCOVERED) statuses.put(r.path("url").asText(), r.path("status").asInt());
            }
            default -> { }
        }
    }
    private void gate(JsonNode p, int gen) {
        String id = p.path("requestId").asText();
        try {
            check();
            if (gen != generation.get()) { failStale(id); return; }
            JsonNode req = p.path("request");
            Optional<URI> normalized = CrawlUrls.normalize(seed, req.path("url").asText());
            boolean document = p.path("resourceType").asText().equals("Document");
            boolean mainDocument = document && p.path("frameId").asText().equals(mainFrame);
            // One page of the budget: a redirect hop belongs to the page it started from, a frame to the page around it
            // (both still count towards the request limit).
            boolean newPage = mainDocument && !p.has("redirectedRequestId");
            boolean navigationAllowed = !document || (mainDocument
                    ? normalized.isPresent() && (p.has("redirectedRequestId") || sameNavigation(normalized.get()))
                    : depth < options.maxDepth());
            if (normalized.isEmpty() || !allowed(normalized.get()) || !navigationAllowed
                    || com.harpoon.core.scan.ScanProfile.AUTHENTICATED.skipsPath(normalized.get().getPath()) || !List.of("GET", "HEAD").contains(req.path("method").asText())
                    || (newPage && pageCount.get() >= options.maxPages()) || requestCount.get() >= Math.min(3000, options.maxPages() * 40)) {
                command(session, "Fetch.failRequest", Map.of("requestId", id, "errorReason", "BlockedByClient")); return;
            }
            URI uri = normalized.get();
            if (guard != null && !guard.check(ScopeGuard.Source.CRAWLER, CrawlUrls.host(uri), CrawlUrls.port(uri), null).allowed()) {
                command(session, "Fetch.failRequest", Map.of("requestId", id, "errorReason", "BlockedByClient")); return;
            }
            long remaining = options.delayMillis() - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastHostSend.getOrDefault(CrawlUrls.host(uri), 0L));
            long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(remaining);
            // In slices: a page skipped meanwhile must not wait for the rest of the delay to be cleaned up.
            for (long left = remaining; left > 0 && gen == generation.get(); left = TimeUnit.NANOSECONDS.toMillis(until - System.nanoTime())) {
                Thread.sleep(Math.min(left, 25));
                check();
            }
            check();
            if (gen != generation.get()) { failStale(id); return; }
            if (!allowed(uri)) { command(session, "Fetch.failRequest", Map.of("requestId", id, "errorReason", "BlockedByClient")); return; }
            lastHostSend.put(CrawlUrls.host(uri), System.nanoTime()); requestCount.incrementAndGet();
            if (newPage) pageCount.incrementAndGet();
            command(session, "Fetch.continueRequest", Map.of("requestId", id));
        } catch (Exception ex) {
            // Keep the first reason: check() rethrows an earlier fatal, which must stay visible to the user.
            if (!cancelled.get() && fatal == null) fatal = "Browser request gate failed; crawl stopped.";
        }
    }
    /** A request of a page that was abandoned: refuse it without counting it, pacing it, or letting its failure stop the crawl. */
    private void failStale(String id) {
        try { command(session, "Fetch.failRequest", Map.of("requestId", id, "errorReason", "BlockedByClient")); } catch (Exception ignored) { }
    }
    private boolean sameNavigation(URI uri) {
        URI expected = navigationUrl;
        if (expected == null) return false;
        return submittingForm ? CrawlUrls.sameOrigin(expected, uri) && Objects.equals(expected.getRawPath(), uri.getRawPath())
                : withoutFragment(expected).equals(withoutFragment(uri));
    }
    /** Returns false when the page was still busy at pageTimeoutMillis; the caller skips over it (see recoverFromTimeout). */
    private boolean waitForIdle() throws Exception {
        long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(options.pageTimeoutMillis());
        while (System.nanoTime() < until) {
            check();
            if (paused.get() == 0 && inFlight.isEmpty() && System.nanoTime() - lastActivity.get() >= TimeUnit.MILLISECONDS.toNanos(options.idleMillis())) return true;
            Thread.sleep(25);
        }
        return false;
    }
    /**
     * Endless timers/requests must neither leak into the next page nor keep the run alive: invalidate every request
     * already paused for this page (the gate fails them uncounted), drop the page by navigating to about:blank and
     * wait until the traffic of the old page has stopped before any state is reset.
     */
    private void recoverFromTimeout() throws Exception {
        generation.incrementAndGet(); navigationUrl = null; submittingForm = false; lastActivity.set(System.nanoTime());
        command(session, "Page.navigate", Map.of("url", "about:blank"));
        long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.min(options.pageTimeoutMillis(), 10_000));
        while (true) {
            check();
            if (paused.get() == 0 && System.nanoTime() - lastActivity.get() >= TimeUnit.MILLISECONDS.toNanos(options.idleMillis())) break;
            if (System.nanoTime() >= until) throw new IOException("Browser did not settle after skipping a page that never reached network idle.");
            Thread.sleep(25);
        }
        observed.clear(); inFlight.clear(); lastActivity.set(System.nanoTime());
    }
    /** Pages (and form results) that were skipped over because they never reached network idle. */
    public List<String> timedOutPages() { return List.copyOf(timedOut); }
    private JsonNode command(String sid, String method, Object params) throws Exception {
        check(); return transport.send(sid, method, params).get(10, TimeUnit.SECONDS);
    }
    private void check() throws IOException {
        if (cancelled.get() || Thread.currentThread().isInterrupted()) throw new CancellationException("Browser crawl cancelled.");
        if (fatal != null) throw new IOException(fatal);
    }
    private static String withoutFragment(URI uri) { return uri.toString().split("#", 2)[0]; }
    /** Nonblocking cancellation; the owning worker's finally closes CDP and the complete browser process tree. */
    public void cancel() { cancelled.set(true); Thread t = runner; if (t != null) t.interrupt(); }
    @Override public void close() throws IOException {
        cancelled.set(true); unsubscribe.run(); requests.shutdownNow();
        if (transport != null) transport.close();
        boolean interrupted = Thread.interrupted();
        try { if (launcher != null) launcher.close(); }
        finally { if (interrupted) Thread.currentThread().interrupt(); }
    }
}
