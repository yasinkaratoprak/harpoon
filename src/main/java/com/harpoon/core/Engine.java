package com.harpoon.core;

import com.harpoon.core.scan.ScanJobStore;
import com.harpoon.core.scan.ScanScheduler;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;

import java.nio.file.Path;
import java.util.function.Consumer;

/** Proxy, geçmiş, intercept ve CA'yı bir arada tutan çekirdek; arayüzden bağımsızdır. */
public final class Engine implements AutoCloseable {

    public static Path defaultDataDir() {
        return Path.of(System.getProperty("user.home"), ".harpoon");
    }

    public final com.harpoon.archive.ProjectBackups backups;
    public final CertAuthority ca;
    public final HistoryStore history;
    public final LiveStreams liveStreams = new LiveStreams();
    public final InterceptManager intercept = new InterceptManager();
    public final WebSocketInterceptManager wsIntercept = new WebSocketInterceptManager();
    public final Scope scope;
    /** Hangi HTTP kayıtlarının History'ye yazılacağı (proje başına; varsayılan: hepsi). */
    public final CapturePolicy capture;
    public final RewriteRules rewriteRules;
    /** Map Local / Map Remote / mock response rules ({@value MapRules#FILE_NAME}). */
    public final MapRules mapRules;
    public final SessionRules sessionRules;
    /** Named variable sets ({{key}}) the user applies explicitly in Requester/Fuzzer; per project. */
    public final EnvironmentStore environments;
    /** Saved Requester collections ({@code requester.db}); loaded in the background. */
    public final RequesterCollections requesterCollections;
    /** Tags and bookmarks across History, Site Map and Notebook ({@code tags.db}); loaded in the background. */
    public final TagStore tags;
    /** Cookies observed in recorded responses ({@value CookieJar#FILE_NAME}); applied only on explicit opt-in. */
    public final CookieJar cookies;
    /** Findings workbench ({@code findings.db}, attachments under {@code evidence/}); loaded in the background. */
    public final FindingStore findings;
    public final WebSocketSessionRules wsSessionRules;
    /** Proje eklentileri; {@code extensions.json} manifest'inden arka planda geri yüklenir. */
    public final ExtensionManager extensions;
    public final Upstream upstream;
    /** hosts.txt overrides and network-shaping.txt for Harpoon's own outbound connections. */
    public final NetworkControls network;
    public final TlsProfileStore tlsProfiles;
    /** Proxy trafiğinin geçtiği gönderici: oturum kuralları tetiklenirse macro çalıştırıp isteği yeniler. */
    public final SessionAwareSender sender;
    /** Proxy ile Requester/Fuzzer'ın paylaştığı, aşamaları seçilebilir mesaj boru hattı. */
    public final RequestPipeline pipeline;
    /** Kalıcı tarama işi kuyruğu ({@code scan-jobs.db}) ve zamanlayıcı; profiller, hız sınırı, duraklat/sürdür. */
    public final ScanJobStore scanJobs;
    public final ScanScheduler scans;
    /** Ekleme-yalnız kapsam denetim kaydı ({@code audit.db}). */
    public final AuditLog audit;
    /** Tüm hedef trafiğinin geçtiği merkezi kapsam kapısı; modu proje başına {@code scopeguard.properties}'te. */
    public final ScopeGuard scopeGuard;
    /** Requester'ın HTTP/2 "expert" göndericisi: her gönderim ayrık bir bağlantıda, havuza dokunmaz. */
    public final Http2ExpertSender h2Expert;
    /** Requester's byte-exact HTTP/1.1 sender (dedicated connections, never the pooled ones). */
    public final RawH1Sender rawH1;
    private final Path projectDir;
    /** This engine's hold on the shared diagnostics log, given back in {@link #close()}. */
    private final long logToken;
    private final EventLoopGroup group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    private final Consumer<Entry> onEntry;
    private final java.util.Set<WebSocketClient> replayClients = java.util.concurrent.ConcurrentHashMap.newKeySet();
    public WebSocketClient webSocketClient(Consumer<WsFrame> frames) {
        WebSocketClient client = new WebSocketClient(group, upstream, frames); replayClients.add(client); return client;
    }
    public void releaseWebSocketClient(WebSocketClient client) { client.close(); replayClients.remove(client); }

    private volatile Consumer<WsFrame> wsFrameListener = f -> { };
    private ProxyServer proxy;
    private String activeBindAddress;
    private int activePort = -1;
    /** Who may use a proxy bound beyond loopback; {@code null} while it listens on loopback. */
    private ProxyClientFilter activeClients;

    /** Proxy'den geçen WebSocket çerçevelerinin bildirileceği dinleyiciyi ayarlar (UI tarafı, WebSocket
     *  sekmesi hazır olduğunda çağırır; {@code null} verilirse çerçeveler sessizce yok sayılır). */
    public void setWsFrameListener(Consumer<WsFrame> listener) {
        this.wsFrameListener = listener == null ? f -> { } : listener;
    }

    /** Giden isteklerin yönlendirileceği üst (upstream) proxy'yi ayarlar (UI, Settings sekmesinden çağırır).
     *  {@code null} veya {@link UpstreamProxyConfig#none()} doğrudan bağlantıya (varsayılan) döner. */
    public void setUpstreamProxy(UpstreamProxyConfig config) {
        upstream.setProxyConfig(config);
    }

    public UpstreamProxyConfig upstreamProxy() {
        return upstream.proxyConfig();
    }

    /** The active project folder used by project-local tools such as Fuzzer attack storage. */
    public Path projectDir() {
        return projectDir;
    }

    /**
     * @param globalDir  CA sertifikasının tutulduğu, projeler arasında PAYLAŞILAN klasör (ör. ~/.harpoon).
     * @param projectDir geçmiş, kapsam ve yeniden-yazma kurallarının tutulduğu, projeye ÖZEL klasör.
     *                   Aynı değer verilirse (globalDir == projectDir) tek klasörlü eski davranışla aynıdır.
     */
    public Engine(Path globalDir, Path projectDir, Consumer<Entry> onEntry) throws Exception {
        this(globalDir, projectDir, globalDir, onEntry);
    }

    /**
     * @param tlsSecretsDir the shared data folder whose {@code tls-secrets} holds the TLS profile passwords; the CLI
     *                      keeps everything else in the project folder but reads these where the app wrote them.
     */
    public Engine(Path globalDir, Path projectDir, Path tlsSecretsDir, Consumer<Entry> onEntry) throws Exception {
        this.logToken = DiagnosticsLogger.init(globalDir.resolve("logs"));
        // What a failed construction must give back: nobody can close an engine whose constructor threw, and its open
        // files would keep the project folder locked on Windows.
        java.util.ArrayDeque<AutoCloseable> opened = new java.util.ArrayDeque<>();
        opened.push(() -> DiagnosticsLogger.release(logToken));
        opened.push(group::shutdownGracefully);
        try {
            this.ca = CertAuthority.loadOrCreate(globalDir);
            this.projectDir = projectDir;
            this.history = new HistoryStore(projectDir.resolve("history.db"));
            opened.push(history);
            this.scope = Scope.loadOrCreate(projectDir.resolve("scope.txt"));
            this.scope.onChange(() -> scope.save(projectDir.resolve("scope.txt")));
            // Breakpoint kuralları (History filtre dili) proje başına; tutulan mesajlar kalıcı değildir.
            this.intercept.setContext(com.harpoon.query.QueryContext.of(null, scope));
            this.intercept.load(projectDir.resolve(InterceptManager.FILE_NAME));
            this.intercept.onRulesChange(() -> intercept.save(projectDir.resolve(InterceptManager.FILE_NAME)));
            this.capture = CapturePolicy.loadOrCreate(projectDir.resolve("capture.txt"));
            this.rewriteRules = RewriteRules.loadOrCreate(projectDir.resolve("rewrite.txt"));
            this.rewriteRules.onChange(() -> rewriteRules.save(projectDir.resolve("rewrite.txt")));
            this.mapRules = MapRules.loadOrCreate(projectDir.resolve(MapRules.FILE_NAME));
            this.mapRules.onChange(() -> mapRules.save(projectDir.resolve(MapRules.FILE_NAME)));
            this.environments = EnvironmentStore.open(projectDir);
            opened.push(environments::flush);
            // Onaylar proje klasöründe değil, yalnızca sahibin okuyabildiği veri klasöründe tutulur: başkasının
            // hazırladığı bir proje klasörünün extensions.json'u tek başına kod derletemez.
            this.extensions = new ExtensionManager(projectDir.resolve(ExtensionManifest.FILE_NAME),
                    ExtensionManager.DEFAULT_AUTO_DISABLE_THRESHOLD,
                    ExtensionApprovals.at(globalDir.resolve(ExtensionApprovals.FILE_NAME)));
            this.extensions.setScope(scope);
            opened.push(extensions);
            if (!java.nio.file.Files.exists(projectDir.resolve(com.harpoon.archive.ProjectArchiver.RESTORED_MARKER)))
                this.extensions.restoreInBackground(null);
            LegacyNames.migrateProjectFiles(projectDir);
            this.requesterCollections = RequesterCollections.openInBackground(projectDir.resolve("requester.db"));
            opened.push(requesterCollections::flush);
            this.tags = TagStore.openInBackground(projectDir.resolve("tags.db"));
            opened.push(tags::flush);
            this.cookies = CookieJar.openInBackground(projectDir.resolve(CookieJar.FILE_NAME));
            opened.push(cookies::flush);
            this.findings = FindingStore.openInBackground(projectDir);
            opened.push(findings::flush);
            this.sessionRules = SessionRules.loadOrCreate(projectDir.resolve("session.txt"));
            this.sessionRules.onChange(() -> sessionRules.save(projectDir.resolve("session.txt")));
            this.audit = AuditLog.open(projectDir.resolve(AuditLog.FILE_NAME));
            opened.push(audit::close);
            this.scopeGuard = ScopeGuard.loadOrCreate(scope, audit, projectDir.resolve(ScopeGuard.FILE_NAME));
            this.upstream = new Upstream(group);
            this.network = NetworkControls.load(projectDir);
            this.upstream.setNetwork(network);
            this.upstream.setWebSocketDeflate(loadWebSocketDeflate(projectDir));
            this.tlsProfiles = new TlsProfileStore(projectDir, tlsSecretsDir);
            // Bozuk bir profil ya da okunamayan dosya projeyi açılmaz yapmaz: profil "kullanılamaz" olarak listede kalır
            // ve seçtiği her bağlantı reddedilir (varsayılana düşülmez). Uyarılarda parola yoktur.
            java.util.logging.Logger log = java.util.logging.Logger.getLogger(Engine.class.getName());
            java.util.List<TlsProfile> profiles = tlsProfiles.loadLeniently();
            if (tlsProfiles.problem() != null) log.warning(tlsProfiles.problem());
            this.upstream.tlsContexts().configureLeniently(profiles, tlsProfiles).forEach(log::warning);
            // Kapı gönderici katmanında: Upstream'den geçen her istek (her araç, ileride eklenecekler dahil) denetlenir.
            this.upstream.setScopeGuard(scopeGuard);
            this.h2Expert = new Http2ExpertSender(group, scopeGuard, upstream);
            this.rawH1 = new RawH1Sender(group, scopeGuard, upstream);
            this.h2Expert.setNetwork(network);
            this.rawH1.setNetwork(network);
            this.sender = new SessionAwareSender(upstream, sessionRules);
            opened.push(sender);
            this.pipeline = new RequestPipeline(rewriteRules, extensions, sender, upstream);
            this.pipeline.setScopeGuard(scopeGuard);
            this.wsSessionRules = new WebSocketSessionRules(sessionRules, upstream);
            opened.push(wsSessionRules);
            this.scanJobs = ScanJobStore.openInBackground(projectDir.resolve(ScanJobStore.FILE_NAME));
            opened.push(scanJobs::close);
            // Taramalar da proxy'nin kullandığı oturum-farkında göndericiden gider (oturum kuralları hep uygulanır).
            this.scans = new ScanScheduler(scanJobs, scope, senderFor(ScopeGuard.Source.CRAWLER), ScanScheduler.DEFAULT_WORKERS);
            opened.push(scans);
            this.scans.setScannerFactory(p -> new ActiveScanner(senderFor(ScopeGuard.Source.SCANNER), scope)
                    .withExtendedInsertionPoints(p.extendedInsertionPoints()));
            this.onEntry = onEntry;
            this.backups = new com.harpoon.archive.ProjectBackups(projectDir);
            this.history.setBeforeClear(() -> {
                flushForArchive(false); backups.create(); liveStreams.clear();
            });
        } catch (Throwable failure) {
            closeAll(opened, failure);
            throw failure;
        }
    }

    /** Closes what a failed constructor opened, newest first; a problem while closing is added to {@code failure}. */
    private static void closeAll(java.util.Deque<AutoCloseable> opened, Throwable failure) {
        for (AutoCloseable resource : opened) {
            try {
                resource.close();
            } catch (Exception e) {
                failure.addSuppressed(e);
            }
        }
    }

    /** Project file for proxied WebSocket options: {@code permessageDeflate=true|false} (default true). */
    public static final String WEBSOCKET_FILE = "websocket.txt";

    private static boolean loadWebSocketDeflate(Path projectDir) {
        Path file = projectDir.resolve(WEBSOCKET_FILE);
        if (!java.nio.file.Files.isRegularFile(file)) return true;
        try {
            for (String line : java.nio.file.Files.readAllLines(file, java.nio.charset.StandardCharsets.UTF_8)) {
                String s = line.strip();
                if (s.startsWith("permessageDeflate=")) return !s.substring(18).strip().equalsIgnoreCase("false");
            }
        } catch (java.io.IOException ignored) {
            // unreadable: keep the browser-like default
        }
        return true;
    }

    public boolean webSocketDeflate() {
        return upstream.webSocketDeflate();
    }

    /** Applies to new WebSocket connections; run off the FX thread (writes the project file). */
    public void setWebSocketDeflate(boolean on) throws java.io.IOException {
        upstream.setWebSocketDeflate(on);
        java.nio.file.Files.writeString(projectDir.resolve(WEBSOCKET_FILE),
                "# Proxied WebSockets: negotiate permessage-deflate on each leg when the browser offers it\npermessageDeflate=" + on + "\n",
                java.nio.charset.StandardCharsets.UTF_8);
    }

    /** Run only off the FX/event-loop threads; each SQLite file is independently snapshotted online. */
    public void flushForArchive(boolean includeHistoryBarrier) {
        saveProjectState();
        if (includeHistoryBarrier) history.barrier().join();
        environments.flush(); requesterCollections.flush(); tags.flush(); findings.flush(); cookies.flush();
        extensions.flush(); scanJobs.flush(); audit.flush();
    }
    public java.util.concurrent.CompletableFuture<Path> backupBeforeDestructive() {
        var result = new java.util.concurrent.CompletableFuture<Path>();
        Thread.ofVirtual().name("project-backup").start(() -> {
            try { flushForArchive(true); result.complete(backups.create()); }
            catch (Exception ex) { result.completeExceptionally(ex); }
        });
        return result;
    }

    /** Oturum kurallarını uygulayan gönderici, istekleri kapsam kapısına {@code source} olarak bildirir. */
    public RequestSender senderFor(ScopeGuard.Source source) {
        return ScopeGuard.tag(source, sender);
    }

    /** Oturum kuralı uygulamayan düz gönderici, istekleri kapsam kapısına {@code source} olarak bildirir. */
    public RequestSender upstreamFor(ScopeGuard.Source source) {
        return ScopeGuard.tag(source, upstream);
    }

    /** Kapsam, yeniden-yazma ve oturum kurallarını proje klasörüne yazar (ör. enabled anahtarı gibi,
     *  add/remove dışı değişiklikleri de yakalamak için kapanışta ayrıca çağrılır). */
    public void saveProjectState() {
        scope.save(projectDir.resolve("scope.txt"));
        rewriteRules.save(projectDir.resolve("rewrite.txt"));
        sessionRules.save(projectDir.resolve("session.txt"));
    }

    /**
     * (Re)starts the proxy on {@code bindAddress:port}. A bind beyond loopback only lets in
     * {@link ProxyClientFilter#PRIVATE_NETWORKS}; use {@link #startProxy(String, int, ProxyClientFilter)} to choose.
     * If the new address cannot be bound, the listener that is running keeps running.
     */
    public synchronized void startProxy(String bindAddress, int port) throws InterruptedException {
        startProxy(bindAddress, port, ProxyClientFilter.PRIVATE_NETWORKS);
    }

    /**
     * (Re)starts the proxy on {@code bindAddress} (an IP literal; {@link ListenAddress#LOOPBACK} by default in the
     * app). {@code clients} limits who may connect when the address is not loopback, and is ignored on loopback.
     * Changing only {@code clients} keeps the listener and applies to new connections.
     */
    public synchronized void startProxy(String bindAddress, int port, ProxyClientFilter clients) throws InterruptedException {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535: " + port);
        }
        bindAddress = ListenAddress.requireLiteral(bindAddress);
        ProxyClientFilter filter = ListenAddress.isLoopback(bindAddress) ? null
                : java.util.Objects.requireNonNull(clients, "clients");
        if (proxy != null && port == activePort && java.util.Objects.equals(bindAddress, activeBindAddress)) {
            proxy.setClientFilter(filter);
            activeClients = filter;
            return;
        }
        ProxyServer candidate = new ProxyServer(group, ca, sender, intercept, wsIntercept, wsSessionRules,
                rewriteRules, extensions, f -> wsFrameListener.accept(f), this::record, pipeline);
        candidate.setStreaming(history.bodies, liveStreams);
        candidate.setMapRules(mapRules);
        candidate.setOnFlowEntry(this::record);
        candidate.setClientFilter(filter);
        // Same port, other address (loopback <-> all interfaces): the old listener must let go of the port first.
        boolean samePort = proxy != null && port == activePort;
        if (samePort) {
            proxy.stopListening();
        }
        try {
            candidate.start(bindAddress, port);
        } catch (InterruptedException | RuntimeException | Error ex) {
            candidate.close();
            if (samePort) {
                restoreListener();
            }
            throw ex;
        }
        if (proxy != null) {
            proxy.close();
        }
        proxy = candidate;
        activeBindAddress = bindAddress;
        activePort = port;
        activeClients = filter;
        // Opt-in listeners follow the proxy to its new port/instance.
        proxy.setPac(pacEnabled);
        if (socksConfig != null) {
            try {
                socksBound = proxy.startSocks(SOCKS_BIND, socksConfig.port(), socksConfig.username(), socksConfig.password());
            } catch (RuntimeException e) {
                socksConfig = null;
                socksBound = -1;
            }
        }
    }

    /** Binds the running proxy to its previous address again after a failed switch; stops it if that fails too. */
    private void restoreListener() {
        try {
            proxy.start(activeBindAddress, activePort);
        } catch (Exception | Error e) {
            System.getLogger(Engine.class.getName()).log(System.Logger.Level.WARNING,
                    "Could not listen on " + activeBindAddress + ":" + activePort + " again; the proxy is stopped", e);
            stopProxy();
        }
    }

    /** The SOCKS5 listener only ever binds to loopback, like the HTTP proxy's default. */
    public static final String SOCKS_BIND = "127.0.0.1";
    private record SocksConfig(int port, String username, String password) { }
    private SocksConfig socksConfig;
    private int socksBound = -1;
    private boolean pacEnabled;

    /**
     * Starts the opt-in SOCKS5 listener on 127.0.0.1 (0 = any free port); {@code username == null} means no
     * authentication. Requires the HTTP proxy to run: the listener shares its interception and recording.
     * @return the bound port
     */
    public synchronized int startSocks(int port, String username, String password) throws InterruptedException {
        if (proxy == null) throw new IllegalStateException("Start the HTTP proxy first");
        if (port < 0 || port > 65535) throw new IllegalArgumentException("Port must be between 0 and 65535: " + port);
        if (username != null && (username.isEmpty() || username.length() > 255 || password == null || password.isEmpty() || password.length() > 255))
            throw new IllegalArgumentException("SOCKS5 username and password must be 1 to 255 characters");
        socksBound = proxy.startSocks(SOCKS_BIND, port, username, password);
        socksConfig = new SocksConfig(socksBound, username, password);
        return socksBound;
    }

    public synchronized void stopSocks() {
        if (proxy != null) proxy.stopSocks();
        socksConfig = null;
        socksBound = -1;
    }

    /** The SOCKS5 port, or -1 while the listener is off. */
    public synchronized int socksPort() {
        return proxy == null ? -1 : socksBound;
    }

    public synchronized boolean socksAuthenticated() {
        return socksConfig != null && socksConfig.username() != null;
    }

    /** Serves (or stops serving) the PAC file at {@link PacEndpoint#PATH} on the proxy port. Off by default. */
    public synchronized void setPacEnabled(boolean on) {
        pacEnabled = on;
        if (proxy != null) proxy.setPac(on);
    }

    public synchronized boolean pacEnabled() {
        return pacEnabled;
    }

    /** Where the PAC file is served, or {@code null} while the proxy is stopped. */
    public synchronized String pacUrl() {
        if (proxy == null) return null;
        String host = ListenAddress.localHostFor(activeBindAddress);
        return PacEndpoint.url(host.contains(":") ? "[" + host + "]" : host, activePort);
    }

    /** The address the proxy is bound to, or {@code null} while it is stopped. */
    public synchronized String listenAddress() {
        return proxy == null ? null : activeBindAddress;
    }

    /** True while the proxy listens beyond loopback, so other machines on the network can reach it. */
    public synchronized boolean proxyExposed() {
        return proxy != null && !ListenAddress.isLoopback(activeBindAddress);
    }

    /** Who may connect while the proxy is exposed; {@code null} while it listens on loopback or is stopped. */
    public synchronized ProxyClientFilter proxyClients() {
        return proxy == null ? null : activeClients;
    }

    /**
     * Proxy'nin kayıt yolu: {@link #capture} politikası izin veriyorsa kaydı History'ye yazar. Politika her
     * kayıtta okunur, bu yüzden ayar değişince yeni trafik için hemen geçerli olur. Trafik her durumda
     * akar; kapsam dışı bir kayıt yalnızca kaydedilmez (engellenmez).
     */
    private void record(Entry e) {
        record(e, 0);
    }

    /**
     * {@code flowId} is the exchange's pipeline flow id: once the entry has its History id, the scope guard is told,
     * so an audit row written for that flow can be matched to the entry (the trail itself is never updated).
     */
    private void record(Entry e, long flowId) {
        if (capture.shouldRecord(e.host(), scope)) {
            history.add(e, assigned -> {
                scopeGuard.linkFlow(flowId, assigned.id());
                onEntry.accept(assigned);
            });
            // Read-only observation: the jar learns Set-Cookie from recorded responses, it never edits traffic.
            cookies.observe(e);
        }
    }

    /** Aktif dinleme portunu döner; proxy çalışmıyorsa {@code -1}. */
    public synchronized int listeningPort() {
        return proxy == null ? -1 : activePort;
    }

    public synchronized void stopProxy() {
        if (proxy != null) {
            proxy.close();
            proxy = null;
        }
        socksConfig = null;
        socksBound = -1;
        activeBindAddress = null;
        activePort = -1;
        activeClients = null;
    }

    @Override
    public void close() throws Exception {
        try { closeParts(); }
        finally { DiagnosticsLogger.release(logToken); }
    }

    private void closeParts() throws Exception {
        // Tutulan istek/yanıtlar kapanışta olduğu gibi bırakılır; hiçbir bağlantı askıda kalmaz.
        intercept.shutdown();
        saveProjectState();
        scans.close();
        environments.flush();
        requesterCollections.flush();
        tags.flush();
        findings.flush();
        cookies.flush();
        extensions.close();
        liveStreams.clear();
        stopProxy();
        replayClients.forEach(WebSocketClient::close); replayClients.clear();
        wsSessionRules.close();
        sender.close();
        group.shutdownGracefully();
        history.close();
        audit.close();
    }
}
