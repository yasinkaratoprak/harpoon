package com.harpoon.ui;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Annotations;
import com.harpoon.core.CurlCommandParser;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.OobBackend;
import com.harpoon.core.OobServer;
import com.harpoon.core.Notebook;
import com.harpoon.core.RawHttp;
import com.harpoon.core.SampleData;
import com.harpoon.core.SavedFilters;
import com.harpoon.core.WstgChecklist;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.Menu;
import javafx.scene.control.MenuBar;
import javafx.scene.control.MenuItem;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.stage.Stage;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.prefs.Preferences;

public final class MainApp extends Application {

    private static final int DEFAULT_PORT = 8080;

    /** Requester/Fuzzer'da boş bir başlangıç sekmesi için örnek istek şablonu. */
    private static Entry blankEntry() {
        byte[] wire = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(0, System.currentTimeMillis(), false, "example.com", 80, "GET", "/", 0, wire, null, 0);
    }

    private Engine engine;
    private java.util.concurrent.atomic.AtomicReference<OobBackend> activeOob;

    /** The running OOB listener as a custom check sees it ({{oob}} URL per probe, was it called back), or null. */
    private static com.harpoon.core.check.CheckEngine.Oob customCheckOob(OobBackend backend, String bindHost) {
        if (backend == null || !backend.isRunning()) {
            return null;
        }
        return new com.harpoon.core.check.CheckEngine.Oob() {
            @Override
            public String newToken() {
                return backend.newToken();
            }

            @Override
            public String url(String token) {
                return backend.httpUrl(bindHost, token);
            }

            @Override
            public boolean hit(String token) {
                var events = backend.events(token);
                return events != null && !events.isEmpty();
            }
        };
    }
    private Annotations annotations;
    private Notebook notebook;
    // UI-agnostic action dispatcher (policy + human-approval gate + append-only actions.db audit). Built at startup
    // so programmatic callers (CLI, a future MCP tool, the AI assistant) can only act through it; wired for ADD_NOTE
    // and CREATE_REQUESTER_TAB. The AI Assistant submits the proposals the user clicks (as the AI actor); ActionLog
    // opens its file lazily, so nothing is written until the first request.
    private com.harpoon.core.action.ActionDispatcher actionDispatcher;
    private CompletableFuture<SavedFilters> savedFilters;
    /** The background History load started on open; cancelled in {@link #stop()}. */
    private CompletableFuture<com.harpoon.core.HistoryLoader.Handle> historyOpen;
    private BrowserTab browserTab;
    private CrawlerTab crawlerTab;
    private SettingsTab settingsTab;
    private AiAssistantTab aiAssistantTab;
    private WstgChecklist checklist;
    private Path tempProjectDirToDelete;
    private WorkspaceLayout workspaceLayout;
    private LivePassiveScan passiveScan;
    private Stage mainStage;
    private TabPane mainTabs;

    /** Yerel OOB dinleyicisinin bind olacağı ve enjekte edilen OOB URL'lerinde kullanılacak adres:
     *  makinenin LAN IP'si bulunamazsa 127.0.0.1'e düşer (internet hedefleri için OOB sekmesinden
     *  uzak bir OobServerMain koleksiyoncusuna bağlanılabilir). */
    private static String localBindHost() {
        java.net.InetAddress localHost = null;
        try {
            localHost = java.net.InetAddress.getLocalHost();
        } catch (Exception ignored) {
            // yerel adres çözülemedi: aşağıdaki arayüz adreslerine düş
        }
        // Varsayılan rotanın yerel adresi. UDP "connect" yalnızca çekirdekte rota seçer, hiçbir paket göndermez.
        java.net.InetAddress outbound = null;
        try (java.net.DatagramSocket probe = new java.net.DatagramSocket()) {
            probe.connect(java.net.InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 1}), 9);
            outbound = probe.getLocalAddress();
        } catch (Exception ignored) {
            // rota yok (ağ kapalı): arayüz listesine düş
        }
        java.util.List<java.net.InetAddress> interfaces = new java.util.ArrayList<>();
        try {
            for (java.net.NetworkInterface ni : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
                if (ni.isUp() && !ni.isLoopback()) {
                    interfaces.addAll(java.util.Collections.list(ni.getInetAddresses()));
                }
            }
        } catch (Exception ignored) {
            // arayüzler okunamadı: 127.0.0.1
        }
        return OobServer.pickBindHost(localHost, outbound, interfaces);
    }

    @Override
    public void start(Stage stage) throws Exception {
        boolean firstRun = ProjectChooser.isFirstRun();
        boolean offerSetupWizard = ProjectChooser.shouldOfferSetupWizard();
        ProjectChooser.Choice projectChoice = ProjectChooser.choose();
        if (projectChoice == null) {
            Platform.exit();
            return;
        }
        ProjectChooser.markProjectOpened();
        Path projectDir = projectChoice.dir();
        if (projectChoice.temporary()) {
            tempProjectDirToDelete = projectDir;
        }

        HistoryTab[] historyRef = new HistoryTab[1];
        SiteMapTab[] siteMapRef = new SiteMapTab[1];
        IssuesTab[] issuesRef = new IssuesTab[1];
        LoggerTab[] loggerRef = new LoggerTab[1];

        // Gerçek (kalıcı) bir Entry'nin düşmesi gereken HER yere (History, Site map, Logger,
        // pasif/secret tarayıcı) aynı şekilde dağıtır. Proxy VE Crawler aynı yoldan besler (ikisi de
        // önce HistoryStore'dan gerçek bir id alır), böylece Logger ve geçmiş hep tutarlı kalır.
        passiveScan = new LivePassiveScan((issues, source) -> issuesRef[0].add(issues, source));
        java.util.function.Consumer<Entry> recordEntry = (Entry e) -> {
            historyRef[0].add(e);
            if (siteMapRef[0] != null) {
                siteMapRef[0].add(e);
            }
            if (loggerRef[0] != null) {
                loggerRef[0].add(e);
            }
            if (issuesRef[0] != null) {
                passiveScan.submit(e);
            }
        };

        try {
            engine = new Engine(Engine.defaultDataDir(), projectDir,
                    e -> Platform.runLater(() -> recordEntry.accept(e)));
        } catch (Exception ex) {
            Ui.showAlert(Alert.AlertType.ERROR, "Failed to start: " + ex);
            Platform.exit();
            return;
        }

        TabPane tabs = new TabPane();
        // Hangi trafiğin History'ye yazıldığını pencerenin altında her zaman gösterir (Settings'ten değiştirilir).
        CaptureIndicator captureIndicator = new CaptureIndicator(engine.capture, engine.scope);
        // Kapsam kapısının modu ve bu oturumdaki engellenen/uyarılan sayıları aynı durum çubuğunda.
        javafx.scene.layout.Region guardSpacer = new javafx.scene.layout.Region();
        javafx.scene.layout.HBox.setHgrow(guardSpacer, javafx.scene.layout.Priority.ALWAYS);
        captureIndicator.getChildren().addAll(new NetworkIndicator(engine.network), guardSpacer, new ScopeGuardIndicator(engine.scopeGuard));

        TabPane requesterTabs = new TabPane();
        requesterTabs.getStyleClass().add("inner-tabs");
        TabPane fuzzerTabs = new TabPane();
        fuzzerTabs.getStyleClass().add("inner-tabs");
        int[] requesterCounter = {0};
        int[] fuzzerCounter = {0};

        DecoderTab decoderTab = new DecoderTab();
        java.util.function.Consumer<String> sendToDecoder = text -> {
            decoderTab.setInput(text);
            focus(tabs, decoderTab);
        };
        GraphQlTab[] graphqlRef=new GraphQlTab[1];
        java.util.function.Consumer<Entry> toGraphQl=FullEntries.wrap(e -> {
            if (graphqlRef[0]!=null) { graphqlRef[0].open(e); focus(tabs,graphqlRef[0]); }
        });
        java.util.function.Consumer<Entry> sendToRequester = FullEntries.wrap((Entry e) -> {
            requesterTabs.getTabs().add(new RequesterTab(engine, Integer.toString(++requesterCounter[0]), e, sendToDecoder, toGraphQl));
            requesterTabs.getSelectionModel().selectLast();
        });
        java.util.function.Consumer<Entry> sendToFuzzer = FullEntries.wrap((Entry e) -> {
            fuzzerTabs.getTabs().add(new FuzzerTab(engine, Integer.toString(++fuzzerCounter[0]), e, sendToDecoder, sendToRequester));
            fuzzerTabs.getSelectionModel().selectLast();
        });

        // Requester sekmesi: üstte "Yeni istek" butonu + alt sekmeler; açılışta bir boş sekme hazır.
        Button newRequester = new Button("+ New request (Ctrl+T)");
        newRequester.setOnAction(a -> sendToRequester.accept(blankEntry()));
        Button pasteCurl = new Button("Paste as cURL…");
        pasteCurl.setOnAction(a -> openCurlImportDialog(sendToRequester));
        Tab requester = new Tab("Requester", wrapWithToolbar(requesterTabs, newRequester,
                "Edit the request here and hit Send (Ctrl+Enter); double-click a tab title to rename it.", pasteCurl));
        requester.setClosable(false);
        sendToRequester.accept(blankEntry());

        // Fuzzer sekmesi: üstte "Yeni saldırı" butonu + alt sekmeler; açılışta bir boş sekme hazır.
        Button newFuzzer = new Button("+ New attack (Ctrl+T)");
        newFuzzer.setOnAction(a -> sendToFuzzer.accept(blankEntry()));
        Tab fuzzer = new Tab("Fuzzer", wrapWithToolbar(fuzzerTabs, newFuzzer,
                "Mark positions in the request with §marker§; double-click a tab title to rename it."));
        fuzzer.setClosable(false);
        sendToFuzzer.accept(blankEntry());

        DiffTab diffTab = new DiffTab();
        java.util.function.Consumer<String> sendToDiffA = text -> {
            diffTab.setA(text);
            focus(tabs, diffTab);
        };
        java.util.function.Consumer<String> sendToDiffB = text -> {
            diffTab.setB(text);
            focus(tabs, diffTab);
        };

        ScopeTab scopeTab = new ScopeTab(engine.scope);
        HistoryTab[] historyHolder = historyRef;
        Runnable onScopeChanged = () -> {
            scopeTab.refresh();
            captureIndicator.refresh();
            if (historyHolder[0] != null) {
                historyHolder[0].refreshScopeFilter();
            }
        };

        InspectorTab inspectorTab = new InspectorTab();
        java.util.function.Consumer<Entry> sendToInspector = FullEntries.wrap((Entry e) -> {
            inspectorTab.setRequest(e.request());
            focus(tabs, inspectorTab);
        });

        IssuesTab issuesTab = new IssuesTab(engine.findings, engine::backupBeforeDestructive);
        issuesTab.setOnCleared(passiveScan::discardPending);
        issuesRef[0] = issuesTab;
        ScansTab scansTab = new ScansTab(engine.scans);
        // ADD_ISSUE yeteneği onaylanmış eklentilerin bulguları da workbench'e düşer (FX thread'inde).
        engine.extensions.setIssueSink(issue -> Platform.runLater(() -> issuesTab.add(java.util.List.of(issue))));

        RewriteRulesTab rewriteRulesTab = new RewriteRulesTab(engine.rewriteRules);

        // OOB (bant dışı etkileşim) dinleyicisi ve aktif tarama motoru. Varsayılan arka uç yerel
        // (bu makinede, aynı ağ/lab hedefleri için); OOB sekmesinden kullanıcının kendi VPS'indeki
        // bir OobServerMain'e (RemoteOobClient ile) runtime'da geçilebilir — bkz. OobTab.
        // Yerel dinleyici LAN adresine bağlanır; kapsam yalnızca loopback hedefleri içeriyorsa loopback'e (SR-10).
        // Kimden olay kabul edileceği proje başına saklanır (varsayılan herkes).
        String oobLanHost = localBindHost();
        java.util.function.Supplier<String> oobBindHostNow = () -> OobServer.bindHostFor(engine.scope, oobLanHost);
        String oobBindHost = oobBindHostNow.get();
        com.harpoon.core.OobAcceptFrom oobAccept = com.harpoon.core.OobAcceptFrom.load(engine.projectDir());
        OobServer localOob = new OobServer("oob.harpoon.local", 8853, 8888, oobBindHost, oobBindHost);
        localOob.setAcceptFrom(oobAccept);
        java.util.concurrent.atomic.AtomicReference<OobBackend> activeOob =
                new java.util.concurrent.atomic.AtomicReference<>(localOob);
        this.activeOob = activeOob;
        // Aktif taramalar artık kalıcı tarama kuyruğundan (ScanScheduler) geçer: her iş bir profil, host başına hız
        // sınırı ve duraklat/sürdür/iptal ile çalışır. Tarayıcı aynı ActiveScanner'dır (aynı tespitler); OOB arka ucu
        // ve profilin genişletilmiş insertion point ayarı iş başına burada verilir.
        engine.scans.setScannerFactory(p -> new ActiveScanner(engine.senderFor(com.harpoon.core.ScopeGuard.Source.SCANNER), engine.scope)
                .withOob(activeOob::get, oobBindHost)
                .withExtendedInsertionPoints(p.extendedInsertionPoints()));
        engine.scans.setIssueSink((issues, source) -> Platform.runLater(() -> issuesTab.add(issues, source)));
        ScansTab[] scansRef = {scansTab};
        // Bağlam menüsündeki "Active scan": seçili isteği tarama kuyruğuna bir iş olarak ekler (profil sorar).
        java.util.function.Consumer<Entry> onActiveScan = FullEntries.wrap((Entry e) -> scansRef[0].promptAndScan(java.util.List.of(e)));

        // Vurgu/not (Annotations) ve kaydedilen istekler (Notebook) proje klasöründe kalıcı;
        // UI iş parçacığını bloklamamak için birleştirilmiş (debounced) arka plan yazımıyla kaydedilir.
        Annotations annotations = Annotations.loadOrCreate(projectDir.resolve("annotations.txt"));
        annotations.bindAutoSave(projectDir.resolve("annotations.txt"));
        this.annotations = annotations;
        com.harpoon.core.LegacyNames.migrateProjectFiles(projectDir);
        Notebook notebook = Notebook.loadOrCreate(projectDir.resolve("notebook.txt"));
        notebook.bindAutoSave(projectDir.resolve("notebook.txt"));
        this.notebook = notebook;

        // Action dispatcher: every programmatic action passes policy, scope, caps and the human-approval gate below,
        // and is recorded in actions.db, before any handler runs. ADD_NOTE and CREATE_REQUESTER_TAB are wired to the
        // real Annotations and Requester; the other types report "not wired yet" and execute nothing.
        com.harpoon.core.action.ActionDispatcher actionDispatcher = com.harpoon.core.action.ActionDispatcher
                .withDefaultPolicies(new FxApprovalGate(),
                        com.harpoon.core.action.ActionLog.open(projectDir.resolve(
                                com.harpoon.core.action.ActionLog.FILE_NAME)), engine.scope, engine.scopeGuard);
        actionDispatcher.register(com.harpoon.core.action.ActionType.ADD_NOTE, request -> {
            Entry t = request.target();
            if (t == null) {
                throw new IllegalArgumentException("ADD_NOTE needs a target entry");
            }
            String[] done = new String[1];
            onFxAndWait(() -> done[0] = com.harpoon.core.action.NoteAction.apply(annotations, request));
            return done[0];
        });
        actionDispatcher.register(com.harpoon.core.action.ActionType.CREATE_REQUESTER_TAB, request -> {
            Entry t = request.target();
            if (t == null) {
                throw new IllegalArgumentException("CREATE_REQUESTER_TAB needs a target entry");
            }
            onFxAndWait(() -> sendToRequester.accept(t));
            return "opened in Requester";
        });
        this.actionDispatcher = actionDispatcher;
        // Kayıtlı History filtreleri proje dosyasından arka planda okunur (UI iş parçacığı bloklanmaz);
        // History sekmesi bu yükleme bitince ilgili denetimleri açar.
        CompletableFuture<SavedFilters> savedFilters = SavedFilters.openInBackground(projectDir.resolve("savedfilters.txt"));
        this.savedFilters = savedFilters;

        java.util.function.Consumer<Entry> toRequesterAndSelect = (Entry e) -> {
            sendToRequester.accept(e);
            focus(tabs, requester);
        };
        java.util.function.Consumer<Entry> toFuzzerAndSelect = (Entry e) -> {
            sendToFuzzer.accept(e);
            focus(tabs, fuzzer);
        };
        java.util.function.Consumer<Entry> toNotebook = FullEntries.wrap((Entry e) ->
                notebook.add(e.method() + " " + e.path(), "", e));

        // Hedef Haritası: tam bağlam menüsü (Requester, Fuzzer, Active Scan, Notebook, Scope, Copy URL/cURL) ile.
        SiteMapTab siteMapTab = new SiteMapTab(
                toRequesterAndSelect, toFuzzerAndSelect, onActiveScan, toNotebook, engine.scope, onScopeChanged, engine.tags);
        siteMapRef[0] = siteMapTab;

        LoggerTab loggerTab = new LoggerTab(annotations, toRequesterAndSelect, toNotebook, engine.scope);
        loggerRef[0] = loggerTab;
        NotebookTab notebookTab = new NotebookTab(notebook, toRequesterAndSelect, engine.tags);

        // Crawler, ziyaret ettiği her sayfayı proxy'nin kullandığı AYNI yoldan (önce HistoryStore'dan
        // gerçek bir id alıp) History/SiteMap/Logger/Issues'a düşürür.
        java.util.function.Consumer<Entry> crawlerOnEntry = (Entry e) ->
                engine.history.add(e, assigned -> Platform.runLater(() -> recordEntry.accept(assigned)));
        // Crawl işleri de aynı kuyruktan geçer; ziyaret edilen her sayfa proxy ile AYNI yoldan History'ye düşer.
        engine.scans.setCrawlEntrySink(crawlerOnEntry);
        CrawlerTab crawlerTab = new CrawlerTab(engine, crawlerOnEntry);
        this.crawlerTab = crawlerTab;

        WebSocketTab webSocketTab = new WebSocketTab(engine);
        engine.setWsFrameListener(webSocketTab::addFrame);

        // Yerel Chromium'un DevTools (CDP) uç noktasından tarayıcının gözlemlediği trafik; proxy History'si değildir.
        BrowserTab browserTab = new BrowserTab(engine.projectDir(), engine.scope, engine.history,
                (issue, entry) -> Platform.runLater(() -> issuesTab.add(java.util.List.of(issue), entry)));
        this.browserTab = browserTab;

        AccessControlTab accessControlTab = new AccessControlTab(engine);
        java.util.function.Consumer<Entry> sendToAccessControl = FullEntries.wrap((Entry e) -> {
            accessControlTab.setBaseline(e);
            focus(tabs, accessControlTab);
        });

        CollectionsTab collectionsTab = new CollectionsTab(engine, (Entry e, com.harpoon.core.RequesterCollections.Tab saved) -> {
            sendToRequester.accept(e);
            // the tab just added: give it the toggles it was saved with
            if (requesterTabs.getTabs().getLast() instanceof RequesterTab opened) {
                opened.applySavedOptions(saved);
            }
            focus(tabs, requester);
        });
        IdentityMatrixTab identityMatrixTab = new IdentityMatrixTab(engine, issues -> {
            issuesTab.add(issues);
            focus(tabs, issuesTab);
        });

        SessionRulesTab sessionRulesTab = new SessionRulesTab(engine.sessionRules, engine.upstreamFor(com.harpoon.core.ScopeGuard.Source.MACRO), engine::backupBeforeDestructive);

        GraphQlTab graphqlTab=new GraphQlTab(engine,projectDir,toRequesterAndSelect,toFuzzerAndSelect);
        graphqlRef[0]=graphqlTab;
        HistoryTab history = new HistoryTab(engine,
                toRequesterAndSelect,
                toFuzzerAndSelect,
                sendToDecoder, sendToDiffA, sendToDiffB, sendToInspector, onActiveScan,
                sendToAccessControl, toNotebook, onScopeChanged, toGraphQl, savedFilters, annotations);
        historyRef[0] = history;
        AiAssistantTab aiAssistantTab = new AiAssistantTab(engine, history::selectedEntryIds, actionDispatcher);
        this.aiAssistantTab = aiAssistantTab;

        WstgChecklist checklist = WstgChecklist.loadOrCreate(projectDir.resolve("checklist.json"));
        checklist.bindAutoSave(projectDir.resolve("checklist.json"));
        this.checklist = checklist;
        ChecklistTab checklistTab = new ChecklistTab(checklist, history::selectedEntryIds, id -> {
            history.selectEntryById(id);
            focus(tabs, history);
        }, id -> engine.history.getPreview(id).thenApply(java.util.Objects::nonNull));

        // Geçmiş arka planda, en yeniden başlayarak ve partiler halinde yüklenir: FX thread'i veritabanını beklemez,
        // bellekte yalnızca en yeni pencere (HistoryLoader.DEFAULT_WINDOW) tutulur; eskiler History'den sayfalanır.
        Runnable showSamples = () -> {
            // Gerçek trafik yoksa arayüzü inceleyebilmek için örnek verilerle doldur (yalnızca bellekte;
            // addTransient sayesinde örnek "example.com" kuralı kullanıcının scope.txt dosyasına sızmaz).
            var samples = SampleData.entries();
            for (Entry e : samples) {
                history.add(e);
                siteMapTab.add(e);
                // Örnek verinin bulguları kalıcı findings.db'ye yazılmaz (kullanıcının projesine sızmasın).
            }
            loggerTab.addAll(samples);
            // Diğer araç sekmelerine de örnek içerik koy.
            sendToRequester.accept(samples.get(1));   // POST /login — düzenleyip tekrar gönderilebilir
            sendToFuzzer.accept(samples.get(1));
            inspectorTab.setRequest(samples.get(1).request());
            diffTab.setA(RawHttp.toView(samples.get(6).response(), true).text());  // 401
            diffTab.setB(RawHttp.toView(samples.get(2).response(), true).text());  // 200
            decoderTab.setInput("dGVzdCBwYXlsb2FkIC0gaGFycG9vbiBkZW1v");               // base64 örnek
            engine.scope.addTransient("example.com");
            scopeTab.refresh();
        };
        FullEntries.use(engine.history);
        historyOpen = HistoryOpen.start(engine.history, com.harpoon.core.HistoryLoader.DEFAULT_WINDOW, history, siteMapTab::add,
                loggerTab::addAll, (found, e) -> issuesTab.add(found, e), showSamples);

        Scene[] sceneRef = new Scene[1];
        Theme initialTheme = Theme.load();
        Runnable openSetupWizard = () -> SetupWizard.show(stage, engine,
                engine.listeningPort() > 0 ? engine.listeningPort() : DEFAULT_PORT,
                report -> {
                    if (settingsTab != null) settingsTab.launchIsolatedBrowser(report);
                });
        SettingsTab settings = new SettingsTab(engine, DEFAULT_PORT, initialTheme, projectDir, (Theme t) -> {
            if (sceneRef[0] != null) {
                t.applyTo(sceneRef[0]);
                t.save();
            }
        }, openSetupWizard, actionDispatcher);
        this.settingsTab = settings;
        // Sekmeler düz bir liste yerine 5 işlevsel gruba ayrılır (üst sekme = kategori, içinde kendi
        // TabPane'i); her grubun rengi aynı kalır (Traffic mavi, Attack kırmızı, Recon yeşil, Analysis
        // amber, Config gri). focus(tabs, leafTab) hem üst grubu hem alttaki sekmeyi seçer.
        InterceptTab interceptTab = new InterceptTab(engine, sendToDecoder);
        TokenAnalyzerTab tokenAnalyzerTab = new TokenAnalyzerTab(engine);
        OobTab oobTab = new OobTab(activeOob, oobBindHostNow, engine.scope, engine.projectDir(), oobAccept);
        ExtensionsTab extensionsTab = new ExtensionsTab(engine.extensions);
        // JWKS "Fetch once" isteği kapsam kapısından geçer ve host Kapsam'da değilse hiç gönderilmez.
        JwtTab jwtTab = new JwtTab(sendToDecoder, engine.upstreamFor(com.harpoon.core.ScopeGuard.Source.OTHER),
                h -> !engine.scope.isEmpty() && engine.scope.contains(h));

        final String TRAFFIC_COLOR = "#58a6ff";
        final String ATTACK_COLOR = "#f85149";
        final String RECON_COLOR = "#3fb950";
        final String ANALYSIS_COLOR = "#d6a622";
        final String CONFIG_COLOR = "#9ea1aa";

        ImportedTab imported = new ImportedTab();
        OpenApiTab openApi = new OpenApiTab(engine, toRequesterAndSelect, toFuzzerAndSelect, siteMapTab::addImported);
        // Custom declarative checks (.hcheck.json): list/enable/validate and run the enabled ones on the selected
        // History row. Passive checks read the stored response (no traffic); active checks re-send only for in-scope
        // hosts through the scope-guarded scanner sender.
        com.harpoon.core.check.CheckStore checkStore = com.harpoon.core.check.CheckStore.discover(projectDir);
        engine.scans.setCustomChecks(checkStore::enabled, engine.senderFor(com.harpoon.core.ScopeGuard.Source.SCANNER),
                () -> customCheckOob(activeOob.get(), oobBindHostNow.get()));
        CustomChecksTab customChecksTab = new CustomChecksTab(
                checkStore,
                () -> {
                    Entry sel = history.selectedEntry();
                    return sel == null ? java.util.List.of() : java.util.List.of(sel);
                },
                issuesTab::add,
                engine.senderFor(com.harpoon.core.ScopeGuard.Source.SCANNER), engine.scope,
                () -> customCheckOob(activeOob.get(), oobBindHostNow.get()));

        history.browserButton().connect(settings::launchIsolatedBrowser);
        interceptTab.browserButton().connect(settings::launchIsolatedBrowser);
        Tab trafficGroup = groupTab("Traffic", TRAFFIC_COLOR, history, imported, interceptTab, webSocketTab, new LiveStreamsTab(engine), browserTab);
        Tab attackGroup = groupTab("Attack", ATTACK_COLOR, requester, fuzzer, tokenAnalyzerTab, accessControlTab, identityMatrixTab, collectionsTab);
        Tab reconGroup = groupTab("Recon", RECON_COLOR, siteMapTab, crawlerTab, notebookTab, loggerTab, checklistTab);
        Tab analysisGroup = groupTab("Analysis", ANALYSIS_COLOR, aiAssistantTab, inspectorTab, decoderTab, diffTab, jwtTab, issuesTab, scansTab, customChecksTab, graphqlTab, openApi);
        Tab configGroup = groupTab("Config", CONFIG_COLOR,
                scopeTab, new ScopeGuardTab(engine.scopeGuard, engine.history::getPreview, id -> {
                    history.selectEntryById(id);
                    focus(tabs, history);
                }), rewriteRulesTab, new MapRulesTab(engine.mapRules), sessionRulesTab, new CookieJarTab(engine.cookies),
                new EnvironmentsTab(engine.environments, engine::backupBeforeDestructive), extensionsTab, oobTab, settings);

        tabs.getTabs().addAll(trafficGroup, attackGroup, reconGroup, analysisGroup, configGroup);

        // Son oturumun düzeni (seçili grup/sekme, bölme oranları) arayüz kurulduktan sonra geri yüklenir.
        // Proxy başlatılamazsa aşağıdaki focus(tabs, settings) yine geçerli olur.
        WorkspaceLayout workspace = new WorkspaceLayout(Preferences.userRoot().node("com/harpoon"),
                WorkspaceLayout::currentScreens);
        workspaceLayout = workspace;
        mainStage = stage;
        mainTabs = tabs;
        workspace.restoreTabs(tabs);

        // Komut paleti (Ctrl/Cmd+Shift+P): menü/araç çubuğu eylemleri ve "git" komutları tek kayıt defterinde;
        // davranışlar mevcut düğmelerin/menülerin kullandığı aynı lambdalardır.
        CommandRegistry commands = new CommandRegistry();
        CommandPalette palette = new CommandPalette(commands);
        AppCommands.register(commands, tabs, new AppCommands.Hooks(
                () -> {
                    sendToRequester.accept(blankEntry());
                    focus(tabs, requester);
                },
                () -> {
                    sendToFuzzer.accept(blankEntry());
                    focus(tabs, fuzzer);
                },
                () -> {
                    focus(tabs, requester);
                    openCurlImportDialog(sendToRequester);
                },
                () -> KeyboardShortcutsDialog.show(stage),
                openSetupWizard,
                () -> palette.show(stage),
                () -> !palette.isShowing(),
                history::selectedEntry, HistoryTab.fullEntry(engine, toRequesterAndSelect),
                HistoryTab.fullEntry(engine, toFuzzerAndSelect), HistoryTab.fullEntry(engine, onActiveScan)));

        commands.register("browser.open", "Open browser", java.util.List.of("chrome", "firefox", "launch", "proxy", "certificate"), () -> {
            focus(tabs, history);
            history.browserButton().open();
        });

        try {
            engine.startProxy("127.0.0.1", DEFAULT_PORT);
            settings.setStatus("Proxy listening on 127.0.0.1:" + DEFAULT_PORT);
        } catch (Exception ex) {
            settings.setStatus("Failed to start proxy: " + Ui.message(ex));
            focus(tabs, settings);
        }

        stage.addEventHandler(javafx.stage.WindowEvent.WINDOW_HIDDEN,e -> graphqlTab.cancelWork());
        stage.setTitle("Harpoon — " + projectDir.getFileName());
        Ui.applyAppIcon(stage);
        stage.setMinWidth(WorkspaceLayout.MIN_WIDTH);
        stage.setMinHeight(WorkspaceLayout.MIN_HEIGHT);
        BorderPane appRoot = new BorderPane(tabs);
        MenuBar menus = helpMenu(stage, () -> palette.show(stage));
        Menu fileMenu = new Menu("File");
        MenuItem importHar = new MenuItem("Import HAR…");
        importHar.setOnAction(ev -> imported.importHar(stage, () -> focus(tabs, imported)));
        fileMenu.getItems().add(importHar);
        MenuItem importOpenApi = new MenuItem("Import OpenAPI…");
        importOpenApi.setOnAction(e -> { var dialog = new OpenApiImportDialog(engine); dialog.initOwner(stage);
            dialog.showAndWait().ifPresent(result -> { openApi.load(result.document(), result.source()); focus(tabs, openApi); }); });
        fileMenu.getItems().add(importOpenApi);
        MenuItem exportProject = new MenuItem("Export project…"); exportProject.setOnAction(e -> ProjectArchiveUi.exportProject(stage, engine));
        MenuItem importProject = new MenuItem("Import project…"); importProject.setOnAction(e -> ProjectArchiveUi.importProject(stage, engine, false));
        MenuItem restoreBackup = new MenuItem("Restore from backup…"); restoreBackup.setOnAction(e -> ProjectArchiveUi.importProject(stage, engine, true));
        MenuItem retention = new MenuItem("Backup retention…"); retention.setOnAction(e -> ProjectArchiveUi.retention(stage, engine));
        fileMenu.getItems().addAll(exportProject, importProject, restoreBackup, retention); menus.getMenus().addFirst(fileMenu);
        Label exposedBanner = new Label("Harpoon's proxy is reachable from the network. See Settings, Proxy listener.");
        exposedBanner.getStyleClass().add("warning-banner");
        exposedBanner.setPadding(new javafx.geometry.Insets(4, 8, 4, 8));
        exposedBanner.setMaxWidth(Double.MAX_VALUE);
        exposedBanner.setVisible(false);
        exposedBanner.managedProperty().bind(exposedBanner.visibleProperty());
        exposedBanner.setOnMouseClicked(e -> focus(tabs, settings));
        settings.setOnExposureChange(exposedBanner::setVisible);
        appRoot.setTop(new javafx.scene.layout.VBox(menus, exposedBanner));
        appRoot.setBottom(captureIndicator);
        Scene scene = new Scene(appRoot, 1280, 820);
        scene.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (!ev.isControlDown() && !ev.isMetaDown()) {
                return;
            }
            CommandRegistry.Command byShortcut = commands.byShortcut(ev);
            if (byShortcut != null) {
                byShortcut.action().run();
                ev.consume();
                return;
            }
            if (ev.getCode() == KeyCode.T) {
                if (tabs.getSelectionModel().getSelectedItem() == attackGroup
                        && fuzzer.getTabPane() != null
                        && fuzzer.getTabPane().getSelectionModel().getSelectedItem() == fuzzer) {
                    sendToFuzzer.accept(blankEntry());
                } else {
                    sendToRequester.accept(blankEntry());
                    focus(tabs, requester);
                }
                ev.consume();
            } else if (ev.getCode() == KeyCode.W) {
                if (tabs.getSelectionModel().getSelectedItem() == attackGroup && requester.getTabPane() != null) {
                    Tab activeAttackSub = requester.getTabPane().getSelectionModel().getSelectedItem();
                    if (activeAttackSub == requester && requesterTabs.getTabs().size() > 1) {
                        Tab sel = requesterTabs.getSelectionModel().getSelectedItem();
                        if (sel != null && sel.isClosable()) {
                            requesterTabs.getTabs().remove(sel);
                            ev.consume();
                        }
                    } else if (activeAttackSub == fuzzer && fuzzerTabs.getTabs().size() > 1) {
                        Tab sel = fuzzerTabs.getSelectionModel().getSelectedItem();
                        if (sel != null && sel.isClosable()) {
                            fuzzerTabs.getTabs().remove(sel);
                            ev.consume();
                        }
                    }
                }
            }
        });
        sceneRef[0] = scene;
        initialTheme.applyTo(scene);
        stage.setScene(scene);
        workspace.restoreWindow(stage);
        stage.show();
        if (firstRun && offerSetupWizard) {
            ProjectChooser.markSetupWizardShown();
            Platform.runLater(openSetupWizard);
        }
    }

    /**
     * Verilen sekmeleri kendi iç {@link TabPane}'ine sahip tek bir üst kategori sekmesi altında
     * gruplar (ör. "Traffic" başlığı altında History/Intercept/WebSocket). İç TabPane, {@link #focus}
     * geri bulabilsin diye üst grup sekmesine bir referans tutar.
     */
    static Tab groupTab(String title, String colorHex, Tab... children) {
        TabPane inner = new TabPane(children);
        inner.getStyleClass().add("inner-tabs");
        Tab group = new Tab(title, inner);
        group.setClosable(false);
        group.setGraphic(Ui.dot(colorHex));
        group.getProperties().put(WorkspaceLayout.KEY, title);
        inner.getProperties().put("group", group);
        return group;
    }

    /**
     * Herhangi bir yerden "şu sekmeye geç" isteğini, sekme artık bir kategori altında iç içe olsa
     * bile doğru şekilde uygular: önce üst kategori sekmesini, sonra içindeki hedef sekmeyi seçer.
     */
    static void focus(TabPane outer, Tab leaf) {
        TabPane inner = leaf.getTabPane();
        if (inner == null) {
            outer.getSelectionModel().select(leaf);
            return;
        }
        Object group = inner.getProperties().get("group");
        if (group instanceof Tab g) {
            outer.getSelectionModel().select(g);
        }
        inner.getSelectionModel().select(leaf);
    }

    /** Bir alt-sekme panelini üstte bir araç çubuğu (yeni-sekme butonu + ipucu) ile sarar. */
    private static BorderPane wrapWithToolbar(TabPane inner, Button newTabButton, String hint, Button... extraButtons) {
        Label hintLabel = Ui.hint(hint);
        FlowPane bar = new FlowPane(10, 6);
        bar.getChildren().add(newTabButton);
        if (extraButtons != null) {
            bar.getChildren().addAll(extraButtons);
        }
        bar.getChildren().add(hintLabel);
        bar.setPadding(new Insets(3, 6, 3, 6));
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("toolbar");
        return new BorderPane(inner, bar, null, null, null);
    }

    private static void openCurlImportDialog(java.util.function.Consumer<Entry> sendToRequester) {
        Dialog<ButtonType> dialog = Ui.styleDialog(new Dialog<>());
        dialog.setTitle("Paste as cURL");
        dialog.setHeaderText("Paste one curl command to open it in a new Requester tab.");
        TextArea input = Ui.mono(true);
        input.setPromptText("curl -i -s -k -X 'GET' 'https://example.com/'");
        input.setPrefRowCount(10);
        input.setPrefColumnCount(80);
        dialog.getDialogPane().setContent(input);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResizable(true);
        dialog.setOnShown(e -> input.requestFocus());
        dialog.showAndWait().ifPresent(button -> {
            if (button != ButtonType.OK) {
                return;
            }
            String command = input.getText();
            Thread.startVirtualThread(() -> {
                try {
                    CurlCommandParser.Parsed parsed = CurlCommandParser.parse(command);
                    Platform.runLater(() -> {
                        sendToRequester.accept(parsed.toEntry());
                        if (!parsed.ignoredFlags().isEmpty()) {
                            Ui.showAlert(Alert.AlertType.WARNING,
                                    "The request was imported, but these options were ignored:\n\n"
                                            + parsed.ignoredMessage());
                        }
                    });
                } catch (IllegalArgumentException ex) {
                    Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR,
                            "Could not import cURL command:\n" + ex.getMessage()));
                }
            });
        });
    }

    static MenuBar helpMenu(Stage owner) {
        return helpMenu(owner, null);
    }

    /** @param openPalette opens the command palette; {@code null} leaves the entry out */
    static MenuBar helpMenu(Stage owner, Runnable openPalette) {
        MenuItem shortcuts = new MenuItem("Keyboard shortcuts");
        shortcuts.setOnAction(a -> KeyboardShortcutsDialog.show(owner));
        MenuItem querySyntax = new MenuItem("Filter query syntax");
        querySyntax.setOnAction(a -> QuerySyntaxDialog.show(owner));
        MenuItem viewLogs = new MenuItem("View logs");
        viewLogs.setOnAction(a -> LogViewerWindow.show(owner));
        Menu help = new Menu("Help");
        help.getItems().addAll(shortcuts, querySyntax, viewLogs);
        if (openPalette != null) {
            MenuItem palette = new MenuItem("Command palette…");
            palette.setAccelerator(AppCommands.PALETTE_SHORTCUT);
            palette.setOnAction(a -> openPalette.run());
            help.getItems().add(palette);
        }
        return new MenuBar(help);
    }

    /**
     * Runs {@code work} on the JavaFX thread and waits for it, so an action handler reports "done" only when it is
     * done and a failure on the FX thread fails the action. Called from the dispatcher's handler thread.
     */
    private static void onFxAndWait(Runnable work) throws Exception {
        if (Platform.isFxApplicationThread()) {
            work.run();
            return;
        }
        CompletableFuture<Void> done = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                work.run();
                done.complete(null);
            } catch (RuntimeException e) {
                done.completeExceptionally(e);
            }
        });
        try {
            done.get(15, java.util.concurrent.TimeUnit.SECONDS);
        } catch (java.util.concurrent.ExecutionException e) {
            throw e.getCause() instanceof Exception cause ? cause : e;
        }
    }

    @Override
    public void stop() throws Exception {
        if (annotations != null) {
            annotations.flushAutoSave();
        }
        if (notebook != null) {
            notebook.flushAutoSave();
        }
        if (workspaceLayout != null && mainStage != null && mainTabs != null) {
            workspaceLayout.save(mainStage, mainTabs);
        }
        SavedFilters loadedFilters = savedFilters == null ? null : savedFilters.getNow(null);
        if (loadedFilters != null) {
            loadedFilters.flushAutoSave();
        }
        if (actionDispatcher != null) {
            actionDispatcher.close();      // writes the queued audit rows and closes actions.db
        }
        if (passiveScan != null) {
            passiveScan.close();
        }
        if (aiAssistantTab != null) aiAssistantTab.shutdown();
        if (crawlerTab != null) crawlerTab.shutdown();
        if (browserTab != null) {
            browserTab.shutdown();
        }
        if (settingsTab != null) {
            settingsTab.shutdown();
        }
        if (checklist != null) {
            checklist.flushAutoSave();
        }
        if (activeOob != null) {
            activeOob.get().stop();
        }
        if (historyOpen != null) {
            // Beklemeden: yükleyici hâlâ çalışıyorsa bir sonraki partide durur; henüz başlamadıysa başlar başlamaz.
            historyOpen.thenAccept(handle -> {
                if (handle != null) {
                    handle.cancel();
                }
            });
        }
        if (engine != null) {
            engine.close();
        }
        if (tempProjectDirToDelete != null) {
            deleteRecursively(tempProjectDirToDelete);
        }
    }

    /** "Geçici proje" seçildiğinde kapanışta klasörü gerçekten siler (en-iyi-çaba, hata sessizce yutulur). */
    private static void deleteRecursively(Path root) {
        if (root == null || !java.nio.file.Files.exists(root)) {
            return;
        }
        try (var stream = java.nio.file.Files.walk(root)) {
            stream.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    java.nio.file.Files.deleteIfExists(p);
                } catch (java.io.IOException ignored) {
                    // en-iyi-çaba temizlik
                }
            });
        } catch (java.io.IOException ignored) {
            // en-iyi-çaba temizlik
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
