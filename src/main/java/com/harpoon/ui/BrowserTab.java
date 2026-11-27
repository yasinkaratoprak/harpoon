package com.harpoon.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.browser.CdpClient;
import com.harpoon.browser.CdpEvent;
import com.harpoon.browser.CdpTargets;
import com.harpoon.browser.Loopback;
import com.harpoon.core.Scope;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import java.util.function.BiConsumer;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.io.IOException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * Yerel bir Chromium'a (uzaktan hata ayıklama portu; YALNIZCA loopback) bağlanıp açık sekmeleri listeler ve
 * seçilen sekmelerin gezinme, ağ ve konsol olaylarını KANIT olarak gösterir. Burası proxy History'si DEĞİLDİR:
 * kayıtlar tarayıcının kendi gözlemidir, projeye yazılmaz ve sayfalara hiçbir şey gönderilmez; yalnızca
 * Network/Page/Runtime alanları dinlemeye açılır. Üstbilgi/çerez/gövde alınmaz.
 */
final class BrowserTab extends Tab {

    static final int MAX_ROWS = 5_000;
    private static final int MAX_TEXT = 2_000;
    private static final int MAX_QUEUED = 50_000;
    private static final int MAX_TRACKED_REQUESTS = 10_000;
    private static final long COMMAND_SECONDS = 15;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
    private static final Executor BACKGROUND = task -> Thread.ofVirtual().name("harpoon-browser").start(task);

    /** Ağ ya da gezinme satırı; durum, yanıt gelince güncellenir. */
    static final class NetRow {
        final String time;
        final String tab;
        final String kind;
        final String method;
        final String url;
        final StringProperty status = new SimpleStringProperty();

        NetRow(String time, String tab, String kind, String method, String url, String status) {
            this.time = time;
            this.tab = tab;
            this.kind = kind;
            this.method = method;
            this.url = url;
            this.status.set(status);
        }
    }

    record ConsoleRow(String time, String tab, String level, String text) {
    }

    private final ObservableList<CdpTargets.Target> targets = FXCollections.observableArrayList();
    final ObservableList<NetRow> network = FXCollections.observableArrayList();
    final ObservableList<ConsoleRow> console = FXCollections.observableArrayList();
    private final TextField host = new TextField("127.0.0.1");
    private final TextField port = new TextField("9222");
    private final Label status = new Label();
    private final TableView<CdpTargets.Target> targetTable = new TableView<>(targets);

    // FX thread'ine ait durum
    private final Set<String> attachedTargets = new HashSet<>();
    private final Map<String, NetRow> requests = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, NetRow> eldest) {
            return size() > MAX_TRACKED_REQUESTS;
        }
    };

    // WebSocket thread'inden FX thread'ine toplu aktarım (WebSocketTab ile aynı desen)
    private final ConcurrentLinkedQueue<Runnable> queue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger queued = new AtomicInteger();
    private final AtomicBoolean drainScheduled = new AtomicBoolean();

    private final Map<String, String> sessions = new ConcurrentHashMap<>();   // sessionId -> sekme etiketi
    /** Attached tabs for the Cookies &amp; storage pane (FX thread only). */
    private final javafx.collections.ObservableList<BrowserStatePane.Attached> attachedTabs = FXCollections.observableArrayList();
    final BrowserStatePane statePane;
    final BrowserEvidencePane evidencePane;
    private final Object connectLock = new Object();
    private CdpClient client;           // connectLock ile korunur
    private String connectedTo = "";    // "host:port"

    BrowserTab() {
        this(null, null, null, null);
    }

    /** @param projectDir where encrypted browser state snapshots are offered ({@code null}: anywhere) */
    BrowserTab(java.nio.file.Path projectDir) {
        this(projectDir, null, null, null);
    }

    BrowserTab(java.nio.file.Path projectDir, Scope scope, HistoryStore history, BiConsumer<Issue, Entry> issueSink) {
        super("Browser");
        setClosable(false);

        host.setPrefColumnCount(10);
        port.setPrefColumnCount(6);
        Button list = new Button("List tabs");
        list.setOnAction(a -> refreshTargets());
        Button attach = new Button("Attach to selected tab");
        attach.setOnAction(a -> attachSelected());
        Button disconnect = new Button("Disconnect");
        disconnect.setOnAction(a -> disconnect());
        for (Button b : List.of(list, attach, disconnect)) {
            b.setMinWidth(Region.USE_PREF_SIZE);
        }
        FlowPane connectBar = new FlowPane(8, 6, Ui.labeled("Host:", host), Ui.labeled("Port:", port),
                list, attach, disconnect);
        connectBar.setAlignment(Pos.CENTER_LEFT);

        status.setWrapText(true);
        Label banner = Ui.hint("Browser-observed evidence in the network and console lists comes from the browser's DevTools "
                + "protocol on 127.0.0.1/::1 only, not from Harpoon's proxy. They are not History, are not saved to "
                + "the project. Headers, cookies and bodies are not captured in these lists.");

        targetTable.getColumns().add(column("Type", 80, t -> t.type()));
        targetTable.getColumns().add(column("Title", 260, t -> t.title()));
        targetTable.getColumns().add(column("URL", 440, t -> t.url()));
        targetTable.getColumns().add(column("State", 90, t -> attachedTargets.contains(t.id()) ? "Attached" : ""));
        targetTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        targetTable.setPlaceholder(Ui.placeholder("No tabs listed yet. Start Chromium with "
                + "--remote-debugging-port=9222 (loopback only), then click 'List tabs'."));

        TableView<NetRow> networkTable = new TableView<>(network);
        TableColumn<NetRow, String> statusColumn = new TableColumn<>("Status");
        statusColumn.setPrefWidth(130);
        statusColumn.setCellValueFactory(cd -> cd.getValue().status);
        networkTable.getColumns().add(column("Time", 95, r -> r.time));
        networkTable.getColumns().add(column("Tab", 150, r -> r.tab));
        networkTable.getColumns().add(column("Kind", 80, r -> r.kind));
        networkTable.getColumns().add(column("Method", 70, r -> r.method));
        networkTable.getColumns().add(column("URL", 520, r -> r.url));
        networkTable.getColumns().add(statusColumn);
        networkTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        networkTable.setPlaceholder(Ui.placeholder("Attach to a tab to record its navigation and network requests."));

        TableView<ConsoleRow> consoleTable = new TableView<>(console);
        consoleTable.getColumns().add(column("Time", 95, r -> r.time()));
        consoleTable.getColumns().add(column("Tab", 150, r -> r.tab()));
        consoleTable.getColumns().add(column("Level", 80, r -> r.level()));
        consoleTable.getColumns().add(column("Message", 700, r -> r.text()));
        consoleTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        consoleTable.setPlaceholder(Ui.placeholder("Console messages from attached tabs appear here."));

        Button clearNetwork = new Button("Clear");
        clearNetwork.setMinWidth(Region.USE_PREF_SIZE);
        clearNetwork.setOnAction(a -> {
            network.clear();
            requests.clear();
        });
        Button clearConsole = new Button("Clear");
        clearConsole.setMinWidth(Region.USE_PREF_SIZE);
        clearConsole.setOnAction(a -> console.clear());

        VBox targetsBox = box(new Label("Open tabs (from the browser's DevTools endpoint)"), null, targetTable);
        VBox networkBox = box(new Label("Network & navigation (browser-observed evidence)"), clearNetwork, networkTable);
        VBox consoleBox = box(new Label("Console (browser-observed evidence)"), clearConsole, consoleTable);
        SplitPane evidence = new SplitPane(targetsBox, networkBox, consoleBox);
        evidence.setOrientation(Orientation.VERTICAL);
        evidence.setDividerPositions(0.22, 0.65);
        statePane = new BrowserStatePane(() -> { synchronized (connectLock) { return client; } }, attachedTabs, projectDir);
        evidencePane = new BrowserEvidencePane(() -> { synchronized (connectLock) { return client; } },
                attachedTabs, scope, history, issueSink, this::post);
        VBox tools = new VBox(12, statePane, evidencePane);
        javafx.scene.control.ScrollPane stateScroll = new javafx.scene.control.ScrollPane(tools);
        stateScroll.setFitToWidth(true);
        SplitPane main = new SplitPane(evidence, stateScroll);
        main.setDividerPositions(0.55);

        VBox top = new VBox(6, connectBar, status, banner);
        top.setPadding(new Insets(8));
        BorderPane root = new BorderPane(main);
        root.setTop(top);
        setContent(root);
    }

    // ---- bağlantı eylemleri (test için paket görünürlüğünde; tamamlanma, arayüz güncellendikten sonradır) ----

    /** Girilen hosttaki tarayıcıdan açık sekmeleri okur; host loopback değilse hiçbir istek göndermeden reddeder. */
    CompletableFuture<Void> refreshTargets() {
        CompletableFuture<Void> done = new CompletableFuture<>();
        String h = host.getText().strip();
        if (refuseNonLoopback(h)) {
            done.complete(null);
            return done;
        }
        int p = parsePort();
        if (p < 0) {
            setStatus("Enter a port between 1 and 65535.", "status-warn");
            done.complete(null);
            return done;
        }
        setStatus("Listing tabs…", "status-warn");
        BACKGROUND.execute(() -> {
            try {
                List<CdpTargets.Target> found = CdpTargets.list(h, p);
                Platform.runLater(() -> {
                    List<CdpTargets.Target> pages = found.stream().filter(CdpTargets.Target::isPage).toList();
                    targets.setAll(pages);
                    setStatus(pages.isEmpty() ? "Connected, but the browser has no open tabs."
                            : "Found " + pages.size() + " tab(s). Select one and click 'Attach to selected tab'.",
                            "status-ok");
                    done.complete(null);
                });
            } catch (IOException | RuntimeException e) {
                Platform.runLater(() -> {
                    setStatus("Cannot list tabs: " + message(e) + " Is the browser running with "
                            + "--remote-debugging-port=" + p + "?", "status-err");
                    done.complete(null);
                });
            }
        });
        return done;
    }

    CompletableFuture<Void> attachSelected() {
        CdpTargets.Target selected = targetTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            setStatus("Select a tab in the list first.", "status-warn");
            return CompletableFuture.completedFuture(null);
        }
        return attach(selected);
    }

    /** Hedefe bir CDP oturumu açar ve yalnızca gözlem için Network/Page/Runtime alanlarını etkinleştirir. */
    CompletableFuture<Void> attach(CdpTargets.Target target) {
        CompletableFuture<Void> done = new CompletableFuture<>();
        String h = host.getText().strip();
        if (refuseNonLoopback(h)) {
            done.complete(null);
            return done;
        }
        int p = parsePort();
        if (p < 0) {
            setStatus("Enter a port between 1 and 65535.", "status-warn");
            done.complete(null);
            return done;
        }
        setStatus("Attaching…", "status-warn");
        BACKGROUND.execute(() -> {
            try {
                CdpClient c = connectedClient(h, p);
                String label = labelOf(target);
                String sessionId = c.attachToTarget(target.id()).get(COMMAND_SECONDS, TimeUnit.SECONDS);
                sessions.put(sessionId, label);
                for (String enable : List.of("Network.enable", "Page.enable", "Runtime.enable")) {
                    c.sendToSession(sessionId, enable, Map.of()).get(COMMAND_SECONDS, TimeUnit.SECONDS);
                }
                Platform.runLater(() -> {
                    attachedTabs.removeIf(t -> t.sessionId().equals(sessionId));
                    attachedTabs.add(new BrowserStatePane.Attached(sessionId, label));
                    attachedTargets.add(target.id());
                    targetTable.refresh();
                    setStatus("Attached to " + label + ". Recording browser-observed events.", "status-ok");
                    done.complete(null);
                });
            } catch (Exception e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                Platform.runLater(() -> {
                    setStatus("Attach failed: " + message(e), "status-err");
                    done.complete(null);
                });
            }
        });
        return done;
    }

    /** Bağlantıyı kapatır; toplanan kanıt satırları kalır (Clear ile silinir). */
    void disconnect() {
        CdpClient c;
        synchronized (connectLock) {
            c = client;
            client = null;
            connectedTo = "";
        }
        CompletableFuture<Void> cleanup = evidencePane.reset();
        sessions.clear();
        attachedTabs.clear();
        attachedTargets.clear();
        targetTable.refresh();
        if (c != null) {
            cleanup.orTimeout(COMMAND_SECONDS * 2, TimeUnit.SECONDS).whenComplete((v, e) -> c.close());
        }
        setStatus("Disconnected.", null);
    }

    /** Uygulama kapanırken arayüze dokunmadan bağlantıyı bırakır. */
    void shutdown() {
        CompletableFuture<Void> cleanup = evidencePane.reset();
        CdpClient c;
        synchronized (connectLock) {
            c = client;
            client = null;
        }
        if (c != null) {
            cleanup.orTimeout(COMMAND_SECONDS * 2, TimeUnit.SECONDS).whenComplete((v, e) -> c.close());
        }
    }

    private CdpClient connectedClient(String h, int p) throws IOException {
        synchronized (connectLock) {
            String wanted = h + ":" + p;
            if (client != null && client.isOpen()) {
                if (!connectedTo.equals(wanted)) {
                    throw new IOException("Already connected to " + connectedTo + "; disconnect first.");
                }
                return client;
            }
            String url = CdpTargets.browserWebSocketUrl(h, p);
            CdpClient c = CdpClient.connect(url);
            c.subscribeAll(this::onEvent);
            c.whenClosed().thenRun(() -> Platform.runLater(() -> connectionClosed(c)));
            client = c;
            connectedTo = wanted;
            return c;
        }
    }

    private void connectionClosed(CdpClient c) {
        synchronized (connectLock) {
            if (client != c) {
                return;   // biz kapattık (disconnect) ya da yeni bağlantı kuruldu
            }
            client = null;
            connectedTo = "";
        }
        evidencePane.reset();
        sessions.clear();
        attachedTabs.clear();
        attachedTargets.clear();
        targetTable.refresh();
        setStatus("The browser closed the connection.", "status-warn");
    }

    // ---- olaylar (WebSocket thread'i): küçük, değişmez güncellemelere çevrilip kuyruğa konur ----

    private void onEvent(CdpEvent ev) {
        JsonNode p = ev.params();
        String tab = ev.sessionId() == null ? "browser" : sessions.getOrDefault(ev.sessionId(), "tab");
        String time = LocalTime.now().format(TIME);
        switch (ev.method()) {
            case "Network.requestWillBeSent" -> {
                String key = key(ev, p);
                String method = clip(p.path("request").path("method").asText(""), 16);
                String url = clip(oneLine(p.path("request").path("url").asText("")), MAX_TEXT);
                int redirected = p.path("redirectResponse").path("status").asInt(-1);
                post(() -> {
                    if (redirected >= 0) {
                        setRequestStatus(key, redirected + " (redirect)");
                    }
                    addRequest(key, new NetRow(time, tab, "Request", method, url, "…"));
                });
            }
            case "Network.responseReceived" -> {
                String key = key(ev, p);
                String code = p.path("response").path("status").asText("?");
                post(() -> setRequestStatus(key, code));
            }
            case "Network.loadingFailed" -> {
                String key = key(ev, p);
                String error = clip(oneLine(p.path("errorText").asText("failed")), 120);
                post(() -> setRequestStatus(key, "failed: " + error));
            }
            case "Page.frameNavigated" -> {
                JsonNode frame = p.path("frame");
                if (!frame.has("parentId")) {   // yalnızca ana çerçevenin gezintisi
                    String url = clip(oneLine(frame.path("url").asText("")), MAX_TEXT);
                    post(() -> addRow(new NetRow(time, tab, "Navigate", "NAV", url, "navigated")));
                }
            }
            case "Runtime.consoleAPICalled" -> {
                String level = clip(p.path("type").asText("log"), 20);
                String text = consoleText(p.path("args"));
                post(() -> addConsole(new ConsoleRow(time, tab, level, text)));
            }
            case "Runtime.exceptionThrown" -> {
                JsonNode details = p.path("exceptionDetails");
                String text = clip(oneLine(details.path("exception").path("description")
                        .asText(details.path("text").asText("exception"))), MAX_TEXT);
                post(() -> addConsole(new ConsoleRow(time, tab, "exception", text)));
            }
            case "Target.detachedFromTarget" -> {
                String sessionId = p.path("sessionId").asText("");
                post(() -> { evidencePane.detach(sessionId); sessions.remove(sessionId); attachedTabs.removeIf(t -> t.sessionId().equals(sessionId)); });
            }
            default -> {
                // ilgilenmediğimiz olaylar yok sayılır
            }
        }
    }

    private static String key(CdpEvent ev, JsonNode p) {
        return ev.sessionId() + "/" + p.path("requestId").asText("");
    }

    private void post(Runnable update) {
        if (queued.incrementAndGet() > MAX_QUEUED) {
            queued.decrementAndGet();   // arayüz yetişemiyor: yeni olay atılır, bellek sınırlı kalır
            return;
        }
        queue.add(update);
        if (drainScheduled.compareAndSet(false, true)) {
            Platform.runLater(this::drain);
        }
    }

    private void drain() {
        drainScheduled.set(false);
        Runnable update;
        int handled = 0;
        while (handled < 2_000 && (update = queue.poll()) != null) {
            queued.decrementAndGet();
            update.run();
            handled++;
        }
        trim(network);
        trim(console);
        if (!queue.isEmpty() && drainScheduled.compareAndSet(false, true)) {
            Platform.runLater(this::drain);
        }
    }

    // ---- FX thread'inde durum güncelleme ----

    private void addRequest(String key, NetRow row) {
        addRow(row);
        requests.put(key, row);
    }

    private void addRow(NetRow row) {
        network.add(row);
    }

    private void addConsole(ConsoleRow row) {
        console.add(row);
    }

    private void setRequestStatus(String key, String text) {
        NetRow row = requests.get(key);
        if (row != null) {
            row.status.set(text);
        }
    }

    private static void trim(ObservableList<?> rows) {
        int excess = rows.size() - MAX_ROWS;
        if (excess > 0) {
            rows.remove(0, Math.min(rows.size(), excess + MAX_ROWS / 10));
        }
    }

    // ---- yardımcılar ----

    private boolean refuseNonLoopback(String h) {
        if (Loopback.isLoopbackHost(h)) {
            return false;
        }
        setStatus("Refused: only loopback hosts (127.0.0.1 or ::1) are allowed, not '" + clip(h, 60)
                + "'. Nothing was sent.", "status-err");
        return true;
    }

    private int parsePort() {
        try {
            int p = Integer.parseInt(port.getText().strip());
            return p >= 1 && p <= 65535 ? p : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private void setStatus(String text, String styleClass) {
        status.setText(text);
        status.getStyleClass().removeAll("status-ok", "status-warn", "status-err");
        if (styleClass != null) {
            status.getStyleClass().add(styleClass);
        }
    }

    private static String labelOf(CdpTargets.Target t) {
        String title = t.title().isBlank() ? t.url() : t.title();
        return clip(oneLine(title), 40);
    }

    private static String message(Throwable e) {
        Throwable cause = e instanceof java.util.concurrent.ExecutionException && e.getCause() != null ? e.getCause() : e;
        String m = cause.getMessage();
        return clip(oneLine(m == null || m.isBlank() ? cause.getClass().getSimpleName() : m), 300);
    }

    /** Konsol argümanlarını tek satırlık özete çevirir (ilkel değerler olduğu gibi, nesneler açıklamasıyla). */
    static String consoleText(JsonNode args) {
        StringBuilder sb = new StringBuilder();
        for (JsonNode arg : args) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            if (arg.has("value")) {
                JsonNode value = arg.get("value");
                sb.append(value.isTextual() ? value.asText() : value.toString());
            } else if (arg.hasNonNull("description")) {
                sb.append(arg.get("description").asText());
            } else {
                sb.append(arg.path("type").asText("?"));
            }
            if (sb.length() > MAX_TEXT) {
                break;
            }
        }
        return clip(oneLine(sb.toString()), MAX_TEXT);
    }

    /** Satır sonu ve kontrol karakterlerini boşluğa çevirir (tablo hücresi tek satır). */
    static String oneLine(String s) {
        return s.replaceAll("[\\p{Cntrl}]+", " ").strip();
    }

    static String clip(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    private static VBox box(Label title, Button action, TableView<?> table) {
        FlowPane head = action == null ? new FlowPane(8, 4, title) : new FlowPane(8, 4, title, action);
        head.setAlignment(Pos.CENTER_LEFT);
        VBox.setVgrow(table, Priority.ALWAYS);
        VBox box = new VBox(4, head, table);
        box.setPadding(new Insets(4));
        return box;
    }

    private static <T> TableColumn<T, String> column(String title, double width, Function<T, String> value) {
        TableColumn<T, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(value.apply(cd.getValue())));
        return c;
    }
}
