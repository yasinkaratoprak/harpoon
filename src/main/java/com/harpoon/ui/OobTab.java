package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.OobAcceptFrom;
import com.harpoon.core.OobApiKeyStore;
import com.harpoon.core.OobBackend;
import com.harpoon.core.OobEvent;
import com.harpoon.core.OobServer;
import com.harpoon.core.RemoteOobClient;
import com.harpoon.core.Scope;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.Separator;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.prefs.Preferences;

/**
 * OOB (bant dışı etkileşim) arka ucunu yönetir: başlat/durdur, token üretimi, gelen DNS/HTTP
 * olaylarının tablosu — ve hangi arka ucun aktif olduğu: <b>Local</b> (bu makinede, {@link OobServer}
 * olarak; aynı ağ/lab hedefleri için) ya da <b>Remote</b> (kullanıcının kendi VPS'inde
 * {@code OobServerMain} ile çalışan bir koleksiyoncuya {@link RemoteOobClient} üzerinden
 * bağlanarak; internetten erişilebilen herhangi bir hedef için). {@link ActiveScanner} ve bu
 * sekme aynı {@code AtomicReference}'ı paylaşır; mod değişimi runtime'da, proje/motor yeniden
 * başlatılmadan etkili olur.
 */
final class OobTab extends Tab {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final Preferences PREFS = Preferences.userRoot().node("com/harpoon");

    private final AtomicReference<OobBackend> activeOob;
    /** Yerel dinleyicinin bağlanacağı adres; kapsam yalnızca loopback ise loopback (her "Use local"da yeniden sorulur). */
    private final Supplier<String> bindHost;
    private final Scope scope;
    /** "Accept from" listesinin saklandığı proje klasörü ({@code null}: saklanmaz). */
    private final Path projectDir;
    /** Yerel dinleyiciye verilen "accept from" listesi; yalnızca FX iş parçacığında değişir. */
    private OobAcceptFrom accept;
    private final TextField acceptFromField = new TextField();
    private final Label acceptStatus = new Label();
    private final Label boundLabel = new Label();

    /** Start/Connect gibi ağ/soket işlemleri bu arka plan havuzunda çalışır — JavaFX iş parçacığı bloklanmaz. */
    private final ExecutorService worker = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "harpoon-oob-ui");
        t.setDaemon(true);
        return t;
    });

    private final Label statusLabel = new Label();
    private final Button startButton = new Button("Start");
    private final Button stopButton = new Button("Stop");
    private final Button connectRemoteButton = new Button("Connect");
    private final TextField tokenField = readOnlyField(14);
    private final TextField dnsHostField = readOnlyField(40);
    private final TextField httpUrlField = readOnlyField(50);

    private final TextField localBaseDomainField = new TextField();
    private final TextField localDnsPortField = new TextField();
    private final TextField localHttpPortField = new TextField();
    private final TextField localAnswerIpField = new TextField();

    private final TextField remoteBaseDomainField = new TextField();
    private final TextField remoteApiUrlField = new TextField();
    private final PasswordField remoteApiKeyField = new PasswordField();
    private final TextField remoteFingerprintField = new TextField();
    private final CheckBox remoteAllowPlainHttp = new CheckBox("Allow plain HTTP (sends the key in clear text)");

    private final ObservableList<OobEvent> rows = FXCollections.observableArrayList();
    private final TableView<OobEvent> table = new TableView<>();

    OobTab(AtomicReference<OobBackend> activeOob, String bindHost) {
        this(activeOob, () -> bindHost, new Scope(), null, OobAcceptFrom.ANYONE);
    }

    /**
     * @param scope      projenin kapsamı ("Use Scope's addresses" ve loopback kararı için)
     * @param projectDir "accept from" listesinin saklandığı klasör ({@code null}: saklanmaz)
     * @param accept     projeden yüklenen liste (yerel dinleyiciye zaten verilmiş olmalı)
     */
    OobTab(AtomicReference<OobBackend> activeOob, Supplier<String> bindHost, Scope scope, Path projectDir,
           OobAcceptFrom accept) {
        super("OOB Listener");
        this.activeOob = activeOob;
        this.bindHost = bindHost;
        this.scope = scope;
        this.projectDir = projectDir;
        this.accept = accept == null ? OobAcceptFrom.ANYONE : accept;
        setClosable(false);

        OobBackend initial = activeOob.get();
        localBaseDomainField.setText(PREFS.get("oobLocalBaseDomain", initial.baseDomain()));
        localDnsPortField.setText(Integer.toString(PREFS.getInt("oobLocalDnsPort", initial.dnsPort())));
        localHttpPortField.setText(Integer.toString(PREFS.getInt("oobLocalHttpPort", initial.httpPort())));
        localAnswerIpField.setText(PREFS.get("oobLocalAnswerIp",
                initial instanceof OobServer os ? os.dnsAnswerIp() : "127.0.0.1"));
        localBaseDomainField.setPrefColumnCount(18);
        localDnsPortField.setPrefColumnCount(6);
        localHttpPortField.setPrefColumnCount(6);
        localAnswerIpField.setPrefColumnCount(12);

        remoteBaseDomainField.setText(PREFS.get("oobRemoteBaseDomain", ""));
        remoteBaseDomainField.setPromptText("oob.example.com");
        remoteApiUrlField.setText(PREFS.get("oobRemoteApiBaseUrl", ""));
        remoteApiUrlField.setPromptText("https://203.0.113.9:8443");
        remoteFingerprintField.setText(PREFS.get("oobRemoteFingerprint", ""));
        remoteFingerprintField.setPromptText("SHA-256 fingerprint printed by the collector");
        remoteFingerprintField.setPrefColumnCount(30);
        remoteAllowPlainHttp.setSelected(false);
        remoteApiKeyField.setText(OobApiKeyStore.load(Engine.defaultDataDir()));
        remoteApiKeyField.setPromptText("API key (set on the VPS with OobServerMain)");
        remoteBaseDomainField.setPrefColumnCount(18);
        remoteApiUrlField.setPrefColumnCount(22);
        remoteApiKeyField.setPrefColumnCount(22);

        Button useLocal = new Button("Use local");
        useLocal.setOnAction(a -> useLocal());
        FlowPane localRow = new FlowPane(8, 6,
                Ui.labeled("Local —  base domain:", localBaseDomainField),
                Ui.labeled("DNS port:", localDnsPortField),
                Ui.labeled("HTTP port:", localHttpPortField),
                Ui.labeled("DNS answer IP:", localAnswerIpField),
                useLocal);
        localRow.setAlignment(Pos.CENTER_LEFT);
        localRow.setRowValignment(VPos.CENTER);
        localRow.setPadding(new Insets(8, 8, 4, 8));

        // Yerel dinleyiciye kimin olay ekleyebileceği (SR-10): boşsa herkes; doluysa dışındakiler sayılır, kaydedilmez.
        acceptFromField.setText(this.accept.toString());
        acceptFromField.setPromptText("anyone (e.g. 10.0.0.0/24 192.0.2.7 ::1)");
        acceptFromField.setPrefColumnCount(28);
        Button fillFromScope = new Button("Use Scope's addresses");
        fillFromScope.setOnAction(a -> {
            acceptFromField.setText(OobAcceptFrom.fromScope(scope).toString());
            applyAcceptFrom();
        });
        Button applyAccept = new Button("Apply");
        applyAccept.setOnAction(a -> applyAcceptFrom());
        FlowPane acceptRow = new FlowPane(8, 6,
                Ui.labeled("Local —  accept events from:", acceptFromField), fillFromScope, applyAccept, acceptStatus);
        acceptRow.setAlignment(Pos.CENTER_LEFT);
        acceptRow.setRowValignment(VPos.CENTER);
        acceptRow.setPadding(new Insets(0, 8, 4, 8));
        Label acceptHint = new Label("Empty: events from anyone are recorded (the default, because a target's egress "
                + "address is often unknown). With IPv4/IPv6 addresses or CIDRs, events from any other source are "
                + "dropped and counted. DNS lookups usually come from the target's resolver, not from the target itself.");
        acceptHint.setWrapText(true);
        acceptHint.setPadding(new Insets(0, 8, 8, 8));
        acceptHint.getStyleClass().add("hint-label");
        boundLabel.setWrapText(true);
        boundLabel.setPadding(new Insets(0, 8, 8, 8));
        boundLabel.getStyleClass().add("hint-label");

        connectRemoteButton.setOnAction(a -> connectRemote());
        FlowPane remoteRow = new FlowPane(8, 6,
                Ui.labeled("Remote (your own VPS) —  base domain:", remoteBaseDomainField),
                Ui.labeled("Collector API URL:", remoteApiUrlField),
                Ui.labeled("API key:", remoteApiKeyField),
                Ui.labeled("Certificate fingerprint:", remoteFingerprintField),
                remoteAllowPlainHttp,
                connectRemoteButton);
        remoteRow.setAlignment(Pos.CENTER_LEFT);
        remoteRow.setRowValignment(VPos.CENTER);
        remoteRow.setPadding(new Insets(0, 8, 4, 8));

        Label remoteHint = new Label(
                "Remote mode talks to a headless collector you run on your own VPS (java -cp harpoon.jar "
                        + "com.harpoon.OobServerMain ...). Use the https:// API address and the certificate "
                        + "fingerprint that the collector prints at start-up. Delegate the base domain's NS records "
                        + "to a nameserver A-recorded to that VPS's IP — see README › \"Remote OOB collector\".");
        remoteHint.setWrapText(true);
        remoteHint.setPadding(new Insets(0, 8, 8, 8));
        remoteHint.getStyleClass().add("hint-label");

        startButton.setOnAction(a -> startActive());
        stopButton.setOnAction(a -> stopActive());
        refreshStatus();

        HBox statusRow = new HBox(8, new Label("Active:"), statusLabel, startButton, stopButton);
        statusRow.setAlignment(Pos.CENTER_LEFT);
        statusRow.setPadding(new Insets(4, 8, 8, 8));

        Button genToken = new Button("Generate new token");
        genToken.getStyleClass().add("button-primary");
        genToken.setOnAction(a -> generateToken());
        Button copyToken = new Button("Copy");
        copyToken.setOnAction(a -> Ui.copyToClipboard(tokenField.getText()));
        Button copyDns = new Button("Copy DNS");
        copyDns.setOnAction(a -> Ui.copyToClipboard(dnsHostField.getText()));
        Button copyHttp = new Button("Copy URL");
        copyHttp.setOnAction(a -> Ui.copyToClipboard(httpUrlField.getText()));
        // Etiket | esneyen alan | Kopyala: dar pencerede bile hiçbir etiket/düğme kesilmez.
        GridPane tokenRow = new GridPane();
        tokenRow.setHgap(8);
        tokenRow.setVgap(6);
        tokenRow.setPadding(new Insets(0, 8, 8, 8));
        ColumnConstraints labelColumn = new ColumnConstraints();
        labelColumn.setMinWidth(Region.USE_PREF_SIZE);
        ColumnConstraints fieldColumn = new ColumnConstraints();
        fieldColumn.setHgrow(Priority.ALWAYS);
        ColumnConstraints buttonColumn = new ColumnConstraints();
        buttonColumn.setMinWidth(Region.USE_PREF_SIZE);
        tokenRow.getColumnConstraints().addAll(labelColumn, fieldColumn, buttonColumn);
        for (TextField f : new TextField[] {tokenField, dnsHostField, httpUrlField}) {
            f.setMaxWidth(Double.MAX_VALUE);
        }
        tokenRow.add(genToken, 0, 0, 3, 1);
        tokenRow.add(new Label("Token:"), 0, 1);
        tokenRow.add(tokenField, 1, 1);
        tokenRow.add(copyToken, 2, 1);
        tokenRow.add(new Label("DNS host:"), 0, 2);
        tokenRow.add(dnsHostField, 1, 2);
        tokenRow.add(copyDns, 2, 2);
        tokenRow.add(new Label("HTTP URL:"), 0, 3);
        tokenRow.add(httpUrlField, 1, 3);
        tokenRow.add(copyHttp, 2, 3);

        table.getColumns().add(column("Token", 110, OobEvent::token));
        table.getColumns().add(column("Type", 60, OobEvent::type));
        table.getColumns().add(column("Source address", 140, OobEvent::remoteAddress));
        table.getColumns().add(column("Time", 80, e -> TIME.format(Instant.ofEpochMilli(e.timeMillis()))));
        table.getColumns().add(column("Detail", 420, OobEvent::detail));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No out-of-band (DNS / HTTP) interactions received yet. Start the listener, "
                + "generate a token and send its DNS host or HTTP URL to the target."));
        Ui.sortable(table, rows);

        Button clearEvents = new Button("Clear events");
        clearEvents.setOnAction(a -> {
            rows.clear();
            OobBackend backend = activeOob.get();
            worker.submit(backend::clear);
        });
        HBox tableBar = new HBox(8, clearEvents);
        tableBar.setAlignment(Pos.CENTER_LEFT);
        tableBar.setPadding(new Insets(0, 8, 4, 8));

        VBox tableBox = new VBox(4, tableBar, table);
        VBox.setVgrow(table, Priority.ALWAYS);

        VBox top = new VBox(localRow, acceptRow, acceptHint, remoteRow, remoteHint, new Separator(), statusRow, boundLabel,
                tokenRow);
        BorderPane root = new BorderPane(tableBox);
        root.setTop(top);
        setContent(root);

        Timeline poll = new Timeline(new KeyFrame(Duration.seconds(2), e -> {
            showEvents(activeOob.get().allEvents());
            refreshAccept();
        }));
        poll.setCycleCount(Timeline.INDEFINITE);
        poll.play();
    }

    /** Adds only what is new: refilling the table on every poll dropped the selected row. */
    private void showEvents(List<OobEvent> events) {
        int known = rows.size();
        if (events.size() >= known && events.subList(0, known).equals(rows)) {
            rows.addAll(events.subList(known, events.size()));
        } else {
            OobEvent selected = table.getSelectionModel().getSelectedItem();
            rows.setAll(events);
            if (selected != null) {
                table.getSelectionModel().select(selected);
            }
        }
    }

    /** Durdur/Başlat gibi hızlı, ağ gerektirmeyen çağrılar; FX iş parçacığında doğrudan çalıştırılır. */
    private void stopActive() {
        activeOob.get().stop();
        refreshStatus();
    }

    /** {@code start()} VPS'e ağ erişimi gerektirebileceği (uzak modda) için arka planda çalıştırılır. */
    private void startActive() {
        OobBackend backend = activeOob.get();
        worker.submit(() -> {
            Exception failure = null;
            try {
                backend.start();
            } catch (Exception e) {
                failure = e;
            }
            Exception finalFailure = failure;
            Platform.runLater(() -> {
                refreshStatus();
                if (finalFailure != null) {
                    Ui.showAlert(Alert.AlertType.ERROR, "Failed to start: " + Ui.message(finalFailure));
                }
            });
        });
    }

    /** Geçerli alan değerlerinden taze bir yerel {@link OobServer} kurup aktif arka ucu değiştirir. */
    private void useLocal() {
        String domain = localBaseDomainField.getText().trim();
        if (domain.isEmpty()) {
            warn("Base domain is required.");
            return;
        }
        int dnsPort;
        int httpPort;
        try {
            dnsPort = Ui.port(localDnsPortField.getText());
            httpPort = Ui.port(localHttpPortField.getText());
        } catch (NumberFormatException e) {
            warn("DNS port and HTTP port must be numbers from 1 to 65535.");
            return;
        }
        String host = bindHost.get();
        String answerIp = localAnswerIpField.getText().trim();
        if (answerIp.isEmpty()) {
            answerIp = host;
            localAnswerIpField.setText(answerIp);
        }

        OobServer fresh = new OobServer(domain, dnsPort, httpPort, answerIp, host);
        fresh.setAcceptFrom(accept);
        OobBackend previous = activeOob.getAndSet(fresh);
        if (previous != null) {
            previous.stop();
        }

        PREFS.put("oobLocalBaseDomain", domain);
        PREFS.putInt("oobLocalDnsPort", dnsPort);
        PREFS.putInt("oobLocalHttpPort", httpPort);
        PREFS.put("oobLocalAnswerIp", answerIp);

        backendChanged();
    }

    /** What is on screen came from the replaced backend: a payload copied from it would never reach the new one. */
    private void backendChanged() {
        rows.clear();
        tokenField.clear();
        dnsHostField.clear();
        httpUrlField.clear();
        refreshStatus();
    }

    /** Alandaki uzak koleksiyoncu bilgileriyle bağlanmayı dener; başarısızsa önceki arka uca dokunmaz. */
    private void connectRemote() {
        String domain = remoteBaseDomainField.getText().trim();
        String apiUrl = remoteApiUrlField.getText().trim();
        String apiKey = remoteApiKeyField.getText();
        if (domain.isEmpty() || apiUrl.isEmpty() || apiKey.isEmpty()) {
            warn("Base domain, collector API URL and API key are all required.");
            return;
        }

        RemoteOobClient client;
        try {
            client = new RemoteOobClient(domain, apiUrl, apiKey, remoteFingerprintField.getText().trim(),
                    remoteAllowPlainHttp.isSelected());
        } catch (RuntimeException e) {
            warn("Invalid configuration: " + Ui.message(e));
            return;
        }

        connectRemoteButton.setDisable(true);
        worker.submit(() -> {
            Exception failure = null;
            try {
                client.start();
            } catch (Exception e) {
                failure = e;
            }
            Exception finalFailure = failure;
            Platform.runLater(() -> {
                connectRemoteButton.setDisable(false);
                if (finalFailure != null) {
                    Ui.showAlert(Alert.AlertType.ERROR, "Could not connect: " + Ui.message(finalFailure));
                    return;
                }
                activeOob.get().stop();
                activeOob.set(client);

                PREFS.put("oobRemoteBaseDomain", domain);
                PREFS.put("oobRemoteApiBaseUrl", apiUrl);
                PREFS.put("oobRemoteFingerprint", remoteFingerprintField.getText().trim());
                OobApiKeyStore.save(Engine.defaultDataDir(), apiKey);

                backendChanged();
            });
        });
    }

    private void generateToken() {
        OobBackend oob = activeOob.get();
        String token = oob.newToken();
        tokenField.setText(token);
        dnsHostField.setText(oob.dnsHost(token));
        httpUrlField.setText(oob.httpUrl(bindHost.get(), token));
    }

    private void refreshStatus() {
        OobBackend oob = activeOob.get();
        boolean running = oob.isRunning();
        startButton.setDisable(running);
        stopButton.setDisable(!running);
        String kind = oob instanceof RemoteOobClient ? "Remote" : "Local";
        String state = running ? "Running" : "Stopped";
        String warn = (oob instanceof RemoteOobClient rc && rc.isPlainHttpToNonLoopback())
                ? "  ⚠ plain HTTP: the API key is sent in clear text"
                : "";
        statusLabel.setText(kind + " (" + oob.baseDomain() + ") — " + state + warn);
        boundLabel.setText(boundText(oob));
        refreshAccept();
    }

    /** Where the local listener listens (or will listen), so the owner sees who can reach it. */
    static String boundText(OobBackend oob) {
        if (!(oob instanceof OobServer s)) {
            return "Events are collected by the remote collector.";
        }
        String address = s.boundAddress();
        boolean loopback = address != null && (address.startsWith("127.") || address.equals("::1")
                || address.equals("0:0:0:0:0:0:0:1"));
        return (s.isRunning() ? "Listening on " : "Binds to ") + (address == null ? "all interfaces" : address)
                + " — DNS " + s.dnsPort() + "/udp, HTTP " + s.httpPort() + "/tcp"
                + (loopback ? " (loopback only: reachable from this machine)." : ".");
    }

    /** The accept-from summary and the dropped count of the local listener. */
    private void refreshAccept() {
        if (activeOob.get() instanceof OobServer s) {
            OobAcceptFrom a = s.acceptFrom();
            acceptStatus.setText((a.acceptsAnyone() ? "accepting from anyone" : "accepting from " + a.entries().size()
                    + " address rule(s)") + ", dropped: " + s.droppedEvents());
        } else {
            acceptStatus.setText("applies to the local listener");
        }
    }

    /** Applies the typed list to the local listener at once and saves it in the project (off the FX thread). */
    void applyAcceptFrom() {
        OobAcceptFrom parsed;
        try {
            parsed = OobAcceptFrom.parse(acceptFromField.getText());
        } catch (IllegalArgumentException e) {
            warn(Ui.message(e));
            return;
        }
        accept = parsed;
        acceptFromField.setText(parsed.toString());
        if (activeOob.get() instanceof OobServer s) {
            s.setAcceptFrom(parsed);
        }
        refreshAccept();
        if (projectDir != null) {
            Path dir = projectDir;
            worker.submit(() -> {
                try {
                    parsed.save(dir);
                } catch (IOException e) {
                    Platform.runLater(() -> warn("The accept-from list is in use but could not be saved: " + Ui.message(e)));
                }
            });
        }
    }

    private static void warn(String message) {
        Ui.showAlert(Alert.AlertType.WARNING, message);
    }

    private static TextField readOnlyField(int columns) {
        TextField field = new TextField();
        field.setEditable(false);
        field.setPrefColumnCount(columns);
        return field;
    }

    private static TableColumn<OobEvent, String> column(String title, double width, Function<OobEvent, String> f) {
        TableColumn<OobEvent, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
