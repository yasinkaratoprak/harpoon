package com.harpoon.ui;

import com.harpoon.core.CapturePolicy;
import com.harpoon.core.Engine;
import com.harpoon.core.UpstreamProxyConfig;
import com.harpoon.core.UpstreamProxySecretStore;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.layout.FlowPane;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.Tab;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.util.StringConverter;

import java.nio.file.Path;
import java.util.function.Consumer;
import java.util.prefs.Preferences;

/** Dinleme portu, HTTPS kök sertifika dışa aktarma, tema ve üst (upstream) proxy seçimi. */
final class SettingsTab extends Tab {

    private static final Preferences PREFS = Preferences.userRoot().node("com/harpoon");
    private static final String UPSTREAM_MODE_KEY = "upstreamProxyMode";
    private static final String UPSTREAM_HOST_KEY = "upstreamProxyHost";
    private static final String UPSTREAM_PORT_KEY = "upstreamProxyPort";
    private static final String UPSTREAM_USER_KEY = "upstreamProxyUser";
    // Not: parola artık burada (Preferences) değil, UpstreamProxySecretStore üzerinden
    // ~/.harpoon/upstream-proxy.pass dosyasında, sahibine özel izinlerle saklanır.

    private final Label proxyStatus = new Label();
    /** Shown while the proxy listens beyond loopback: who can reach it and how to point a device at it. */
    private final Label exposureBanner = new Label();
    private Consumer<Boolean> onExposureChange = exposed -> { };
    private final BrowserLauncherPane browserLauncher;
    /** The CA in use: its fingerprint (selectable, to compare with the browser), validity and any warning. */
    private final TextField caFingerprint = new TextField();
    private final Label caValidity = new Label();
    private final Label caWarning = new Label();

    SettingsTab(Engine engine, int initialPort, Theme initialTheme, Path projectDir, Consumer<Theme> onThemeChange) {
        this(engine, initialPort, initialTheme, projectDir, onThemeChange, () -> { });
    }

    SettingsTab(Engine engine, int initialPort, Theme initialTheme, Path projectDir,
                Consumer<Theme> onThemeChange, Runnable openSetupWizard) {
        this(engine, initialPort, initialTheme, projectDir, onThemeChange, openSetupWizard, null);
    }

    /** @param actions the session's action dispatcher (for the assistant's opt-in), or {@code null} */
    SettingsTab(Engine engine, int initialPort, Theme initialTheme, Path projectDir,
                Consumer<Theme> onThemeChange, Runnable openSetupWizard,
                com.harpoon.core.action.ActionDispatcher actions) {
        super("Settings");
        setClosable(false);
        browserLauncher = new BrowserLauncherPane(engine);
        selectedProperty().addListener((o, old, selected) -> { if (selected) browserLauncher.opened(); });

        ComboBox<Theme> theme = new ComboBox<>(FXCollections.observableArrayList(Theme.values()));
        theme.setCellFactory(cb -> themeCell());
        theme.setButtonCell(themeCell());
        theme.getSelectionModel().select(initialTheme);
        theme.valueProperty().addListener((o, old, t) -> {
            if (t != null) {
                onThemeChange.accept(t);
            }
        });

        ComboBox<String> uiFontCombo = new ComboBox<>(FXCollections.observableArrayList(
                "Inter", "Inter Medium", "System", "Helvetica Neue", "Arial"));
        if (!uiFontCombo.getItems().contains(Theme.uiFont())) {
            uiFontCombo.getItems().add(0, Theme.uiFont());
        }
        uiFontCombo.getSelectionModel().select(Theme.uiFont());

        ComboBox<String> monoFontCombo = new ComboBox<>(FXCollections.observableArrayList(
                "JetBrains Mono", "Menlo", "Consolas", "Monaco", "Courier New"));
        if (!monoFontCombo.getItems().contains(Theme.monoFont())) {
            monoFontCombo.getItems().add(0, Theme.monoFont());
        }
        monoFontCombo.getSelectionModel().select(Theme.monoFont());

        ComboBox<Integer> fontSizeCombo = new ComboBox<>(FXCollections.observableArrayList(12, 13, 14, 15, 16));
        fontSizeCombo.getSelectionModel().select(Integer.valueOf(Theme.fontSize()));

        ComboBox<String> smoothingCombo = new ComboBox<>(FXCollections.observableArrayList("auto", "gray", "lcd"));
        smoothingCombo.setCellFactory(cb -> smoothingCell());
        smoothingCombo.setButtonCell(smoothingCell());
        smoothingCombo.getSelectionModel().select(Theme.fontSmoothing());

        Runnable applyTypography = () -> {
            String uiF = uiFontCombo.getValue();
            String monoF = monoFontCombo.getValue();
            Integer sz = fontSizeCombo.getValue();
            String smoothing = smoothingCombo.getValue();
            if (uiF != null && monoF != null && sz != null && smoothing != null) {
                Theme.saveTypography(uiF, monoF, sz, smoothing);
                Theme active = theme.getValue() != null ? theme.getValue() : Theme.load();
                onThemeChange.accept(active);
            }
        };
        uiFontCombo.valueProperty().addListener((o, old, v) -> applyTypography.run());
        monoFontCombo.valueProperty().addListener((o, old, v) -> applyTypography.run());
        fontSizeCombo.valueProperty().addListener((o, old, v) -> applyTypography.run());
        smoothingCombo.valueProperty().addListener((o, old, v) -> applyTypography.run());

        HBox fontRow = new HBox(10,
                new Label("UI font:"), uiFontCombo,
                new Label("Code font:"), monoFontCombo,
                new Label("Size:"), fontSizeCombo,
                new Label("Smoothing:"), smoothingCombo);
        fontRow.setAlignment(Pos.CENTER_LEFT);

        TextField port = new TextField(Integer.toString(initialPort));
        port.setPrefColumnCount(6);
        ComboBox<String> listenOn = new ComboBox<>(FXCollections.observableArrayList(
                LISTEN_LOCAL, LISTEN_ALL));
        listenOn.getSelectionModel().select(0);
        TextField allowedClients = new TextField(com.harpoon.core.ProxyClientFilter.PRIVATE_NETWORKS.text());
        allowedClients.setPrefColumnCount(40);
        allowedClients.setPromptText("addresses or CIDRs, e.g. 192.168.1.0/24 10.0.0.7");
        HBox clientsRow = new HBox(8, new Label("Allow clients from:"), allowedClients);
        clientsRow.setAlignment(Pos.CENTER_LEFT);
        clientsRow.visibleProperty().bind(listenOn.getSelectionModel().selectedIndexProperty().isEqualTo(1));
        clientsRow.managedProperty().bind(clientsRow.visibleProperty());
        exposureBanner.setWrapText(true);
        exposureBanner.getStyleClass().add("warning-banner");
        exposureBanner.setPadding(new Insets(6));
        exposureBanner.setVisible(false);
        exposureBanner.managedProperty().bind(exposureBanner.visibleProperty());
        Button apply = new Button("Apply");
        apply.setOnAction(a -> {
            boolean expose = listenOn.getSelectionModel().getSelectedIndex() == 1;
            String bind = expose ? com.harpoon.core.ListenAddress.ALL_INTERFACES : com.harpoon.core.ListenAddress.LOOPBACK;
            try {
                int targetPort = Integer.parseInt(port.getText().trim());
                com.harpoon.core.ProxyClientFilter clients = com.harpoon.core.ProxyClientFilter.parse(
                        expose ? allowedClients.getText() : "");
                if (expose && !engine.proxyExposed() && !confirmExposure(targetPort, clients)) {
                    return;
                }
                engine.startProxy(bind, targetPort, clients);
                if (expose) {
                    allowedClients.setText(clients.text());
                }
                proxyStatus.setText(listeningText(bind, targetPort));
                browserLauncher.proxyChanged();
            } catch (Exception e) {
                String reason = e instanceof NumberFormatException ? "enter a port between 1 and 65535" : Ui.message(e);
                int active = engine.listeningPort();
                if (active > 0) {
                    proxyStatus.setText("Failed to apply (" + reason + "). Unchanged: "
                            + listeningText(engine.listenAddress(), active));
                } else {
                    proxyStatus.setText("Failed to start: " + reason);
                }
            }
            refreshExposure(engine);
        });

        Label caInfo = new Label();
        caInfo.setWrapText(true);
        Button export = new Button("Export CA certificate");
        export.setOnAction(a -> {
            try {
                Path target = Engine.defaultDataDir().resolve("harpoon-ca.crt");
                engine.ca.exportPem(target);
                caInfo.setText("Written to: " + target + "\nAdd this file to your browser's trusted CA list (Firefox: Settings → Certificates → "
                        + "Import Authorities).");
            } catch (Exception e) {
                caInfo.setText("Export failed: " + Ui.message(e));
            }
        });
        Button setupWizard = new Button("Open setup wizard…");
        setupWizard.setOnAction(a -> openSetupWizard.run());
        // Kullanımdaki kökün parmak izi (kopyalanabilir), geçerlilik aralığı ve gerekiyorsa yeniden üretme önerisi.
        caFingerprint.setEditable(false);
        caFingerprint.setPrefColumnCount(48);
        caFingerprint.setFocusTraversable(false);
        caValidity.setWrapText(true);
        caValidity.getStyleClass().add("hint-label");
        caWarning.setWrapText(true);
        caWarning.getStyleClass().add("warning-banner");
        caWarning.setPadding(new Insets(6));
        showCa(engine.ca.info());
        Button regenerate = new Button("Regenerate CA…");
        regenerate.setOnAction(a -> {
            javafx.scene.control.Alert confirm = Ui.alert(javafx.scene.control.Alert.AlertType.CONFIRMATION,
                    "A new key and root certificate are created and used for every new HTTPS connection; connections "
                            + "that are open now keep working. Afterwards your browser and OS no longer trust Harpoon's "
                            + "certificates until you remove the old \"Harpoon CA\" from their trust store and install "
                            + "the new one (Export CA certificate). The previous ca.p12 and ca.pass are kept as "
                            + "ca.p12.bak and ca.pass.bak until the next regeneration.",
                    javafx.scene.control.ButtonType.OK, javafx.scene.control.ButtonType.CANCEL);
            confirm.setHeaderText("Regenerate the local CA?");
            if (confirm.showAndWait().orElse(javafx.scene.control.ButtonType.CANCEL) != javafx.scene.control.ButtonType.OK) {
                return;
            }
            regenerate.setDisable(true);
            caInfo.setText("Creating a new CA…");
            // Anahtar üretimi ve disk yazımı FX iş parçacığını dondurmasın.
            java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                try {
                    return engine.ca.regenerate();
                } catch (Exception e) {
                    throw new java.util.concurrent.CompletionException(e);
                }
            }).whenComplete((info, err) -> javafx.application.Platform.runLater(() -> {
                regenerate.setDisable(false);
                if (err != null) {
                    Throwable cause = err.getCause() != null ? err.getCause() : err;
                    caInfo.setText("Regenerating the CA failed (" + (cause.getMessage() == null ? cause.toString()
                            : cause.getMessage()) + "); the current CA is still in use.");
                    return;
                }
                showCa(info);
                caInfo.setText("New CA created. Click 'Export CA certificate', install it in your browser or OS "
                        + "trust store and remove the old \"Harpoon CA\" there.");
            }));
        });

        // --- Upstream proxy (chain outbound requests through an HTTP or SOCKS5 proxy) ---
        ComboBox<UpstreamProxyConfig.Mode> upstreamType =
                new ComboBox<>(FXCollections.observableArrayList(UpstreamProxyConfig.Mode.values()));
        // Ham enum adı ("NONE") yerine, diğer seçicilerdeki gibi okunur etiketler göster.
        upstreamType.setConverter(new StringConverter<>() {
            @Override
            public String toString(UpstreamProxyConfig.Mode mode) {
                return mode == null ? "" : mode == UpstreamProxyConfig.Mode.NONE ? "None" : mode.name();
            }

            @Override
            public UpstreamProxyConfig.Mode fromString(String text) {
                return null;
            }
        });
        TextField upstreamHost = new TextField();
        upstreamHost.setPromptText("Host");
        upstreamHost.setPrefColumnCount(12);
        TextField upstreamPort = new TextField();
        upstreamPort.setPromptText("Port");
        upstreamPort.setPrefColumnCount(5);
        TextField upstreamUser = new TextField();
        upstreamUser.setPromptText("Username (optional)");
        PasswordField upstreamPass = new PasswordField();
        upstreamPass.setPromptText("Password (optional)");
        Label upstreamStatus = new Label();

        // Preferences'tan kaydedilmiş yapılandırmayı yükle (varsayılan: NONE, mevcut doğrudan-bağlantı davranışı).
        UpstreamProxyConfig.Mode savedMode;
        try {
            savedMode = UpstreamProxyConfig.Mode.valueOf(
                    PREFS.get(UPSTREAM_MODE_KEY, UpstreamProxyConfig.Mode.NONE.name()));
        } catch (RuntimeException e) {
            savedMode = UpstreamProxyConfig.Mode.NONE;
        }
        upstreamType.getSelectionModel().select(savedMode);
        upstreamHost.setText(PREFS.get(UPSTREAM_HOST_KEY, ""));
        upstreamPort.setText(PREFS.get(UPSTREAM_PORT_KEY, ""));
        upstreamUser.setText(PREFS.get(UPSTREAM_USER_KEY, ""));
        upstreamPass.setText(UpstreamProxySecretStore.load(Engine.defaultDataDir()));
        // Preferences'ta kalmış olabilecek eski (düz metin) parola kaydını temizle; bundan sonra
        // parola yalnızca UpstreamProxySecretStore üzerinden saklanır.
        PREFS.remove("upstreamProxyPass");
        applyUpstreamProxy(engine, savedMode, upstreamHost.getText(), upstreamPort.getText(),
                upstreamUser.getText(), upstreamPass.getText(), upstreamStatus);

        Button applyUpstream = new Button("Apply");
        applyUpstream.setOnAction(a -> {
            UpstreamProxyConfig.Mode mode = upstreamType.getValue();
            String host = upstreamHost.getText().trim();
            String portText = upstreamPort.getText().trim();
            String user = upstreamUser.getText().trim();
            String pass = upstreamPass.getText();
            if (!applyUpstreamProxy(engine, mode, host, portText, user, pass, upstreamStatus)) {
                return;     // saved, it would leave the next start without the proxy that is in use now
            }

            try {
                PREFS.put(UPSTREAM_MODE_KEY, mode.name());
                PREFS.put(UPSTREAM_HOST_KEY, host);
                PREFS.put(UPSTREAM_PORT_KEY, portText);
                PREFS.put(UPSTREAM_USER_KEY, user);
            } catch (RuntimeException ignored) {
                // kalıcılık kritik değil
            }
            // Parola gizli bilgidir; Preferences'a değil, sahibine özel izinli bir dosyaya yazılır.
            UpstreamProxySecretStore.save(Engine.defaultDataDir(), pass);
        });

        // Hangi proxy kayıtlarının History'ye yazılacağı (proje başına); değişiklik yeni trafik için anında geçerlidir.
        ComboBox<CapturePolicy.Mode> captureMode =
                new ComboBox<>(FXCollections.observableArrayList(CapturePolicy.Mode.values()));
        captureMode.setConverter(new StringConverter<CapturePolicy.Mode>() {
            @Override
            public String toString(CapturePolicy.Mode mode) {
                return mode == null ? "" : mode.label();
            }

            @Override
            public CapturePolicy.Mode fromString(String text) {
                return null;
            }
        });
        captureMode.setMinWidth(Region.USE_PREF_SIZE);
        captureMode.getSelectionModel().select(engine.capture.mode());
        captureMode.valueProperty().addListener((o, old, mode) -> {
            if (mode != null) {
                engine.capture.setMode(mode);
            }
        });

        VBox box = new VBox(12,
                new Label("Project folder: " + projectDir),
                new Label("(History, Scope, and rewrite rules are stored in this folder; "
                        + "restart the application to open a different project.)"),
                new Separator(),
                new Label("Theme & Typography:"),
                new HBox(10, new Label("Theme:"), theme),
                fontRow,
                new Separator(),
                new Label("Proxy listener:"),
                new HBox(8, new Label("Listen on:"), listenOn, new Label("Port:"), port, apply),
                clientsRow,
                Ui.hint("\"All network interfaces\" is for testing a phone, tablet or VM through Harpoon. Other "
                        + "machines on the network can then reach the proxy, so only the addresses above may "
                        + "connect. It goes back to this computer only when Harpoon restarts."),
                proxyStatus,
                exposureBanner,
                new Label("Point your browser's proxy settings to 127.0.0.1 and this port. To see HTTPS traffic, trust the root certificate:"),
                caButtons(export, regenerate, setupWizard),
                Ui.labeled("CA fingerprint (SHA-256):", caFingerprint),
                caValidity,
                caWarning,
                caInfo,
                new Separator(),
                browserLauncher,
                new Separator(),
                new Label("Traffic recording (which proxied requests are saved to History):"),
                new HBox(8, captureMode),
                Ui.hint("Out-of-scope traffic still reaches your browser; it is only not recorded, and TLS/CONNECT "
                        + "handshakes are unaffected. Changes apply to new requests immediately. Define the scope "
                        + "in the Scope tab first; the bar at the bottom of the window always shows the active mode."),
                new Separator(),
                new Label("Upstream proxy (chain Harpoon's own outbound requests through an HTTP or SOCKS5 proxy, e.g. Tor):"),
                new HBox(8, upstreamType, upstreamHost, upstreamPort),
                new HBox(8, upstreamUser, upstreamPass, applyUpstream),
                upstreamStatus);
        TextField spoolThreshold = new TextField(Long.toString(engine.history.bodies.threshold() / 1024));
        TextField spoolLimit = new TextField(Long.toString(engine.history.bodies.limit() / (1024 * 1024)));
        Label spoolStatus = new Label(); spoolStatus.setWrapText(true);
        Button spoolApply = new Button("Apply body storage");
        spoolApply.setOnAction(e -> {
            try {
                long threshold = Math.multiplyExact(Long.parseLong(spoolThreshold.getText().strip()), 1024);
                long limit = Math.multiplyExact(Long.parseLong(spoolLimit.getText().strip()), 1024 * 1024);
                spoolApply.setDisable(true);
                Thread.ofVirtual().name("body-settings").start(() -> {
                    try { engine.history.bodies.configure(threshold, limit); javafx.application.Platform.runLater(() -> spoolStatus.setText("Body storage settings saved.")); }
                    catch (Exception ex) { javafx.application.Platform.runLater(() -> spoolStatus.setText("Invalid body storage limits or unable to save settings.")); }
                    finally { javafx.application.Platform.runLater(() -> spoolApply.setDisable(false)); }
                });
            } catch (RuntimeException ex) { spoolStatus.setText("Enter valid body storage sizes."); }
        });
        box.getChildren().addAll(new Separator(), new Label("Large message storage (project-local; clear history removes spools):"),
                Ui.labeled("Spool threshold (KiB):", spoolThreshold), Ui.labeled("Disk limit (MiB):", spoolLimit), spoolApply, spoolStatus);
        box.getChildren().addAll(new Separator(), listenersSection(engine));
        box.getChildren().addAll(new Separator(), new AiSettingsPane(engine, actions));
        Button tlsProfiles = new Button("Manage TLS profiles…");
        tlsProfiles.setOnAction(e -> TlsProfilesTab.open(engine, this));
        CheckBox wsDeflate = new CheckBox("Negotiate WebSocket permessage-deflate when the browser offers it");
        wsDeflate.setSelected(engine.webSocketDeflate());
        Label wsDeflateStatus = new Label();
        wsDeflate.selectedProperty().addListener((o, a, on) -> Thread.ofVirtual().name("websocket-settings").start(() -> {
            try {
                engine.setWebSocketDeflate(on);
                javafx.application.Platform.runLater(() -> wsDeflateStatus.setText("Applies to new WebSocket connections."));
            } catch (java.io.IOException ex) {
                javafx.application.Platform.runLater(() -> wsDeflateStatus.setText("Could not save the WebSocket setting."));
            }
        }));
        box.getChildren().addAll(new Separator(), tlsProfiles, new Separator(), new NetworkPanel(engine.network), new Separator(),
                wsDeflate, Ui.hint("Compression is negotiated separately with the browser and with the target. Harpoon "
                        + "decompresses every frame before History, intercept and rules see it, and compresses edited frames "
                        + "again; a frame that cannot be decompressed is passed on unchanged and flagged."), wsDeflateStatus);
        box.setPadding(new Insets(16));
        ScrollPane scroll = new ScrollPane(box);
        scroll.setFitToWidth(true);
        setContent(scroll);
    }

    /** The setup wizard's "launch a browser" step: same launcher, same tracking and cleanup as this tab. */
    void launchIsolatedBrowser(java.util.function.Consumer<String> report) {
        browserLauncher.launchDefault(report);
    }

    void shutdown() {
        browserLauncher.shutdown();
    }

    /** Opt-in SOCKS5 listener and PAC endpoint; both are off until switched on here. */
    final CheckBox socksOn = new CheckBox("Enable SOCKS5 listener (127.0.0.1 only)");
    final CheckBox socksAuth = new CheckBox("Require username and password");
    final TextField socksPort = new TextField("1080"), socksUser = new TextField();
    final javafx.scene.control.PasswordField socksPass = new javafx.scene.control.PasswordField();
    final Label socksStatus = new Label("SOCKS5 listener: off.");
    final CheckBox pacOn = new CheckBox("Serve a PAC file on the proxy port");
    final Label pacStatus = new Label("PAC endpoint: off.");

    private VBox listenersSection(Engine engine) {
        socksPort.setPrefColumnCount(6);
        socksUser.setPromptText("username");
        socksPass.setPromptText("password");
        socksUser.disableProperty().bind(socksAuth.selectedProperty().not());
        socksPass.disableProperty().bind(socksAuth.selectedProperty().not());
        socksStatus.setWrapText(true);
        pacStatus.setWrapText(true);
        Button applySocks = new Button("Apply SOCKS5");
        applySocks.setOnAction(e -> applySocks(engine));
        Button copyPac = new Button("Copy PAC URL");
        copyPac.setOnAction(e -> {
            String url = engine.pacUrl();
            if (url == null) { pacStatus.setText("Start the HTTP proxy first."); return; }
            var content = new javafx.scene.input.ClipboardContent();
            content.putString(url);
            javafx.scene.input.Clipboard.getSystemClipboard().setContent(content);
            pacStatus.setText("Copied " + url + (engine.pacEnabled() ? "" : " (switch the endpoint on to serve it)"));
        });
        pacOn.setSelected(engine.pacEnabled());
        pacOn.selectedProperty().addListener((o, a, on) -> {
            engine.setPacEnabled(on);
            String url = engine.pacUrl();
            pacStatus.setText(!on ? "PAC endpoint: off." : url == null ? "PAC endpoint: on; it is served once the HTTP proxy runs."
                    : "PAC endpoint: serving " + url + " (routes every URL through this proxy).");
        });
        for (Region r : new Region[] {socksOn, socksAuth, applySocks, copyPac, pacOn}) r.setMinWidth(Region.USE_PREF_SIZE);
        return new VBox(8,
                new Label("SOCKS5 listener (for SOCKS-only clients):"),
                new FlowPane(8, 6, socksOn, Ui.labeled("Port:", socksPort), socksAuth, socksUser, socksPass, applySocks),
                Ui.hint("CONNECT only (no UDP, no BIND). Tunnels are intercepted exactly like HTTP CONNECT and recorded "
                        + "in History; HTTPS needs Harpoon's CA. Without authentication, any program on this machine can "
                        + "send traffic through Harpoon while the listener runs."),
                socksStatus,
                new Label("PAC (proxy auto-config) endpoint:"),
                new FlowPane(8, 6, pacOn, copyPac),
                Ui.hint("Served by the HTTP proxy at " + com.harpoon.core.PacEndpoint.PATH + " on its own port; nothing is "
                        + "recorded. The script sends every URL through Harpoon with no DIRECT fallback."),
                pacStatus);
    }

    void applySocks(Engine engine) {
        if (!socksOn.isSelected()) {
            engine.stopSocks();
            socksStatus.setText("SOCKS5 listener: off.");
            return;
        }
        int port;
        try {
            port = Integer.parseInt(socksPort.getText().strip());
        } catch (NumberFormatException e) {
            socksStatus.setText("SOCKS5 listener: enter a port between 1 and 65535.");
            return;
        }
        boolean auth = socksAuth.isSelected();
        String user = auth ? socksUser.getText() : null, pass = auth ? socksPass.getText() : null;
        Thread.ofVirtual().name("socks-listener").start(() -> {
            String text;
            try {
                int bound = engine.startSocks(port, user, pass);
                text = "SOCKS5 listening on " + Engine.SOCKS_BIND + ":" + bound
                        + (auth ? " (username/password required)." : " (no authentication: any local program can use it).");
            } catch (Exception ex) {
                text = "SOCKS5 listener not started: " + (ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage());
            }
            String shown = text;
            javafx.application.Platform.runLater(() -> socksStatus.setText(shown));
        });
    }

    /** Alandaki metinleri doğrular, Engine'e uygular ve durumu etikette gösterir; {@code false}: geçersiz, uygulanmadı. */
    private static boolean applyUpstreamProxy(Engine engine, UpstreamProxyConfig.Mode mode, String host,
                                            String portText, String user, String pass, Label status) {
        if (mode == null || mode == UpstreamProxyConfig.Mode.NONE) {
            engine.setUpstreamProxy(UpstreamProxyConfig.none());
            status.setText("Upstream proxy: disabled (direct connection).");
            return true;
        }
        if (host.isEmpty()) {
            status.setText("Upstream proxy not changed: host is required.");
            return false;
        }
        int port;
        try {
            port = Ui.port(portText);
        } catch (NumberFormatException e) {
            status.setText("Upstream proxy not changed: enter a port between 1 and 65535.");
            return false;
        }
        UpstreamProxyConfig config = mode == UpstreamProxyConfig.Mode.HTTP
                ? UpstreamProxyConfig.http(host, port, user, pass)
                : UpstreamProxyConfig.socks5(host, port, user, pass);
        engine.setUpstreamProxy(config);
        status.setText("Upstream proxy: " + mode + " " + host + ":" + port + " (applies to new outbound requests).");
        return true;
    }

    private static ListCell<Theme> themeCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(Theme item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static ListCell<String> smoothingCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(switch (item) {
                        case "auto" -> "Auto (OS standard)";
                        case "gray" -> "Grayscale (Retina)";
                        case "lcd" -> "Subpixel LCD (ClearType)";
                        default -> item;
                    });
                }
            }
        };
    }

    void setStatus(String text) {
        proxyStatus.setText(text);
    }

    static final String LISTEN_LOCAL = "This computer only (127.0.0.1)";
    static final String LISTEN_ALL = "All network interfaces (0.0.0.0)";

    /** Called with {@code true} while the proxy listens beyond loopback, {@code false} once it is back on loopback. */
    void setOnExposureChange(Consumer<Boolean> listener) {
        this.onExposureChange = listener == null ? exposed -> { } : listener;
    }

    static String listeningText(String bindAddress, int port) {
        return com.harpoon.core.ListenAddress.isLoopback(bindAddress)
                ? "Proxy listening on " + bindAddress + ":" + port
                : "Proxy listening on all network interfaces, port " + port;
    }

    /**
     * The warning shown while the proxy is reachable from the network: the addresses a device can use, who may
     * connect and that intercepted HTTPS from that device needs Harpoon's CA installed there.
     */
    static String exposureWarning(int port, java.util.List<String> lanAddresses,
                                  com.harpoon.core.ProxyClientFilter clients) {
        String where = lanAddresses.isEmpty() ? "this computer's network address"
                : String.join(", ", lanAddresses.stream().map(a -> a + ":" + port).toList());
        return "The proxy is reachable from the network on port " + port + ". Devices can use " + where
                + ". Only clients from " + clients.text() + " (and this computer) may connect. Anyone who can "
                + "use it sees their traffic recorded here. Switch back to \"" + LISTEN_LOCAL + "\" when you are done.";
    }

    private boolean confirmExposure(int port, com.harpoon.core.ProxyClientFilter clients) {
        javafx.scene.control.Alert confirm = Ui.alert(javafx.scene.control.Alert.AlertType.CONFIRMATION,
                "Harpoon will accept proxy connections on every network interface, port " + port + ", from "
                        + clients.text() + ". Use this only on a network you trust, for devices you are testing.",
                javafx.scene.control.ButtonType.OK, javafx.scene.control.ButtonType.CANCEL);
        confirm.setHeaderText("Make the proxy reachable from the network?");
        return confirm.showAndWait().orElse(javafx.scene.control.ButtonType.CANCEL) == javafx.scene.control.ButtonType.OK;
    }

    /** Shows or hides the exposure warning to match the running proxy and tells the main window. */
    void refreshExposure(Engine engine) {
        boolean exposed = engine.proxyExposed();
        if (exposed) {
            exposureBanner.setText(exposureWarning(engine.listeningPort(),
                    com.harpoon.core.ListenAddress.lanAddresses(), engine.proxyClients()));
        }
        exposureBanner.setVisible(exposed);
        onExposureChange.accept(exposed);
    }

    /** Shows the CA's fingerprint and validity, and why regenerating it is recommended when it is. */
    private void showCa(com.harpoon.core.CertAuthority.Info info) {
        java.time.format.DateTimeFormatter day = java.time.format.DateTimeFormatter.ISO_LOCAL_DATE
                .withZone(java.time.ZoneId.systemDefault());
        caFingerprint.setText(info.sha256Fingerprint());
        caValidity.setText("Valid from " + day.format(info.validFrom()) + ", expires " + day.format(info.expires()) + ".");
        boolean warn = info.regenerateRecommended();
        caWarning.setText(warn ? "⚠ Regenerate recommended: " + String.join("; ", info.problems()) + "." : "");
        caWarning.setVisible(warn);
        caWarning.setManaged(warn);
    }

    /** The CA buttons wrap at the minimum window width instead of being cut off. */
    private static FlowPane caButtons(Button... buttons) {
        FlowPane row = new FlowPane(8, 6, buttons);
        for (Button b : buttons) {
            b.setMinWidth(Region.USE_PREF_SIZE);
        }
        return row;
    }
}
