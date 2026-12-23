package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.ProxyReachability;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.Window;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/** Guided first-run setup for the local listener and the exported root certificate. */
final class SetupWizard {

    private static final String FIREFOX_SOURCE =
            "https://support.mozilla.org/en-US/kb/setting-certificate-authorities-firefox";
    private static final String CHROMIUM_SOURCE =
            "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/faq.md";
    private static final String CHROMIUM_LINUX_SOURCE =
            "https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md";

    private final Engine engine;
    private final int port;
    /** Launches the isolated browser and reports progress text; {@code null} when no launcher is available. */
    private final Consumer<Consumer<String>> launchBrowser;
    private final VBox root;
    private final TabPane steps;
    private final Label reachabilityStatus = new Label("Not tested yet.");
    private final Label exportStatus = new Label("No certificate exported in this wizard yet.");
    private Stage stage;
    private Path exportedCertificate;

    SetupWizard(Engine engine, int port) {
        this(engine, port, null);
    }

    /**
     * @param launchBrowser starts the isolated browser launcher and reports its progress to the given consumer (on the
     *                      FX thread), or {@code null} when there is no launcher: the wizard then says trust is manual
     */
    SetupWizard(Engine engine, int port, Consumer<Consumer<String>> launchBrowser) {
        this.engine = engine;
        this.port = port;
        this.launchBrowser = launchBrowser;
        this.steps = new TabPane(
                step("1. Proxy test", proxyStep()),
                step("2. Export CA", exportStep()),
                step("3. Browser trust", browserStep()),
                step("4. Finish", finishStep()));
        this.steps.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        Button back = new Button("Back");
        back.setOnAction(e -> selectRelative(-1));
        Button next = new Button("Next");
        next.setOnAction(e -> selectRelative(1));
        Button close = new Button("Close");
        close.setOnAction(e -> close());
        steps.getSelectionModel().selectedIndexProperty().addListener((o, old, current) -> {
            back.setDisable(current.intValue() == 0);
            next.setDisable(current.intValue() == steps.getTabs().size() - 1);
        });
        back.setDisable(true);
        next.setDisable(false);

        VBox navigation = new VBox(8, new Separator(), new javafx.scene.layout.HBox(8, back, next, close));
        navigation.setPadding(new Insets(8, 0, 0, 0));
        root = new VBox(10,
                new Label("Harpoon setup wizard"),
                new Label("The proxy stays local. This wizard only checks your listener and helps you trust the exported CA manually."),
                steps,
                navigation);
        root.setPadding(new Insets(16));
        VBox.setVgrow(steps, Priority.ALWAYS);
    }

    static void show(Stage owner, Engine engine, int port) {
        show(owner, engine, port, null);
    }

    static void show(Stage owner, Engine engine, int port, Consumer<Consumer<String>> launchBrowser) {
        SetupWizard wizard = new SetupWizard(engine, port, launchBrowser);
        wizard.show(owner);
    }

    void show(Window owner) {
        stage = new Stage();
        stage.setTitle("Harpoon — Setup wizard");
        Ui.applyAppIcon(stage);
        if (owner != null) {
            stage.initOwner(owner);
        }
        stage.setMinWidth(720);
        stage.setMinHeight(520);
        stage.setScene(new javafx.scene.Scene(root, 820, 620));
        Theme.load().applyTo(stage.getScene());
        stage.show();
    }

    Node content() {
        return root;
    }

    TabPane steps() {
        return steps;
    }

    Path exportedCertificate() {
        return exportedCertificate;
    }

    String exportStatusText() {
        return exportStatus.getText();
    }

    void exportCaTo(Path target) {
        try {
            Path parent = target.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            engine.ca.exportPem(target);
            exportedCertificate = target;
            exportStatus.setText("Success — certificate written to: " + target.toAbsolutePath());
        } catch (Exception e) {
            exportStatus.setText("Export failed: " + detail(e));
        }
    }

    private Tab step(String title, Node content) {
        ScrollPane scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true);
        Tab tab = new Tab(title, scroll);
        tab.setClosable(false);
        return tab;
    }

    private Node proxyStep() {
        Label address = new Label(engine.listeningPort() > 0
                ? "Listener address: 127.0.0.1:" + engine.listeningPort()
                : "Harpoon's proxy is not running (configured port: " + port + "). Start it in Settings.");
        address.setWrapText(true);
        Label note = new Label("Configure the browser or tool to use this HTTP proxy. HTTPS inspection also needs the Harpoon CA from the next step.");
        note.setWrapText(true);
        Button test = new Button("Test proxy connection");
        test.setOnAction(e -> runReachabilityTest());
        reachabilityStatus.setWrapText(true);
        return new VBox(12,
                new Label("Confirm that Harpoon is reachable on its local listener."),
                address, note, test, reachabilityStatus);
    }

    private Node exportStep() {
        Label note = new Label("Export only the public root certificate. Harpoon never exports the CA private key here.");
        note.setWrapText(true);
        Button export = new Button("Choose location and export CA certificate…");
        export.setOnAction(e -> chooseExportLocation());
        exportStatus.setWrapText(true);
        return new VBox(12,
                new Label("Save the certificate somewhere you can select in your browser or trust store."),
                note, export, exportStatus);
    }

    private Node browserStep() {
        TextArea firefox = instructions("Firefox\n\n"
                + "1. Open Settings → Privacy & Security → Certificates → View Certificates.\n"
                + "2. Select Authorities → Import and choose the exported harpoon-ca.crt file.\n"
                + "3. Trust it to identify websites, then restart Firefox if it asks.\n\n"
                + "Official guidance:\n" + FIREFOX_SOURCE);
        TextArea chromium = instructions("Chrome / Chromium\n\n"
                + "Chrome uses its Chrome Root Store for public roots and still considers local trust decisions.\n\n"
                + "Windows: open certmgr.msc → Trusted Root Certification Authorities → Certificates → Import, then restart Chrome.\n\n"
                + "macOS: open Keychain Access, import the file into the login or System keychain, then set it to Always Trust for SSL.\n\n"
                + "Linux: Chromium uses its NSS shared database. Open chrome://settings/certificates → Authorities → Import, or follow your distribution's NSS trust-store procedure. Example:\n"
                + "certutil -d sql:$HOME/.local/share/pki/nssdb -A -n Harpoon -t C,, -i /path/to/harpoon-ca.crt\n\n"
                + "Official guidance:\n" + CHROMIUM_SOURCE + "\n" + CHROMIUM_LINUX_SOURCE);
        TextArea other = instructions("Any other tool\n\n"
                + "Point the tool at HTTP proxy 127.0.0.1:" + port + ", then import the exported CA file (harpoon-ca.crt) in that tool's trusted certificate settings.\n\n"
                + "Settings also offers an isolated browser launcher with a fresh temporary profile.");
        TabPane targets = new TabPane(
                new Tab("Firefox", firefox),
                new Tab("Chrome / Chromium", chromium),
                new Tab("Other tools", other));
        targets.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        for (Tab target : targets.getTabs()) {
            target.setClosable(false);
        }
        Label intro = new Label("Trust the exported certificate in the target you use. These instructions do not install anything automatically.");
        intro.setWrapText(true);
        VBox box = new VBox(10, intro, targets, launchRow());
        VBox.setVgrow(targets, Priority.ALWAYS);
        return box;
    }

    /** Optional step: the isolated browser launcher when it exists, otherwise a plain "this is manual" note. */
    private Node launchRow() {
        Label status = new Label();
        status.setWrapText(true);
        if (launchBrowser == null) {
            status.setText("No browser launcher is available here: configure the proxy and trust the CA in your browser manually.");
            return status;
        }
        status.setText("Optional: start a browser with a fresh temporary profile that already uses Harpoon's proxy. "
                + "Chrome and other Chromium browsers trust the CA there by themselves; nothing is installed into your system.");
        Button launch = new Button("Launch isolated browser");
        launch.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        launch.setOnAction(e -> launchBrowser.accept(status::setText));
        return new VBox(6, launch, status);
    }

    private Node finishStep() {
        Label summary = new Label("Setup is complete when the proxy test succeeds, the CA file is exported, and your browser or tool trusts that file. You can reopen this wizard from Settings at any time.");
        summary.setWrapText(true);
        return new VBox(12, new Label("You are ready to use Harpoon."), summary);
    }

    private static TextArea instructions(String text) {
        TextArea area = new TextArea(text);
        area.setEditable(false);
        area.setWrapText(true);
        area.setPrefRowCount(16);
        area.setPrefColumnCount(80);
        return area;
    }

    private void chooseExportLocation() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export Harpoon CA certificate");
        chooser.setInitialFileName("harpoon-ca.crt");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Certificate (*.crt)", "*.crt"));
        Window owner = stage != null ? stage : root.getScene() == null ? null : root.getScene().getWindow();
        java.io.File selected = chooser.showSaveDialog(owner);
        Path target = selected == null ? null : selected.toPath();
        if (target != null) {
            exportCaTo(target);
        }
    }

    private void runReachabilityTest() {
        reachabilityStatus.setText("Testing the local listener…");
        CompletableFuture.supplyAsync(this::selfTest)
                .whenComplete((result, error) -> Platform.runLater(() -> {
                    if (error != null) {
                        reachabilityStatus.setText("Self-test failed: " + detail(error));
                    } else {
                        reachabilityStatus.setText(result.message());
                    }
                }));
    }

    /**
     * Tests the listener Harpoon itself is running. When the proxy is not running there is nothing of ours to test:
     * a plain connection to the configured port could succeed against another program that holds that port.
     */
    ProxyReachability.Result selfTest() {
        int active = engine.listeningPort();
        if (active < 1) {
            String address = "127.0.0.1:" + port;
            ProxyReachability.Result other = ProxyReachability.check("127.0.0.1", port);
            return new ProxyReachability.Result(false, address, "Harpoon's proxy is not running, so " + address
                    + " was not tested as a proxy. " + (other.reachable()
                    ? "Another program is already listening on that port; choose a different port in Settings and press Apply."
                    : "Start it in Settings (port field, then Apply)."));
        }
        return ProxyReachability.check("127.0.0.1", active);
    }

    private void selectRelative(int offset) {
        int next = steps.getSelectionModel().getSelectedIndex() + offset;
        if (next >= 0 && next < steps.getTabs().size()) {
            steps.getSelectionModel().select(next);
        }
    }

    private void close() {
        if (stage != null) {
            stage.close();
        }
    }

    private static String detail(Throwable error) {
        Throwable cause = error.getCause() == null ? error : error.getCause();
        String message = cause.getMessage();
        // These file-system exceptions carry only the path as their message; say what actually went wrong.
        if (cause instanceof java.nio.file.AccessDeniedException) {
            return "permission denied, cannot write to " + message;
        }
        if (cause instanceof java.nio.file.NoSuchFileException) {
            return "no such file or directory: " + message;
        }
        if (cause instanceof java.nio.file.FileAlreadyExistsException) {
            return "a file is in the way: " + message;
        }
        return message == null || message.isBlank() ? cause.getClass().getSimpleName() : message;
    }
}
