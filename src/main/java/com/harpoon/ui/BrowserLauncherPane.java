package com.harpoon.ui;

import com.harpoon.browser.BrowserLauncher;
import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** A fresh, disposable browser profile; all discovery and process I/O stays off the FX thread. */
final class BrowserLauncherPane extends VBox {
    private final Engine engine;
    private final BrowserLauncher launcher;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "browser-launcher");
        t.setDaemon(true);
        return t;
    });
    private final AtomicBoolean closed = new AtomicBoolean();
    private final ComboBox<BrowserLauncher.Family> family = new ComboBox<>(
            FXCollections.observableArrayList(BrowserLauncher.Family.values()));
    private final TextField executable = new TextField();
    private final CheckBox spki = new CheckBox("Trust Harpoon's certificate in this browser (Chromium; its temporary profile only)");
    private final TextArea preview = new TextArea();
    private final Label resolved = new Label("Executable: not resolved yet.");
    private final Label status = new Label("Open Settings to prepare a browser command.");
    private final Button launch = new Button("Launch browser");
    private final Button close = new Button("Close browser");
    private BrowserLauncher.Plan plan;
    private BrowserLauncher.Request preparedRequest;
    private long generation;
    private boolean initialized;

    BrowserLauncherPane(Engine engine) {
        super(8);
        this.engine = engine;
        this.launcher = new BrowserLauncher(engine.ca);
        family.setValue(BrowserLauncher.Family.CHROMIUM);
        executable.setPromptText("Optional browser executable path");
        executable.setPrefColumnCount(28);
        preview.setPrefRowCount(5);
        preview.setWrapText(false);
        resolved.setWrapText(true);
        status.setWrapText(true);
        spki.setMinWidth(Region.USE_PREF_SIZE);
        spki.setSelected(true);
        Button refresh = new Button("Update preview");
        for (Button button : List.of(refresh, launch, close)) button.setMinWidth(Region.USE_PREF_SIZE);
        launch.setDisable(true);
        refresh.setOnAction(e -> refresh());
        launch.setOnAction(e -> launch());
        close.setOnAction(e -> closeBrowsers());
        family.valueProperty().addListener((o, before, after) -> {
            spki.setSelected(after == BrowserLauncher.Family.CHROMIUM);
            spki.setDisable(after == BrowserLauncher.Family.FIREFOX);
            if (initialized) refresh();
        });
        spki.selectedProperty().addListener((o, before, after) -> { if (initialized) refresh(); });
        getChildren().addAll(new Label("Isolated browser:"),
                new FlowPane(8, 6, family, executable, refresh), resolved, spki,
                Ui.hint("A new temporary profile is used for each launch; your normal browser profile is untouched. "
                        + "Chromium accepts certificates signed by Harpoon's own CA key through a command line option, so "
                        + "HTTPS sites open without a warning and nothing is installed into your system. Firefox gets the "
                        + "CA in its profile when certutil is installed."),
                new Label("Command preview (editable; one argument per line):"), preview,
                Ui.hint("The executable, isolated profile and proxy settings are protected. Only supported additional "
                        + "browser options can be edited. After changing the browser path, update the preview."),
                new FlowPane(8, 6, launch, close), status);
    }

    void opened() {
        if (!initialized) {
            initialized = true;
            refresh();
        }
    }

    void proxyChanged() {
        if (initialized) refresh();
    }

    private BrowserLauncher.Request request() {
        return new BrowserLauncher.Request(family.getValue(), executable.getText().strip(), engine.listeningPort(), spki.isSelected());
    }

    private void refresh() {
        if (closed.get()) return;
        BrowserLauncher.Request request = request();
        long turn = ++generation;
        BrowserLauncher.Plan old = plan;
        plan = null;
        preparedRequest = null;
        launch.setDisable(true);
        preview.clear();
        resolved.setText("Resolving executable…");
        status.setText("Preparing a fresh isolated profile…");
        worker.execute(() -> {
            try {
                if (old != null) launcher.discard(old);
                BrowserLauncher.Plan ready = launcher.prepare(request);
                if (closed.get()) { launcher.discard(ready); return; }
                Platform.runLater(() -> {
                    if (closed.get() || turn != generation) {
                        if (!closed.get()) worker.execute(() -> discardQuietly(ready));
                        return;
                    }
                    plan = ready;
                    preparedRequest = request;
                    resolved.setText("Executable: " + ready.executable());
                    preview.setText(String.join("\n", ready.command()));
                    status.setText(ready.warning().isBlank() ? "Ready to launch." : ready.warning());
                    launch.setDisable(false);
                });
            } catch (Exception error) {
                if (!closed.get()) Platform.runLater(() -> {
                    if (turn == generation && !closed.get()) {
                        resolved.setText("Executable: not resolved.");
                        status.setText("Cannot prepare browser: " + message(error));
                    }
                });
            }
        });
    }

    private void launch() {
        if (plan == null || closed.get()) return;
        if (!request().equals(preparedRequest)) {
            status.setText("Browser options or the proxy port changed. Update the preview before launching.");
            return;
        }
        BrowserLauncher.Plan selected = plan;
        BrowserLauncher.Request selectedRequest = preparedRequest;
        long turn = generation;
        List<String> args = preview.getText().lines().toList();
        plan = null;
        preparedRequest = null;
        launch.setDisable(true);
        status.setText("Launching isolated browser…");
        worker.execute(() -> {
            try {
                launcher.launch(selected, args);
                if (!closed.get()) Platform.runLater(() -> {
                    if (closed.get() || turn != generation) return;
                    plan = null;
                    preparedRequest = null;
                    status.setText("Browser launched with a temporary profile. " + selected.warning());
                    preview.clear();
                    resolved.setText("Update preview to launch another browser.");
                });
            } catch (Exception error) {
                if (!closed.get()) Platform.runLater(() -> {
                    if (closed.get()) return;
                    if (turn != generation) { worker.execute(() -> discardQuietly(selected)); return; }
                    plan = selected;
                    preparedRequest = selectedRequest;
                    status.setText("Launch failed: " + message(error));
                    launch.setDisable(false);
                });
            }
        });
    }

    /**
     * Launches a browser with the current family and executable choice and the default, unedited command. It trusts
     * Harpoon's CA. Used by the Traffic tabs and the setup wizard; the browser is tracked like any other, so "Close browser" and shutdown
     * end it and delete its temporary profile. Call on the FX thread; {@code report} is also called on it.
     */
    void launchDefault(java.util.function.Consumer<String> report) {
        if (closed.get()) return;
        int port = engine.listeningPort();
        if (port < 1) {
            report.accept("Harpoon's proxy is not running. Start it in Settings, then launch the browser.");
            return;
        }
        BrowserLauncher.Request request = new BrowserLauncher.Request(family.getValue(), executable.getText().strip(), port,
                family.getValue() == BrowserLauncher.Family.CHROMIUM);
        report.accept(BrowserButton.STARTING);
        worker.execute(() -> {
            String outcome;
            try {
                BrowserLauncher.Plan ready = launcher.prepare(request);
                try { launcher.launch(ready, ready.command()); }
                catch (Exception error) { discardQuietly(ready); throw error; }
                outcome = "Browser opened through 127.0.0.1:" + port + " with a temporary profile. "
                        + (request.trustSpki() ? "It trusts Harpoon's certificate." : ready.warning());
            } catch (Exception error) {
                outcome = "Cannot launch a browser: " + message(error) + " Set the browser up manually, or choose an executable in Settings.";
            }
            String result = outcome.strip();
            if (!closed.get()) Platform.runLater(() -> { if (!closed.get()) report.accept(result); });
        });
    }

    private void closeBrowsers() {
        if (closed.get()) return;
        generation++;
        plan = null;
        preparedRequest = null;
        launch.setDisable(true);
        preview.clear();
        resolved.setText("Update preview to launch another browser.");
        close.setDisable(true);
        status.setText("Closing browsers launched by Harpoon…");
        worker.execute(() -> {
            String outcome;
            try { launcher.closeAll(); outcome = "Tracked browsers closed."; }
            catch (Exception error) { outcome = "Browser cleanup failed: " + message(error); }
            String result = outcome;
            if (!closed.get()) Platform.runLater(() -> {
                if (closed.get()) return;
                status.setText(result);
                close.setDisable(false);
            });
        });
    }

    private void discardQuietly(BrowserLauncher.Plan stale) {
        try { launcher.discard(stale); } catch (Exception ignored) { }
    }

    /** A non-daemon finalizer lets cleanup finish after JavaFX shuts down without blocking the FX thread. */
    void shutdown() {
        if (!closed.compareAndSet(false, true)) return;
        worker.execute(() -> {
            try { launcher.close(); }
            catch (Exception error) { System.err.println("Browser cleanup failed: " + message(error)); }
        });
        worker.shutdown();
        Thread.ofPlatform().name("browser-cleanup").start(() -> {
            try { worker.awaitTermination(30, java.util.concurrent.TimeUnit.SECONDS); }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        });
    }

    private static String message(Throwable e) {
        String value = e.getMessage();
        return value == null || value.isBlank() ? e.getClass().getSimpleName() : value;
    }
}
