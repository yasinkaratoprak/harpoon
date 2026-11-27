package com.harpoon.ui;

import com.harpoon.browser.CdpClient;
import com.harpoon.browser.CspEvidence;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.browser.PostMessageLogger;
import com.harpoon.core.Scope;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Supplier;

/** Explicit, per-attached-tab opt-in; the installed script is removed when disabled or disconnected. */
final class BrowserEvidencePane extends VBox {
    private static final int MAX_ROWS = 5000;
    private record Capture(BrowserStatePane.Attached tab, String origin, PostMessageLogger logger, CspEvidence csp) {
        CompletableFuture<Void> closeAsync() { return CompletableFuture.allOf(logger.closeAsync(), csp.closeAsync()); }
        void close() { closeAsync(); }
    }
    private record Row(Capture capture, PostMessageLogger.Message message) { }
    private final Supplier<CdpClient> client;
    private final Scope scope;
    private final HistoryStore history;
    private final BiConsumer<Issue, Entry> issueSink;
    private final Consumer<Runnable> post;
    private final ComboBox<BrowserStatePane.Attached> tabs = new ComboBox<>();
    private final Map<String, Capture> captures = new HashMap<>();
    private final Map<String, CompletableFuture<Capture>> pending = new HashMap<>();
    private final ObservableList<Row> rows = FXCollections.observableArrayList();
    private final TableView<Row> table = new TableView<>(rows);
    private final TextField targetOrigin = new TextField();
    private final Label status = new Label("Attach a tab, then enable evidence collection for it.");
    /** FX-thread-only lifecycle tokens: invalidate one tab without disturbing other pending installs. */
    static final class TabGenerations {
        record Token(String session, long epoch, long generation) { }
        private final Map<String, Long> generations = new HashMap<>();
        private long epoch;
        Token token(String session) { return new Token(session, epoch, generations.getOrDefault(session, 0L)); }
        boolean current(Token token) {
            return token.epoch() == epoch && token.generation() == generations.getOrDefault(token.session(), 0L);
        }
        void invalidate(String session) { generations.merge(session, 1L, Long::sum); }
        void reset() { epoch++; generations.clear(); }
    }
    private final TabGenerations generations = new TabGenerations();
    private boolean replayPending;
    private long lastReplayNanos;

    BrowserEvidencePane(Supplier<CdpClient> client, ObservableList<BrowserStatePane.Attached> attached,
                        Scope scope, HistoryStore history, BiConsumer<Issue, Entry> issueSink, Consumer<Runnable> post) {
        super(6);
        this.client = client;
        this.scope = scope;
        this.history = history;
        this.issueSink = issueSink;
        this.post = post;
        tabs.setItems(attached);
        tabs.setPromptText("Attached tab");
        attached.addListener((javafx.collections.ListChangeListener<BrowserStatePane.Attached>) change -> {
            if (tabs.getValue() == null || !attached.contains(tabs.getValue()))
                tabs.setValue(attached.isEmpty() ? null : attached.getLast());
        });
        Label title = new Label("postMessage and CSP evidence");
        Label banner = Ui.hint("Harpoon is modifying this page's JavaScript for testing. Opt in per tab; reload the page after enabling. Only the attached top-level origin is instrumented.");
        banner.getStyleClass().add("status-warn");
        status.setWrapText(true);
        Button enable = new Button("Enable for selected tab");
        Button disable = new Button("Disable for selected tab");
        Button replay = new Button("Replay selected message");
        Button clear = new Button("Clear messages");
        for (Button b : List.of(enable, disable, replay, clear)) b.setMinWidth(Region.USE_PREF_SIZE);
        enable.setOnAction(e -> enable());
        disable.setOnAction(e -> disable());
        replay.setOnAction(e -> replay());
        clear.setOnAction(e -> rows.clear());
        targetOrigin.setPromptText("Editable target origin");
        targetOrigin.setPrefColumnCount(20);
        table.getColumns().addAll(List.of(column("Tab", 110, r -> r.capture().tab().label()),
                column("Direction", 85, r -> r.message().direction()),
                column("Origin", 150, r -> r.message().origin()),
                column("Target origin", 150, r -> r.message().targetOrigin()),
                column("Payload", 300, r -> r.message().payload()),
                column("Stack hint", 240, r -> r.message().stack())));
        table.setPlaceholder(Ui.placeholder("No messages captured. Enable collection and reload the selected tab."));
        table.setPrefHeight(180);
        table.getSelectionModel().selectedItemProperty().addListener((o, old, row) -> {
            if (row != null) targetOrigin.setText(row.message().targetOrigin());
        });
        getChildren().addAll(title, banner, new FlowPane(8, 6, tabs, enable, disable), status, table,
                new FlowPane(8, 6, targetOrigin, replay, clear),
                Ui.hint("Replay modifies the page under test. Message payloads can contain sensitive data; captured rows stay in memory."));
    }

    private static <T> TableColumn<T, String> column(String name, double width, Function<T, String> value) {
        TableColumn<T, String> c = new TableColumn<>(name);
        c.setPrefWidth(width);
        c.setCellValueFactory(row -> new ReadOnlyStringWrapper(value.apply(row.getValue())));
        return c;
    }

    private void enable() {
        var tab = tabs.getValue();
        CdpClient c = client.get();
        if (tab == null || c == null) { status.setText("Attach and select a tab first."); return; }
        if (captures.containsKey(tab.sessionId()) || pending.containsKey(tab.sessionId())) { status.setText("Collection is already enabled for this tab."); return; }
        TabGenerations.Token at = generations.token(tab.sessionId());
        status.setText("Checking the selected tab's origin…");
        CompletableFuture<Capture> opening = c.sendToSession(tab.sessionId(), "Page.getFrameTree", Map.of()).thenCompose(result -> {
            String pageOrigin = result.path("frameTree").path("frame").path("securityOrigin").asText("");
            URI uri = URI.create(pageOrigin);
            if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    || uri.getHost() == null || scope == null || !scope.contains(uri.getHost()))
                return CompletableFuture.failedFuture(new IllegalStateException("The page must be HTTP(S) and its host must be in Scope."));
            String origin = pageOrigin;
            // The callback may run on the CDP thread; post() bounds and batches UI updates.
            Capture[] ref = new Capture[1];
            PostMessageLogger logger = new PostMessageLogger(c, tab.sessionId(), origin, msg -> post.accept(() -> {
                Capture capture = ref[0];
                if (capture != null && captures.get(tab.sessionId()) == capture) {
                    rows.add(new Row(capture, msg));
                    if (rows.size() > MAX_ROWS) rows.remove(0, rows.size() - MAX_ROWS);
                }
            }));
            return logger.start().thenCompose(ignored -> CspEvidence.start(c, tab.sessionId(), origin, history, issueSink)
                    .thenApply(csp -> {
                        Capture capture = new Capture(tab, origin, logger, csp);
                        ref[0] = capture;
                        return capture;
                    }).exceptionallyCompose(error -> logger.closeAsync().handle((v, cleanupError) -> null)
                            .thenCompose(v -> CompletableFuture.failedFuture(error))));
        });
        pending.put(tab.sessionId(), opening);
        opening.whenComplete((capture, error) -> Platform.runLater(() -> {
            pending.remove(tab.sessionId(), opening);
            if (error != null) { status.setText("Cannot enable: " + message(error)); return; }
            if (!generations.current(at) || client.get() != c || !tabs.getItems().contains(tab)) { capture.close(); return; }
            Capture previous = captures.putIfAbsent(tab.sessionId(), capture);
            if (previous != null) { capture.close(); return; }
            status.setText("Enabled for " + tab.label() + " (" + capture.origin() + "). Reload this tab to begin collecting.");
        }));
    }

    private void disable() {
        var tab = tabs.getValue();
        if (tab == null) { status.setText("Select an attached tab first."); return; }
        generations.invalidate(tab.sessionId());
        Capture capture = captures.remove(tab.sessionId());
        if (capture != null) capture.close();
        status.setText(capture == null ? "Collection is not enabled for this tab." : "Disabled for " + tab.label() + ". Reload to restore the original page JavaScript.");
    }

    private void replay() {
        Row row = table.getSelectionModel().getSelectedItem();
        if (row == null) { status.setText("Select a captured message first."); return; }
        Capture capture = row.capture();
        if (captures.get(capture.tab().sessionId()) != capture) { status.setText("Enable collection for this tab again before replay."); return; }
        URI uri = URI.create(capture.origin());
        if (scope == null || !scope.contains(uri.getHost())) { status.setText("Replay refused: the tab's host is no longer in Scope."); return; }
        if (!row.message().replayable()) { status.setText("This message cannot be replayed (payload unavailable or truncated)."); return; }
        if (replayPending || System.nanoTime() - lastReplayNanos < java.util.concurrent.TimeUnit.SECONDS.toNanos(1)) {
            status.setText("Wait for the current replay before trying again."); return;
        }
        String target = targetOrigin.getText();
        replayPending = true;
        lastReplayNanos = System.nanoTime();
        status.setText("Replaying selected message…");
        capture.logger().replay(row.message(), target).whenComplete((v, error) -> Platform.runLater(() -> {
            replayPending = false;
            status.setText(error == null ? "Message replayed on " + capture.origin() + "." : "Replay failed: " + message(error));
        }));
    }

    CompletableFuture<Void> reset() {
        generations.reset();
        var closing = new java.util.ArrayList<CompletableFuture<?>>();
        captures.values().forEach(c -> closing.add(c.closeAsync()));
        captures.clear();
        pending.values().forEach(opening -> closing.add(opening.handle((capture, error) -> capture)
                .thenCompose(capture -> capture == null ? CompletableFuture.completedFuture(null) : capture.closeAsync())));
        pending.clear();
        return CompletableFuture.allOf(closing.toArray(CompletableFuture[]::new));
    }

    void detach(String sessionId) {
        generations.invalidate(sessionId);
        Capture capture = captures.remove(sessionId);
        if (capture != null) capture.close();
    }

    private static String message(Throwable error) {
        while ((error instanceof java.util.concurrent.CompletionException || error instanceof java.util.concurrent.ExecutionException) && error.getCause() != null) error = error.getCause();
        return error.getMessage() == null ? error.getClass().getSimpleName() : error.getMessage();
    }
}
