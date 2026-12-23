package com.harpoon.ui;

import com.harpoon.core.*;
import com.harpoon.mutation.*;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Insets;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import java.nio.file.Files;
import java.util.*;

/** Requester child experiment; opening or changing its configuration never sends traffic. */
final class MutationMatrixTab extends Tab {
    private final ListView<Mutation.Preset> presets = new ListView<>();
    private final TableView<MutationMatrix.Result> results = new TableView<>();
    private final DiffTab diffView = new DiffTab();
    private final ComboBox<String> compareReference = new ComboBox<>();
    private final TextField header = new TextField("X-Harpoon-Marker");
    private final TextField value = new TextField("harpoon-control");
    private final TextField verb = new TextField("HEAD");
    private final TextField selectedHeaders = new TextField(String.join(",", ResponseFingerprint.DEFAULT_HEADERS));
    private final Spinner<Integer> budget = new Spinner<>(1, 100, 16);
    private final Spinner<Integer> interval = new Spinner<>(250, 10000, 500, 250);
    private final Label status = new Label("No requests sent. Choose presets explicitly in Setup.");
    private final Button run = new Button("Run matrix");
    private final Button cancel = new Button("Cancel");
    private final Button export = new Button("Export CSV");
    private MutationMatrix.Handle active;

    MutationMatrixTab(Engine engine, MutationMatrix.Target target, byte[] source) {
        this(engine, target, source, 0);
    }
    /** @param sourceEntryId the History entry the snapshot started from (0 = none), recorded in the scope guard audit */
    MutationMatrixTab(Engine engine, MutationMatrix.Target target, byte[] source, long sourceEntryId) {
        super("Mutation matrix"); setClosable(true);
        byte[] baseline = source.clone();
        TabPane views = new TabPane();
        presets.getItems().setAll(Mutation.Preset.values());
        presets.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        presets.setPrefHeight(280);
        header.setPrefColumnCount(18); value.setPrefColumnCount(18); verb.setPrefColumnCount(8);
        budget.setPrefWidth(90); interval.setPrefWidth(100);
        FlowPane fields = new FlowPane(8, 6, Ui.labeled("Header:", header), Ui.labeled("Added value:", value), Ui.labeled("Verb:", verb),
                Ui.labeled("Request budget:", budget), Ui.labeled("Start interval (ms):", interval));
        for (Region r : List.of(header, value, verb, budget, interval)) r.setMinWidth(Region.USE_PREF_SIZE);
        Label note = new Label("Select presets with Ctrl/Cmd-click. None are selected by default. Header duplicate/case require an existing header. "
                + "Every mutation is followed by an unchanged control. Framing mutations use the byte-exact raw tool.");
        note.setWrapText(true);
        Label sendNote = new Label("Uses the snapshot as typed via Requester's standard upstream sender; session rules, environments, rewrite and extensions are off. "
                + "The existing sender may retry once. Cancel stops further sends; an already-sent request may finish.");
        sendNote.setWrapText(true);
        note.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);
        sendNote.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);
        VBox setup = new VBox(8, fields, Ui.labeled("Fingerprint response headers (comma-separated):", selectedHeaders), note, presets, sendNote);
        setup.setPadding(new Insets(8)); VBox.setVgrow(presets, Priority.ALWAYS);
        Tab setupTab = new Tab("Setup", setup); setupTab.setClosable(false);
        column("Mutation", 220, MutationMatrix.Result::mutation);
        column("Status", 65, r -> r.exchange().fingerprint() == null ? "error" : Integer.toString(r.exchange().fingerprint().status()));
        column("Headers", 220, r -> r.exchange().fingerprint() == null ? "" : Json.write(r.exchange().fingerprint().headers()));
        column("Body bytes", 95, r -> r.exchange().fingerprint() == null ? "" : Integer.toString(r.exchange().fingerprint().bodyLength()));
        column("Body SHA-256", 180, r -> r.exchange().fingerprint() == null ? "" : r.exchange().fingerprint().bodySha256());
        column("Duration ns", 125, r -> r.exchange().fingerprint() == null ? "" : Long.toString(r.exchange().fingerprint().durationNanos()));
        column("Diff from baseline", 260, MutationMatrix.Result::diffBaseline);
        column("Diff from paired control", 260, MutationMatrix.Result::diffControl);
        column("Control vs baseline (noise)", 260, MutationMatrix.Result::controlNoise);
        column("Error", 180, r -> r.exchange().error());
        for (TableColumn<MutationMatrix.Result, ?> c : results.getColumns()) {
            if (List.of("Status", "Body bytes", "Duration ns").contains(c.getText())) {
                c.setComparator((a, b) -> Ui.NUMERIC.compare((String) a, (String) b));
            }
        }
        results.setPlaceholder(Ui.placeholder("Run an explicitly selected matrix to collect evidence. No automatic vulnerability verdicts."));
        compareReference.getItems().addAll("Baseline", "Paired control"); compareReference.setValue("Baseline");
        Label compareNote = new Label("Select a row to open both exchanges in Diff. Snapshots are limited to 256 KiB; fingerprints cover the full wire body.");
        compareNote.setWrapText(true);
        VBox resultBox = new VBox(6, Ui.labeled("Compare mutation against:", compareReference), compareNote, results);
        resultBox.setPadding(new Insets(6)); VBox.setVgrow(results, Priority.ALWAYS);
        Tab resultTab = new Tab("Results", resultBox); resultTab.setClosable(false);
        views.getTabs().addAll(setupTab, resultTab, diffView);
        Runnable compareSelected = () -> {
            var row = results.getSelectionModel().getSelectedItem(); if (row == null) return;
            var reference = compareReference.getValue().equals("Baseline") ? row.baseline() : row.control();
            diffView.compareTexts(exchangeText(reference), exchangeText(row.exchange()));
            views.getSelectionModel().select(diffView);
        };
        results.getSelectionModel().selectedItemProperty().addListener((o, a, b) -> compareSelected.run());
        compareReference.setOnAction(e -> compareSelected.run());
        run.setOnAction(e -> {
            try {
                List<Mutation> selected = presets.getSelectionModel().getSelectedItems().stream()
                        .map(p -> new Mutation(p.label() + (p == Mutation.Preset.VERB ? ": " + verb.getText().strip() : ""),
                                p, header.getText().strip(), value.getText(), verb.getText().strip())).toList();
                var options = new MutationMatrix.Options(budget.getValue(), interval.getValue(), 15,
                        Arrays.stream(selectedHeaders.getText().split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList());
                if (selected.isEmpty()) throw new IllegalArgumentException("Select at least one preset in Setup.");
                int planned = 1 + 2 * selected.size();
                if (planned > options.requestBudget()) throw new IllegalArgumentException("Budget must cover " + planned + " sends including baseline and controls.");
                Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                        "This sends real requests to " + target.host() + ":" + target.port() + ".\n"
                                + planned + " sender calls (up to " + (planned * 2) + " network attempts with inherited retries).\n"
                                + "Methods, routing headers and normalization probes may affect server state. Continue?", ButtonType.OK, ButtonType.CANCEL);
                confirm.setHeaderText("Run mutation matrix");
                if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
                results.getItems().clear(); busy(true); views.getSelectionModel().select(resultTab);
                active = MutationMatrix.start(engine.upstreamFor(ScopeGuard.Source.REQUESTER), engine.scopeGuard, target, baseline, selected, options,
                        row -> Platform.runLater(() -> results.getItems().add(row)),
                        text -> Platform.runLater(() -> status.setText(text)), sourceEntryId);
                active.completion().whenComplete((summary, error) -> Platform.runLater(() -> {
                    busy(false);
                    if (error != null) status.setText(error instanceof IllegalArgumentException || error instanceof ScopeGuard.BlockedException
                            || error instanceof IllegalStateException ? error.getMessage() : "Matrix stopped after an error.");
                    else status.setText((summary.cancelled() ? "Cancelled" : "Completed") + ": " + summary.sent() + " sends; "
                            + summary.completedPairs() + " complete pairs. Incomplete controls are marked unavailable.");
                }));
            } catch (IllegalArgumentException ex) { busy(false); status.setText(ex.getMessage()); }
        });
        cancel.setOnAction(e -> {
            if (active != null) active.cancel(); status.setText("Stopping; already-sent requests may finish.");
        });
        export.setOnAction(e -> exportCsv());
        FlowPane bar = new FlowPane(8, 6, run, cancel, export, new Label("Target: " + target.host() + ":" + target.port() + (target.tls() ? " HTTPS" : " HTTP")));
        bar.setPadding(new Insets(6));
        status.setWrapText(true); status.setPadding(new Insets(4));
        BorderPane root = new BorderPane(views); root.setTop(bar); root.setBottom(status); setContent(root); busy(false);
        Ui.onTabClosed(this, () -> { if (active != null) active.cancel(); });
    }
    private void busy(boolean busy) { run.setDisable(busy); cancel.setDisable(!busy); export.setDisable(busy); }
    private void column(String name, double width, java.util.function.Function<MutationMatrix.Result, String> value) {
        TableColumn<MutationMatrix.Result, String> column = new TableColumn<>(name);
        column.setPrefWidth(width); column.setCellValueFactory(v -> new ReadOnlyStringWrapper(value.apply(v.getValue()))); results.getColumns().add(column);
    }
    private static String exchangeText(MutationMatrix.Exchange exchange) {
        if (exchange == null) return "Control incomplete.";
        Entry e = exchange.entry();
        return "REQUEST\n" + RawHttp.toView(e.request(), false).text() + "\n\nRESPONSE\n"
                + (e.response() == null ? exchange.error() : RawHttp.toView(e.response(), false).text())
                + (exchange.truncated() ? "\n[Snapshot truncated at 256 KiB; fingerprint used full body]" : "");
    }
    private void exportCsv() {
        var snapshot = List.copyOf(results.getItems());
        if (snapshot.isEmpty()) { status.setText("No matrix results to export."); return; }
        FileChooser chooser = new FileChooser(); chooser.setTitle("Export matrix CSV"); chooser.setInitialFileName("harpoon-matrix.csv");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV", "*.csv"));
        var file = chooser.showSaveDialog(getTabPane() == null || getTabPane().getScene() == null ? null : getTabPane().getScene().getWindow());
        if (file == null) return;
        Thread.ofVirtual().name("matrix-export").start(() -> {
            try {
                var target = file.toPath().toAbsolutePath();
                var temp = Files.createTempFile(target.getParent(), ".harpoon-matrix-", ".csv");
                try {
                    Files.writeString(temp, MatrixCsv.export(snapshot));
                    Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } finally { Files.deleteIfExists(temp); }
                Platform.runLater(() -> status.setText("CSV exported with credential fields and query values masked."));
            } catch (Exception ex) { Platform.runLater(() -> status.setText("Could not write matrix CSV.")); }
        });
    }
}
