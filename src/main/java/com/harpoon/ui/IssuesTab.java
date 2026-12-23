package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Finding;
import com.harpoon.core.FindingStore;
import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Severity;
import com.harpoon.core.classify.FindingClassification;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Findings workbench: every finding with its lifecycle status, severity and places; a detail pane with the
 * evidence (immutable request/response snapshots), description and remediation, notes, attachments and the
 * CVSS/CWE/OWASP classification. Scanners still hand in {@link Issue}s through {@link #add}; the
 * {@link FindingStore} turns them into durable, deduplicated findings.
 */
final class IssuesTab extends Tab {

    private static final PseudoClass PSEUDO_HIGH = PseudoClass.getPseudoClass("high");
    private static final PseudoClass PSEUDO_MEDIUM = PseudoClass.getPseudoClass("medium");
    private static final PseudoClass PSEUDO_LOW = PseudoClass.getPseudoClass("low");
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());
    private static final String ALL = "All";

    private final FindingStore store;
    private Runnable onCleared = () -> { };
    private final java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup;
    private final ObservableList<Finding> all = FXCollections.observableArrayList();
    private final FilteredList<Finding> shown = new FilteredList<>(all);
    private final TableView<Finding> table = new TableView<>();
    private final ComboBox<String> statusFilter = new ComboBox<>();
    private final ComboBox<String> severityFilter = new ComboBox<>();
    private final TextField textFilter = new TextField();
    private final ComboBox<Finding.Status> bulkStatus = new ComboBox<>();
    private final Label header = new Label();
    private final ComboBox<Finding.Status> status = new ComboBox<>();
    private final TextArea description = new TextArea();
    private final TextArea remediation = new TextArea();
    private final ListView<String> notes = new ListView<>();
    private final TextField newNote = new TextField();
    private final ListView<Finding.Attachment> attachments = new ListView<>();
    private final ComboBox<Finding.Evidence> evidencePicker = new ComboBox<>();
    private final BodyPane evidenceRequest = new BodyPane(false);
    private final BodyPane evidenceResponse = new BodyPane(false);
    /** Which snapshot is shown and its role (baseline / control / mutation), above the request/response panes. */
    private final Label evidenceCaption = new Label();
    /** The OOB interactions the shown snapshot triggered; hidden when it has none. */
    private final Label evidenceOob = new Label();
    private final Label instances = new Label();
    private final ClassificationEditor classification = new ClassificationEditor(this::saveClassification);
    private final VBox detailBox;
    private final Label storageWarning = new Label();
    private final Ui.DraftText descriptionDraft = new Ui.DraftText(description);
    private final Ui.DraftText remediationDraft = new Ui.DraftText(remediation);
    private boolean showing;
    /** True while {@link #add} feeds a batch into the store: the table is refreshed once at the end, not per issue. */
    private boolean batching;
    private boolean refreshing;
    private boolean changedWhileBatching;
    /** One queued refresh covers every store change that arrives from other threads before it runs. */
    private final java.util.concurrent.atomic.AtomicBoolean refreshQueued = new java.util.concurrent.atomic.AtomicBoolean();
    /** The finding the detail pane currently renders (same object: nothing to redraw). */
    private Finding rendered;

    IssuesTab() {
        this(FindingStore.inMemory());
    }

    IssuesTab(FindingStore store) { this(store, () -> java.util.concurrent.CompletableFuture.completedFuture(null)); }
    IssuesTab(FindingStore store, java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup) {
        super("Issues");
        this.backup = backup;
        setClosable(false);
        this.store = store;

        table.getColumns().add(column("Status", 120, f -> f.status().name()));
        TableColumn<Finding, String> severity = column("Severity", 90, f -> f.severity().label());
        severity.setComparator(java.util.Comparator.comparingInt(IssuesTab::severityRank));
        table.getColumns().add(severity);
        table.getColumns().add(Ui.numeric(column("CVSS", 70, f -> f.classification().cvss() == null ? "" : String.valueOf(f.classification().cvss().score()))));
        table.getColumns().add(column("Title", 300, Finding::title));
        table.getColumns().add(column("Host", 170, Finding::host));
        table.getColumns().add(column("Path", 260, Finding::path));
        table.getColumns().add(Ui.numeric(column("Places", 60, f -> Integer.toString(f.instances().size()))));
        Ui.sortable(table, shown);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        table.setRowFactory(t -> new TableRow<>() {
            @Override
            protected void updateItem(Finding item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("row-high", "row-medium", "row-low");
                Severity sev = (!empty && item != null) ? item.severity() : null;
                pseudoClassStateChanged(PSEUDO_HIGH, sev == Severity.HIGH);
                pseudoClassStateChanged(PSEUDO_MEDIUM, sev == Severity.MEDIUM);
                pseudoClassStateChanged(PSEUDO_LOW, sev == Severity.LOW);
                if (sev != null && !rowClass(sev).isEmpty()) {
                    getStyleClass().add(rowClass(sev));
                }
            }
        });
        table.setPlaceholder(Ui.filteredPlaceholder(all, "No findings yet. Scanners add them here; you can also create one from a History or Requester exchange."));
        table.getSelectionModel().selectedItemProperty().addListener((o, old, f) -> {
            if (!refreshing) {
                show(f);
            }
        });

        // ---- toolbar: filters, bulk status, export ----
        statusFilter.getItems().add(ALL);
        for (Finding.Status s : Finding.Status.values()) {
            statusFilter.getItems().add(s.name());
        }
        statusFilter.setValue(ALL);
        severityFilter.getItems().add(ALL);
        for (Severity s : Severity.values()) {
            severityFilter.getItems().add(s.label());
        }
        severityFilter.setValue(ALL);
        textFilter.setPromptText("Filter title, host, path…");
        textFilter.setPrefColumnCount(14);
        statusFilter.valueProperty().addListener((o, a, b) -> applyFilter());
        severityFilter.valueProperty().addListener((o, a, b) -> applyFilter());
        textFilter.textProperty().addListener((o, a, b) -> applyFilter());
        bulkStatus.getItems().addAll(Finding.Status.values());
        bulkStatus.setValue(Finding.Status.CONFIRMED);
        Button applyBulk = new Button("Set status of selected");
        applyBulk.setOnAction(a -> setStatusOfSelected(bulkStatus.getValue()));
        Button clear = new Button("Delete all…");
        clear.setOnAction(a -> {
            Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                    "Delete every finding of this project, with its notes and status? Attached files stay on disk.",
                    ButtonType.OK, ButtonType.CANCEL);
            confirm.setHeaderText(null);
            if (confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) {
                BackupActions.run(getContent(), backup, this::clearIssues);
            }
        });
        Button exportJson = new Button("Export JSON");
        exportJson.setOnAction(a -> export(true));
        Button exportCsv = new Button("Export CSV");
        exportCsv.setOnAction(a -> export(false));
        Button exportSarif = new Button("Export SARIF");
        exportSarif.setOnAction(a -> exportFor(ToolFormat.SARIF));
        exportSarif.setTooltip(new javafx.scene.control.Tooltip("SARIF 2.1.0 log of the shown findings; secrets masked."));
        javafx.scene.control.MenuButton exportDojo = new javafx.scene.control.MenuButton("Export DefectDojo");
        for (ToolFormat format : List.of(ToolFormat.DEFECTDOJO_JSON, ToolFormat.DEFECTDOJO_CSV)) {
            javafx.scene.control.MenuItem item = new javafx.scene.control.MenuItem(format.menuText);
            item.setOnAction(a -> exportFor(format));
            exportDojo.getItems().add(item);
        }
        exportDojo.setTooltip(new javafx.scene.control.Tooltip(
                "DefectDojo Generic Findings Import file of the shown findings; secrets masked."));
        Button report = new Button("Generate report");
        report.setOnAction(a -> generateReport());
        report.setTooltip(new javafx.scene.control.Tooltip("HTML or Markdown; use browser Print → Save as PDF for PDF."));
        for (Region r : new Region[] {report, statusFilter, severityFilter, bulkStatus, applyBulk, clear, exportJson, exportCsv,
                exportSarif, exportDojo}) {
            r.setMinWidth(Region.USE_PREF_SIZE);
        }
        FlowPane bar = new FlowPane(8, 6, Ui.labeled("Status:", statusFilter), Ui.labeled("Severity:", severityFilter),
                textFilter, Ui.labeled("Bulk:", bulkStatus), applyBulk, exportJson, exportCsv, exportSarif, exportDojo, report, clear);
        bar.setPadding(new Insets(6));
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setRowValignment(VPos.CENTER);

        // ---- detail ----
        header.setWrapText(true);
        header.getStyleClass().add("section-title");
        status.getItems().addAll(Finding.Status.values());
        status.setMinWidth(Region.USE_PREF_SIZE);
        status.valueProperty().addListener((o, was, now) -> {
            Finding f = current();
            if (!showing && f != null && now != null && now != f.status()) {
                store.setStatus(f.id(), now);
            }
        });
        description.setWrapText(true);
        description.setPrefRowCount(4);
        description.setPromptText("Description (Markdown)");
        remediation.setWrapText(true);
        remediation.setPrefRowCount(3);
        remediation.setPromptText("Remediation (Markdown)");
        Button saveText = new Button("Save description & remediation");
        saveText.setOnAction(a -> {
            Finding f = current();
            if (f != null) {
                store.setText(f.id(), description.getText(), remediation.getText());
            }
        });
        notes.setPrefHeight(90);
        notes.setPlaceholder(Ui.placeholder("No notes."));
        newNote.setPromptText("Add a note and press Enter");
        newNote.setOnAction(a -> {
            Finding f = current();
            if (f != null && !newNote.getText().isBlank()) {
                store.addNote(f.id(), newNote.getText());
                newNote.clear();
            }
        });
        attachments.setPrefHeight(70);
        attachments.setPlaceholder(Ui.placeholder("No attachments."));
        attachments.setCellFactory(l -> new ListCell<>() {
            @Override
            protected void updateItem(Finding.Attachment a, boolean empty) {
                super.updateItem(a, empty);
                setText(empty || a == null ? null : a.fileName() + "  (" + a.size() + " bytes, " + a.storedPath() + ")");
            }
        });
        Button attach = new Button("Attach file…");
        attach.setOnAction(a -> attachFile());
        evidencePicker.setCellFactory(l -> evidenceCell());
        evidencePicker.setButtonCell(evidenceCell());
        evidencePicker.setPromptText("No evidence");
        evidencePicker.valueProperty().addListener((o, was, e) -> showEvidence(e));
        instances.setWrapText(true);
        instances.getStyleClass().add("hint-label");
        evidenceCaption.setWrapText(true);
        evidenceCaption.getStyleClass().add("hint-label");
        evidenceOob.setWrapText(true);
        evidenceOob.setVisible(false);
        evidenceOob.setManaged(false);

        SplitPane evidence = new SplitPane(Ui.titled("Evidence request", evidenceRequest),
                Ui.titled("Evidence response", evidenceResponse));
        evidence.setPrefHeight(260);
        FlowPane statusRow = new FlowPane(8, 6, Ui.labeled("Status:", status), Ui.labeled("Evidence:", evidencePicker));
        statusRow.setAlignment(Pos.CENTER_LEFT);
        detailBox = new VBox(6, header, statusRow, instances, evidenceCaption, evidenceOob, evidence,
                new Label("Description"), description, new Label("Remediation"), remediation, saveText,
                new Label("Notes"), notes, newNote, new Label("Attachments"), attachments, attach, classification);
        detailBox.setPadding(new Insets(4));
        VBox.setVgrow(evidence, Priority.SOMETIMES);

        ScrollPane detailScroll = new ScrollPane(detailBox);
        detailScroll.setFitToWidth(true);
        SplitPane main = new SplitPane(table, detailScroll);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.5);

        storageWarning.setWrapText(true);
        storageWarning.getStyleClass().add("warning-banner");
        storageWarning.setPadding(new Insets(8));
        storageWarning.setVisible(false);
        storageWarning.setManaged(false);
        BorderPane root = new BorderPane(main);
        root.setTop(new VBox(storageWarning, bar));
        setContent(root);
        setDetailDisabled(true);

        store.onChange(() -> {
            if (Platform.isFxApplicationThread()) {
                if (batching) {
                    changedWhileBatching = true;
                } else {
                    refresh();
                }
            } else if (refreshQueued.compareAndSet(false, true)) {
                Platform.runLater(() -> {
                    refreshQueued.set(false);
                    refresh();
                });
            }
        });
        refresh();
    }

    /** Scanner issues without an exchange (for example active-scan results). */
    void add(List<Issue> issues) {
        add(issues, null);
    }

    /** Scanner issues found in {@code source}, which becomes their evidence. Deduplicated by the store. */
    void add(List<Issue> issues, Entry source) {
        if (issues == null || issues.isEmpty()) {
            return;
        }
        batching = true;
        changedWhileBatching = false;
        try {
            for (Issue issue : issues) {
                if (issue != null) {
                    store.ingest(issue, source);
                }
            }
        } finally {
            batching = false;
        }
        if (changedWhileBatching) {     // a re-scan of known traffic changes nothing: no redraw at all
            refresh();
        }
    }

    /** Re-reads the store; keeps the selected findings selected. */
    void refresh() {
        String problem = store.storageProblem();
        storageWarning.setText(problem == null ? "" : "⚠ " + problem);
        storageWarning.setVisible(problem != null);
        storageWarning.setManaged(problem != null);
        Finding cur = current();
        java.util.Set<Long> selected = new java.util.HashSet<>();
        for (Finding f : table.getSelectionModel().getSelectedItems()) {
            if (f != null) {
                selected.add(f.id());
            }
        }
        refreshing = true;      // refilling the table drops and restores the selection: do not redraw for that
        try {
            all.setAll(store.all());
            table.getSelectionModel().clearSelection();
            int currentRow = -1;
            for (int i = 0; i < table.getItems().size(); i++) {
                long id = table.getItems().get(i).id();
                if (cur != null && id == cur.id()) {
                    currentRow = i;
                } else if (selected.contains(id)) {
                    table.getSelectionModel().select(i);
                }
            }
            if (currentRow >= 0) {      // last, so that it stays the one the detail pane shows
                table.getSelectionModel().select(currentRow);
            }
        } finally {
            refreshing = false;
        }
        Finding now = current();
        if (now != rendered) {      // findings are immutable: the same object means the same content
            show(now);
        }
    }

    private Finding current() {
        return table.getSelectionModel().getSelectedItem();
    }

    private void applyFilter() {
        String st = statusFilter.getValue();
        String sev = severityFilter.getValue();
        String q = textFilter.getText() == null ? "" : textFilter.getText().strip().toLowerCase(Locale.ROOT);
        shown.setPredicate(f -> (st == null || ALL.equals(st) || f.status().name().equals(st))
                && (sev == null || ALL.equals(sev) || f.severity().label().equals(sev))
                && (q.isEmpty() || (f.title() + " " + f.host() + " " + f.path()).toLowerCase(Locale.ROOT).contains(q)));
    }

    void setStatusOfSelected(Finding.Status s) {
        if (s == null) {
            return;
        }
        List<Long> ids = new ArrayList<>();
        for (Finding f : table.getSelectionModel().getSelectedItems()) {
            ids.add(f.id());
        }
        store.setStatus(ids, s);
    }

    private void attachFile() {
        Finding f = current();
        if (f == null) {
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Attach a file to this finding");
        File file = chooser.showOpenDialog(getTabPane() == null ? null : getTabPane().getScene().getWindow());
        if (file == null) {
            return;
        }
        long id = f.id();
        Thread.startVirtualThread(() -> {
            try {
                store.attach(id, file.toPath());
            } catch (Exception e) {
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR, "Could not attach the file: " + Ui.message(e)));
            }
        });
    }

    private void export(boolean json) {
        List<Finding> snapshot = List.copyOf(shown);
        if (snapshot.isEmpty()) {
            Ui.showAlert(Alert.AlertType.INFORMATION, "There are no findings to export.");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle(json ? "Export findings as JSON" : "Export findings as CSV");
        chooser.getExtensionFilters().add(json
                ? new FileChooser.ExtensionFilter("JSON file", "*.json")
                : new FileChooser.ExtensionFilter("CSV file", "*.csv"));
        chooser.setInitialFileName(json ? "harpoon-findings.json" : "harpoon-findings.csv");
        File file = chooser.showSaveDialog(getTabPane() == null ? null : getTabPane().getScene().getWindow());
        if (file == null) {
            return;
        }
        Thread.startVirtualThread(() -> {
            try {
                Files.writeString(file.toPath(),
                        json ? IssueExport.findingsToJson(snapshot) : IssueExport.findingsToCsv(snapshot), StandardCharsets.UTF_8);
            } catch (java.io.IOException e) {
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR, "Failed to write file: " + Ui.message(e)));
            }
        });
    }

    /** Interchange formats for other tools. The file name keeps its extension: DefectDojo picks the parser by it. */
    enum ToolFormat {
        SARIF("SARIF 2.1.0 log", "Export findings as SARIF", "harpoon-findings.sarif", ".sarif", "*.sarif", "*.sarif.json"),
        DEFECTDOJO_JSON("Generic Findings JSON…", "Export findings for DefectDojo (JSON)", "harpoon-defectdojo.json", ".json", "*.json"),
        DEFECTDOJO_CSV("Generic Findings CSV…", "Export findings for DefectDojo (CSV)", "harpoon-defectdojo.csv", ".csv", "*.csv");

        final String menuText, title, initialName, extension;
        final List<String> patterns;

        ToolFormat(String menuText, String title, String initialName, String extension, String... patterns) {
            this.menuText = menuText;
            this.title = title;
            this.initialName = initialName;
            this.extension = extension;
            this.patterns = List.of(patterns);
        }

        String render(List<Finding> findings) {
            return switch (this) {
                case SARIF -> com.harpoon.report.SarifExporter.export(findings, false);
                case DEFECTDOJO_JSON -> com.harpoon.report.DefectDojoExporter.toJson(findings, false);
                case DEFECTDOJO_CSV -> com.harpoon.report.DefectDojoExporter.toCsv(findings, false);
            };
        }

        /** Appends the extension when the chosen name lacks it ("report" → "report.csv"). */
        java.nio.file.Path target(File chosen) {
            String name = chosen.getName().toLowerCase(Locale.ROOT);
            boolean ok = this == SARIF ? name.endsWith(".sarif") || name.endsWith(".sarif.json") : name.endsWith(extension);
            return ok ? chosen.toPath() : chosen.toPath().resolveSibling(chosen.getName() + extension);
        }
    }

    private void exportFor(ToolFormat format) {
        List<Finding> snapshot = List.copyOf(shown);
        if (snapshot.isEmpty()) {
            Ui.showAlert(Alert.AlertType.INFORMATION, "There are no findings to export.");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle(format.title);
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(format.menuText.replace("…", ""), format.patterns));
        chooser.setInitialFileName(format.initialName);
        File file = chooser.showSaveDialog(getTabPane() == null || getTabPane().getScene() == null ? null : getTabPane().getScene().getWindow());
        if (file == null) {
            return;
        }
        Thread.ofVirtual().name("findings-interchange-export").start(() -> {
            try {
                var target = format.target(file).toAbsolutePath();
                if (!target.equals(file.toPath().toAbsolutePath()) && Files.exists(target)) {
                    // The save dialog only confirmed overwriting the name as typed.
                    throw new java.io.IOException(target.getFileName() + " already exists; choose a name ending in " + format.extension);
                }
                var temp =Files.createTempFile(target.getParent(), ".harpoon-export-", ".tmp");
                try {
                    Files.writeString(temp, format.render(snapshot), StandardCharsets.UTF_8);
                    Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } finally {
                    Files.deleteIfExists(temp);
                }
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.INFORMATION,
                        "Exported " + snapshot.size() + " findings to " + target.getFileName() + " (secrets masked)."));
            } catch (Exception e) {
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR, "Failed to write file: " + Ui.message(e)));
            }
        });
    }

    /** Snapshot exactly the selected findings or every finding, independent of the visible filter. */
    List<Finding> reportFindings(boolean selectedOnly) {
        return selectedOnly ? List.copyOf(table.getSelectionModel().getSelectedItems()) : store.all();
    }

    private void generateReport() {
        List<Finding> every = reportFindings(false);
        if (every.isEmpty()) {
            Ui.showAlert(Alert.AlertType.INFORMATION, "There are no findings to report.");
            return;
        }
        List<Finding> selected = reportFindings(true);
        ReportDialog dialog = new ReportDialog(selected, every);
        var owner = getTabPane() == null || getTabPane().getScene() == null ? null : getTabPane().getScene().getWindow();
        dialog.initOwner(owner);
        var result = dialog.showAndWait();
        if (result.isEmpty()) return;
        var options = result.get();
        List<Finding> snapshot = options.selectedOnly() ? selected : every;
        FileChooser chooser = new FileChooser(); chooser.setTitle("Save report");
        chooser.getExtensionFilters().add(options.html()
                ? new FileChooser.ExtensionFilter("HTML report", "*.html")
                : new FileChooser.ExtensionFilter("Markdown report", "*.md"));
        chooser.setInitialFileName(options.html() ? "harpoon-report.html" : "harpoon-report.md");
        File file = chooser.showSaveDialog(owner); if (file == null) return;
        Thread.ofVirtual().name("report-export").start(() -> {
            try {
                var model = com.harpoon.report.ReportMapper.map(snapshot, options.title(), options.asOf(), options.includeSecrets());
                String text = options.html() ? com.harpoon.report.ReportGenerator.html(model)
                        : com.harpoon.report.ReportGenerator.markdown(model);
                var target = file.toPath().toAbsolutePath();
                var temp = Files.createTempFile(target.getParent(), ".harpoon-report-", ".tmp");
                try {
                    Files.writeString(temp, text, StandardCharsets.UTF_8);
                    Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } finally { Files.deleteIfExists(temp); }
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.INFORMATION, "Report saved (" + snapshot.size() + " findings)."));
            } catch (Exception ex) {
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR, "Could not generate or save the report."));
            }
        });
    }

    /** @param action runs when all findings are cleared */
    void setOnCleared(Runnable action) {
        onCleared = action;
    }

    void clearIssues() {
        onCleared.run();
        store.clear();
        refresh();
        show(null);
    }

    private void saveClassification(FindingClassification value) {
        Finding f = current();
        if (f != null) {
            store.setClassification(f.id(), value);
        }
    }

    private void setDetailDisabled(boolean disabled) {
        for (javafx.scene.Node n : detailBox.getChildren()) {
            n.setDisable(disabled);
        }
    }

    private void show(Finding f) {
        if (f != null && f == rendered) {
            return;     // already on screen (selection listeners fire again when the table is refilled)
        }
        // A new version of the finding on screen (another place, a status change, a note): text typed but not saved stays.
        boolean sameFinding = f != null && rendered != null && f.id() == rendered.id();
        boolean classificationChanged = !sameFinding || !f.classification().equals(rendered.classification());
        rendered = f;
        showing = true;
        try {
            setDetailDisabled(f == null);
            if (classificationChanged) {
                classification.show(f == null ? FindingClassification.EMPTY : f.classification());
            }
            if (f == null) {
                header.setText("");
                status.setValue(null);
                description.clear();
                remediation.clear();
                notes.getItems().clear();
                attachments.getItems().clear();
                evidencePicker.getItems().clear();
                instances.setText("");
                showEvidence(null);
                return;
            }
            header.setText(f.title() + "   [" + f.severity().label() + ", " + f.confidence().name().toLowerCase(Locale.ROOT)
                    + ", rule " + f.ruleId() + "]");
            status.setValue(f.status());
            descriptionDraft.show(f.description(), sameFinding);
            remediationDraft.show(f.remediation(), sameFinding);
            notes.getItems().setAll(f.notes().stream().map(n -> TIME.format(Instant.ofEpochMilli(n.at())) + "  " + n.text()).toList());
            attachments.getItems().setAll(f.attachments());
            StringBuilder places = new StringBuilder(f.instances().size() + " place(s): ");
            for (int i = 0; i < Math.min(5, f.instances().size()); i++) {
                Finding.Instance in = f.instances().get(i);
                places.append(i > 0 ? ";  " : "").append(in.host()).append(in.path())
                        .append(in.entryId() > 0 ? " (#" + in.entryId() + ")" : "");
            }
            if (f.instances().size() > 5) {
                places.append(" …");
            }
            instances.setText(places + "   Created " + TIME.format(Instant.ofEpochMilli(f.createdAt()))
                    + ", updated " + TIME.format(Instant.ofEpochMilli(f.updatedAt())));
            Finding.Evidence keep = evidencePicker.getValue();
            evidencePicker.getItems().setAll(f.evidence());
            Finding.Evidence pick = f.evidence().isEmpty() ? null : f.evidence().get(0);
            if (keep != null) {
                for (Finding.Evidence e : f.evidence()) {
                    if (e.id() == keep.id()) {
                        pick = e;
                    }
                }
            }
            evidencePicker.setValue(pick);
            showEvidence(pick);
        } finally {
            showing = false;
        }
    }

    private void showEvidence(Finding.Evidence e) {
        evidenceCaption.setText(e == null ? "" : evidenceCaption(e));
        String oob = e == null ? "" : e.oobEvents().strip();
        evidenceOob.setText(oob.isEmpty() ? "" : "Out-of-band interactions triggered by this request: " + oob);
        evidenceOob.setVisible(!oob.isEmpty());
        evidenceOob.setManaged(!oob.isEmpty());
        if (e == null) {
            evidenceRequest.showPlain("(no evidence attached to this finding)");
            evidenceResponse.clear();
            return;
        }
        var rv = RawHttp.toView(e.request(), false);
        evidenceRequest.showHeadAndBody(rv.text(), rv.bodyCharset());
        if (e.response() == null) {
            evidenceResponse.showPlain("(no response in this snapshot)");
        } else {
            var v = RawHttp.toView(e.response(), true);
            evidenceResponse.showView(v);
        }
    }

    private static ListCell<Finding.Evidence> evidenceCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(Finding.Evidence e, boolean empty) {
                super.updateItem(e, empty);
                setText(empty || e == null ? null : evidenceChoice(e));
            }
        };
    }

    /** The picker's text: "#12  mutation  GET /x?q=…  (4012 ms)"; the role is left out when the snapshot has none. */
    static String evidenceChoice(Finding.Evidence e) {
        String role = oneLine(e.label());
        return "#" + e.id() + "  " + (role.isEmpty() ? "" : role + "  ") + RawHttp.firstLine(e.request())
                + "  (" + e.timingMillis() + " ms)";
    }

    /** The caption above the panes: snapshot, role with a short gloss, timing. */
    static String evidenceCaption(Finding.Evidence e) {
        String role = oneLine(e.label());
        String gloss = switch (role) {
            case "baseline" -> " (the original request, sent again)";
            case "control" -> " (a harmless variant, to rule out noise)";
            case "mutation" -> " (the test request)";
            default -> "";
        };
        return "Snapshot #" + e.id() + (role.isEmpty() ? "" : "  ·  " + role + gloss) + "  ·  " + e.timingMillis() + " ms";
    }

    /** Roles come from the scanner, but a check may put a parameter name in one: keep it to one line. */
    private static String oneLine(String s) {
        return s == null ? "" : s.replaceAll("\\p{Cntrl}", " ").strip();
    }

    /** Info, Low, Medium, High: the order a click on the Severity header sorts by (descending puts High first). */
    private static int severityRank(String label) {
        List<String> order = java.util.stream.Stream.of(Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH)
                .map(Severity::label).toList();
        return order.indexOf(label);
    }

    private static String rowClass(Severity severity) {
        return switch (severity) {
            case HIGH -> "row-high";
            case MEDIUM -> "row-medium";
            case LOW -> "row-low";
            case INFO -> "";
        };
    }

    private static TableColumn<Finding, String> column(String title, double width, java.util.function.Function<Finding, String> f) {
        TableColumn<Finding, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
