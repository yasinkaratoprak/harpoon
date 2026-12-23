package com.harpoon.ui;

import com.harpoon.core.AuditLog;
import com.harpoon.core.Entry;
import com.harpoon.core.ScopeGuard;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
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
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.function.LongFunction;

/**
 * Config → Scope guard: the per-project guard mode and the append-only audit trail of its decisions, with a
 * filter and CSV export. The tab only reads the trail; nothing here can change or delete a row. A row that names a
 * History entry (the one a tool request started from, or the one a proxied flow was stored as) can be opened there.
 */
final class ScopeGuardTab extends Tab {

    static final int VIEW_LIMIT = 2000;
    static final int EXPORT_LIMIT = 1_000_000;
    private static final String ANY = "Any";
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private final ScopeGuard guard;
    private final ComboBox<ScopeGuard.Mode> mode = new ComboBox<>(FXCollections.observableArrayList(ScopeGuard.Mode.values()));
    private final CheckBox blockProxy = new CheckBox("Also block out-of-scope browser (proxy) traffic");
    private final Label modeHelp = Ui.hint("");
    private final ComboBox<String> source = new ComboBox<>();
    private final ComboBox<String> decision = new ComboBox<>(FXCollections.observableArrayList(ANY, "WARN", "BLOCK", "OVERRIDE"));
    private final TextField host = new TextField();
    private final ObservableList<AuditLog.Record> rows = FXCollections.observableArrayList();
    private final TableView<AuditLog.Record> table = new TableView<>(rows);
    private final Label status = new Label();
    private final Button showInHistory = new Button("Show in History");
    private final LongFunction<CompletableFuture<Entry>> historyLookup;
    private final LongConsumer openInHistory;

    ScopeGuardTab(ScopeGuard guard) {
        this(guard, null, null);
    }

    /**
     * @param historyLookup reads a History entry by id off the UI thread (completes with {@code null} when it is
     *                      gone); {@code null} hides nothing but leaves "Show in History" disabled
     * @param openInHistory selects that entry in the History tab
     */
    ScopeGuardTab(ScopeGuard guard, LongFunction<CompletableFuture<Entry>> historyLookup, LongConsumer openInHistory) {
        super("Scope guard");
        this.guard = guard;
        this.historyLookup = historyLookup;
        this.openInHistory = openInHistory;
        setClosable(false);

        mode.setValue(guard.mode());
        mode.setCellFactory(x -> modeCell());
        mode.setButtonCell(modeCell());
        mode.valueProperty().addListener((o, was, is) -> {
            if (is != null && is != guard.mode()) {
                guard.setMode(is);
            }
            syncModeControls();
        });
        blockProxy.setSelected(guard.blockProxyTraffic());
        blockProxy.selectedProperty().addListener((o, was, is) -> {
            if (is != guard.blockProxyTraffic()) {
                guard.setBlockProxyTraffic(is);
            }
        });
        syncModeControls();

        List<String> sources = new ArrayList<>();
        sources.add(ANY);
        for (ScopeGuard.Source s : ScopeGuard.Source.values()) {
            sources.add(s.name());
        }
        source.setItems(FXCollections.observableArrayList(sources));
        source.setValue(ANY);
        decision.setValue(ANY);
        host.setPromptText("host contains…");
        host.setPrefColumnCount(14);
        source.valueProperty().addListener((o, a, b) -> refresh());
        decision.valueProperty().addListener((o, a, b) -> refresh());
        host.setOnAction(a -> refresh());

        Button refresh = new Button("Refresh");
        refresh.setOnAction(a -> refresh());
        Button export = new Button("Export CSV…");
        export.setOnAction(a -> exportCsv());
        showInHistory.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        showInHistory.setDisable(true);
        showInHistory.setOnAction(a -> showInHistory(table.getSelectionModel().getSelectedItem()));
        table.getSelectionModel().selectedItemProperty().addListener((o, was, is) -> showInHistory.setDisable(
                historyLookup == null || openInHistory == null || is == null || is.historyEntryId() == null));

        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        Ui.sortable(table, rows);
        table.setPlaceholder(Ui.placeholder("No audit rows yet. Rows are written when the guard is Warn or Block and "
                + "traffic goes to a host that is not in Scope."));
        table.getColumns().add(col("Time", 150, r -> TIME.format(Instant.ofEpochMilli(r.ts()))));
        table.getColumns().add(col("Source", 100, AuditLog.Record::source));
        table.getColumns().add(col("Host", 220, AuditLog.Record::host));
        table.getColumns().add(Ui.numeric(col("Port", 60, r -> Integer.toString(r.port()))));
        table.getColumns().add(col("Decision", 90, AuditLog.Record::decision));
        table.getColumns().add(col("Mode", 70, AuditLog.Record::mode));
        table.getColumns().add(col("Override reason", 300, r -> r.overrideReason() == null ? "" : r.overrideReason()));
        table.getColumns().add(col("History entry", 110, r -> r.historyEntryId() == null ? "" : "#" + r.historyEntryId()));
        table.getColumns().add(col("Flow", 150, r -> r.flowId() == null ? "" : r.flowId().toString()));

        FlowPane modeRow = new FlowPane(8, 8, new Label("Mode:"), mode, blockProxy);
        modeRow.setAlignment(Pos.CENTER_LEFT);
        FlowPane filterRow = new FlowPane(8, 8, new Label("Source:"), source, new Label("Decision:"), decision,
                new Label("Host:"), host, refresh, export, showInHistory);
        filterRow.setAlignment(Pos.CENTER_LEFT);
        VBox top = new VBox(8, modeRow, modeHelp, new Label("Audit trail (append-only, newest first)"), filterRow);
        top.setPadding(new Insets(8));
        status.setPadding(new Insets(4, 8, 6, 8));
        status.getStyleClass().add("hint-label");

        BorderPane root = new BorderPane(table);
        root.setTop(top);
        root.setBottom(status);
        setContent(root);

        // Sekme her seçildiğinde kayıt arka planda yeniden okunur (UI iş parçacığı veritabanını beklemez).
        setOnSelectionChanged(e -> {
            if (isSelected()) {
                refresh();
            }
        });
        refresh();
    }

    private void syncModeControls() {
        ScopeGuard.Mode m = mode.getValue() == null ? ScopeGuard.Mode.OFF : mode.getValue();
        blockProxy.setDisable(m != ScopeGuard.Mode.BLOCK);
        modeHelp.setText(switch (m) {
            case OFF -> "Off: nothing is checked or audited (Harpoon's behaviour before the guard existed).";
            case WARN -> "Warn: requests to hosts outside Scope still go out, and each one is written to the audit trail.";
            case BLOCK -> "Block: Requester, Fuzzer, Token Analyzer, scanner, crawler, access checks and macros cannot reach "
                    + "hosts outside Scope; a blocked Requester send can be overridden once with a reason. Browser "
                    + "traffic is only blocked when the box above is ticked.";
        });
    }

    private static javafx.scene.control.ListCell<ScopeGuard.Mode> modeCell() {
        return new javafx.scene.control.ListCell<>() {
            @Override
            protected void updateItem(ScopeGuard.Mode m, boolean empty) {
                super.updateItem(m, empty);
                setText(empty || m == null ? null : switch (m) {
                    case OFF -> "Off";
                    case WARN -> "Warn (send and audit)";
                    case BLOCK -> "Block out-of-scope tool traffic";
                });
            }
        };
    }

    private AuditLog.Filter filter() {
        return new AuditLog.Filter(ANY.equals(source.getValue()) ? null : source.getValue(),
                ANY.equals(decision.getValue()) ? null : decision.getValue(), host.getText());
    }

    void refresh() {
        AuditLog audit = guard.audit();
        if (audit == null) {
            return;
        }
        audit.query(filter(), VIEW_LIMIT).thenAccept(list -> Platform.runLater(() -> {
            rows.setAll(list);
            status.setText(list.size() + (list.size() == VIEW_LIMIT ? "+" : "") + " row(s) shown · this session: "
                    + guard.blockedCount() + " blocked, " + guard.warnedCount() + " warned, "
                    + guard.overriddenCount() + " overridden");
        }));
    }

    /** Opens the History entry a row names, after checking off the UI thread that it is still there. */
    void showInHistory(AuditLog.Record row) {
        Long id = row == null ? null : row.historyEntryId();
        if (id == null || historyLookup == null || openInHistory == null) {
            return;
        }
        historyLookup.apply(id).whenComplete((entry, err) -> Platform.runLater(() -> {
            if (err != null || entry == null) {
                status.setText("History entry #" + id + " is no longer in History.");
                return;
            }
            openInHistory.accept(id);
            status.setText("History entry #" + id + (row.linkedEntryId() != null
                    ? " is the exchange this row was written for." : " is the entry this request started from."));
        }));
    }

    private void exportCsv() {
        AuditLog audit = guard.audit();
        if (audit == null) {
            return;
        }
        FileChooser fc = new FileChooser();
        fc.setTitle("Export audit trail");
        fc.setInitialFileName("scope-audit.csv");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV", "*.csv"));
        File f = fc.showSaveDialog(getTabPane() == null || getTabPane().getScene() == null ? null : getTabPane().getScene().getWindow());
        if (f == null) {
            return;
        }
        audit.query(filter(), EXPORT_LIMIT).thenAccept(list -> {
            try {
                Files.writeString(f.toPath(), AuditLog.toCsv(list), StandardCharsets.UTF_8);
                Platform.runLater(() -> status.setText("Exported " + list.size() + " row(s) to " + f.getName()));
            } catch (Exception ex) {
                Platform.runLater(() -> Ui.showAlert(Alert.AlertType.ERROR, "Export failed: " + Ui.message(ex)));
            }
        });
    }

    private static TableColumn<AuditLog.Record, String> col(String title, double width, Function<AuditLog.Record, String> f) {
        TableColumn<AuditLog.Record, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
