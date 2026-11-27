package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.IdentityMatrix;
import com.harpoon.core.IdentityMatrix.Cell;
import com.harpoon.core.IdentityMatrix.IdentitySpec;
import com.harpoon.core.Issue;
import com.harpoon.core.Macro;
import com.harpoon.core.RawHttp;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Identity matrix: replays one request under several named identities (header lines, a login macro, or the
 * built-in anonymous identity) and shows an identity x identity grid of outcomes. The first identity is the
 * reference. Logic lives in {@link IdentityMatrix}; this tab only collects input and shows results. A request
 * that can change state is only previewed (dry run) until the confirmation box is ticked.
 */
final class IdentityMatrixTab extends Tab {

    private static final String NO_MACRO = "(no login macro)";

    /** One identity row in the manager. */
    private final class IdentityRow extends VBox {
        final TextField name = new TextField();
        final TextArea headers = new TextArea();
        final ComboBox<String> macro = new ComboBox<>();
        final CheckBox anonymous = new CheckBox("Anonymous (strip credentials)");
        final CheckBox expectDenied = new CheckBox("Expect denied");

        IdentityRow(String n, String h, boolean anon, boolean denied) {
            super(4);
            name.setText(n);
            name.setPromptText("Identity name");
            headers.setText(h);
            headers.setPromptText("Cookie: sid=...   or   Authorization: Bearer {{token}}");
            headers.setPrefRowCount(2);
            headers.getStyleClass().add("mono-area");
            macro.setTooltip(new Tooltip("Run this login macro first; its variables fill {{var}} in the header lines"));
            macro.setMinWidth(Region.USE_PREF_SIZE);
            refreshMacros();
            macro.setValue(NO_MACRO);
            anonymous.setSelected(anon);
            expectDenied.setSelected(denied);
            Button remove = new Button("Remove");
            remove.setOnAction(a -> {
                rows.remove(this);
                identityList.getChildren().remove(this);
            });
            FlowPane line = new FlowPane(8, 4, Ui.labeled("Name:", name), Ui.labeled("Login:", macro), anonymous,
                    expectDenied, remove);
            line.setAlignment(Pos.CENTER_LEFT);
            line.setRowValignment(VPos.CENTER);
            getChildren().addAll(line, headers);
            setPadding(new Insets(4));
            getStyleClass().add("toolbar");
        }

        void refreshMacros() {
            String keep = macro.getValue();
            List<String> items = new ArrayList<>();
            items.add(NO_MACRO);
            for (Macro m : engine.sessionRules.macros()) {
                items.add(m.name());
            }
            macro.getItems().setAll(items);
            macro.setValue(keep != null && items.contains(keep) ? keep : NO_MACRO);
        }

        IdentitySpec spec() {
            String m = NO_MACRO.equals(macro.getValue()) || macro.getValue() == null ? "" : macro.getValue();
            return new IdentitySpec(name.getText(), headers.getText(), anonymous.isSelected(), m,
                    expectDenied.isSelected());
        }
    }

    /** One matrix row: an identity and its outcome against each reference column. */
    record MatrixRow(String identity, java.util.Map<String, Cell> byReference) {
    }

    private final Engine engine;
    private final Consumer<List<Issue>> toFindings;
    private final TextField host = new TextField();
    private final TextField port = new TextField("80");
    private final CheckBox tls = new CheckBox("HTTPS");
    private final TextArea baseline = Ui.mono(true);
    private final VBox identityList = new VBox(6);
    private final List<IdentityRow> rows = new ArrayList<>();
    private final CheckBox dryRun = new CheckBox("Dry run (preview, send nothing)");
    private final CheckBox confirm = new CheckBox("I understand this sends state-changing requests");
    private final Button run = new Button("Run matrix");
    private final Button sendFindings = new Button("Send to findings");
    private final Label status = new Label();
    private final TableView<MatrixRow> grid = new TableView<>();
    private final BodyPane reqDetail = new BodyPane(false);
    private final BodyPane resDetail = new BodyPane(false);
    private Charset charset = StandardCharsets.UTF_8;
    private Entry lastBaseline;
    /** The History entry the baseline came from (0 = none), for the scope guard audit. */
    private long sourceEntryId;
    private List<IdentitySpec> lastSpecs = List.of();
    private IdentityMatrix.Result lastResult;

    IdentityMatrixTab(Engine engine, Consumer<List<Issue>> toFindings) {
        super("Identity Matrix");
        this.engine = engine;
        this.toFindings = toFindings;
        setClosable(false);

        host.setPromptText("host");
        host.setPrefColumnCount(18);
        port.setPrefColumnCount(5);
        baseline.setPromptText("Request to replay under every identity");
        rows.add(new IdentityRow("Owner", "", false, false));
        rows.add(new IdentityRow("User B", "", false, true));
        IdentitySpec anon = IdentitySpec.builtInAnonymous();
        rows.add(new IdentityRow(anon.name(), "", true, true));
        identityList.getChildren().addAll(rows);

        Button add = new Button("Add identity");
        add.setOnAction(a -> {
            IdentityRow row = new IdentityRow("", "", false, true);
            rows.add(row);
            identityList.getChildren().add(row);
        });
        Button refresh = new Button("Refresh macros");
        refresh.setOnAction(a -> rows.forEach(IdentityRow::refreshMacros));

        dryRun.setSelected(true);
        confirm.setTooltip(new Tooltip("Required to really send POST/PUT/PATCH/DELETE. Preview with a dry run first."));
        run.getStyleClass().add("button-primary");
        run.setOnAction(a -> runMatrix());
        sendFindings.setDisable(true);
        sendFindings.setOnAction(a -> sendToFindings());
        baseline.textProperty().addListener((o, was, text) -> syncSafetyDefaults());

        FlowPane top = new FlowPane(8, 6, Ui.labeled("Host:", host), Ui.labeled("Port:", port), tls, dryRun, confirm,
                run, sendFindings, status);
        top.setPadding(new Insets(6));
        top.setAlignment(Pos.CENTER_LEFT);
        top.setRowValignment(VPos.CENTER);
        status.setWrapText(true);

        VBox baseBox = new VBox(2, new Label("Request"), baseline);
        VBox.setVgrow(baseline, Priority.ALWAYS);
        baseBox.setPadding(new Insets(4));
        FlowPane idButtons = new FlowPane(8, 6, add, refresh);
        VBox idBox = new VBox(6, new Label("Identities (the first one is the reference)"), identityList, idButtons);
        javafx.scene.control.ScrollPane idScroll = new javafx.scene.control.ScrollPane(idBox);
        idScroll.setFitToWidth(true);
        SplitPane upper = new SplitPane(baseBox, idScroll);
        upper.setDividerPositions(0.45);

        grid.setPlaceholder(Ui.placeholder("Run the matrix to see how each identity fared against each other."));
        grid.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        grid.getSelectionModel().selectedItemProperty().addListener((o, was, row) -> showDetail(row));
        SplitPane detail = new SplitPane(Ui.titled("Sent request", reqDetail), Ui.titled("Received response", resDetail));
        SplitPane lower = new SplitPane(grid, detail);
        lower.setDividerPositions(0.5);
        SplitPane main = new SplitPane(upper, lower);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.45);

        BorderPane root = new BorderPane(main);
        root.setTop(top);
        setContent(root);
    }

    /** Fills the request from a History entry (right-click, or the command palette). */
    void setBaseline(Entry e) {
        sourceEntryId = e.id();
        var view = RawHttp.toView(e.request(), false);
        charset = view.bodyCharset();
        baseline.setText(view.text());
        host.setText(e.host());
        port.setText(Integer.toString(e.port()));
        tls.setSelected(e.tls());
    }

    /** A state-changing request starts in dry-run mode with the confirmation cleared. */
    private void syncSafetyDefaults() {
        String first = baseline.getText().stripLeading();
        String method = first.contains(" ") ? first.substring(0, first.indexOf(' ')) : first;
        if (!method.isEmpty() && IdentityMatrix.isStateChanging(method)) {
            dryRun.setSelected(true);
            confirm.setSelected(false);
        }
    }

    private void runMatrix() {
        int p;
        try {
            p = Integer.parseInt(port.getText().trim());
        } catch (NumberFormatException e) {
            status.setText("Invalid port");
            return;
        }
        String h = host.getText().trim();
        if (h.isEmpty()) {
            status.setText("Host cannot be empty");
            return;
        }
        byte[] wire = RawHttp.fromView(baseline.getText(), charset);
        String[] first = RawHttp.firstLine(wire).split(" ", 3);
        Entry entry = new Entry(0, System.currentTimeMillis(), tls.isSelected(), h, p,
                first.length > 0 ? first[0] : "", first.length > 1 ? first[1] : "", 0, wire, null, 0);
        List<IdentitySpec> specs = new ArrayList<>();
        for (IdentityRow row : rows) {
            IdentitySpec s = row.spec();
            if (!s.name().isEmpty()) {
                specs.add(s);
            }
        }
        IdentityMatrix.Options defaults = IdentityMatrix.Options.defaults();
        IdentityMatrix.Options options = dryRun.isSelected() ? defaults : defaults.withRun(confirm.isSelected());
        run.setDisable(true);
        sendFindings.setDisable(true);
        status.setText(dryRun.isSelected() ? "Preparing preview…" : "Running…");
        new IdentityMatrix(com.harpoon.core.ScopeGuard.tagEntry(sourceEntryId,
                engine.senderFor(com.harpoon.core.ScopeGuard.Source.ACCESS_CHECK)), engine.scope, engine.sessionRules).run(entry, specs, options)
                .whenComplete((result, err) -> Platform.runLater(() -> {
                    run.setDisable(false);
                    if (err != null) {
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        status.setText("Not run");
                        Ui.showAlert(Alert.AlertType.WARNING, cause.getMessage());
                        return;
                    }
                    lastBaseline = entry;
                    lastSpecs = specs;
                    lastResult = result;
                    showResult(result, specs);
                }));
    }

    private void showResult(IdentityMatrix.Result result, List<IdentitySpec> specs) {
        grid.getColumns().clear();
        TableColumn<MatrixRow, String> who = new TableColumn<>("Identity ↓ vs reference →");
        who.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().identity()));
        who.setPrefWidth(190);
        who.setMinWidth(Region.USE_PREF_SIZE);
        grid.getColumns().add(who);
        List<MatrixRow> data = new ArrayList<>();
        for (IdentitySpec s : specs) {
            java.util.Map<String, Cell> map = new java.util.LinkedHashMap<>();
            for (Cell c : result.cells()) {
                if (c.other().equals(s.name())) {
                    map.put(c.reference(), c);
                }
            }
            data.add(new MatrixRow(s.name(), map));
        }
        for (IdentitySpec ref : specs) {
            TableColumn<MatrixRow, String> col = new TableColumn<>(ref.name());
            col.setCellValueFactory(c -> {
                Cell cell = c.getValue().byReference().get(ref.name());
                String text = cell == null ? (c.getValue().identity().equals(ref.name()) ? "—" : "")
                        : cell.outcome().name();
                return new ReadOnlyStringWrapper(text);
            });
            col.setPrefWidth(130);
            col.setMinWidth(Region.USE_PREF_SIZE);
            grid.getColumns().add(col);
        }
        grid.getItems().setAll(data);
        if (!data.isEmpty()) {
            grid.getSelectionModel().selectFirst();
        }
        if (result.dryRun()) {
            status.setText("Preview only: nothing was sent. Select an identity to inspect its request.");
            sendFindings.setDisable(true);
        } else {
            int findings = IdentityMatrix.findingCells(result, specs).size();
            status.setText(result.cells().size() + " comparisons, " + findings + " worth a finding.");
            sendFindings.setDisable(findings == 0);
        }
    }

    private void showDetail(MatrixRow row) {
        if (row == null || lastResult == null) {
            reqDetail.clear();
            resDetail.clear();
            return;
        }
        IdentityMatrix.Exchange ex = lastResult.exchange(row.identity());
        if (ex == null || ex.request() == null) {
            reqDetail.clear();
        } else {
            var v = RawHttp.toView(ex.request(), false);
            reqDetail.showView(v);
        }
        if (ex == null || ex.response() == null) {
            resDetail.showPlain(ex == null ? "" : ex.error() != null ? "(no response: " + ex.error() + ")"
                    : "(dry run: nothing was sent)");
        } else {
            var v = RawHttp.toView(ex.response(), true);
            resDetail.showView(v);
        }
    }

    private void sendToFindings() {
        if (lastResult == null || lastBaseline == null) {
            return;
        }
        List<Issue> issues = new ArrayList<>();
        for (Cell c : IdentityMatrix.findingCells(lastResult, lastSpecs)) {
            issues.add(IdentityMatrix.toIssue(c, lastBaseline));
        }
        if (!issues.isEmpty()) {
            toFindings.accept(issues);
            status.setText("Sent " + issues.size() + " finding(s) to the Issues tab.");
        }
    }
}
