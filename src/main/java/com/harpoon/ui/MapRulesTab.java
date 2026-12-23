package com.harpoon.ui;

import com.harpoon.core.MapRules;
import com.harpoon.core.MapRules.Kind;
import com.harpoon.core.MapRules.Rule;
import com.harpoon.core.RawHttp;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.CheckBoxTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Config → Local/Mock: ordered Map Local, Map Remote and mock response rules for proxied requests (first enabled
 * match wins). Laid out like Rewrite Rules: the rule table, then an editor for the selected or new rule.
 */
final class MapRulesTab extends Tab {

    private final MapRules rules;
    private final ObservableList<Rule> items = FXCollections.observableArrayList();
    private final TableView<Rule> table = new TableView<>(items);
    private final ComboBox<Kind> kind = new ComboBox<>(FXCollections.observableArrayList(Kind.values()));
    private final CheckBox enabled = new CheckBox("Enabled");
    private final TextField name = new TextField(), host = new TextField(), path = new TextField(), method = new TextField();
    private final TextField status = new TextField("200"), contentType = new TextField(), file = new TextField();
    private final ComboBox<String> scheme = new ComboBox<>(FXCollections.observableArrayList("https", "http"));
    private final TextField targetHost = new TextField(), targetPort = new TextField(), pathFrom = new TextField(), pathTo = new TextField();
    private final CheckBox preserveHost = new CheckBox("Keep original Host header");
    private final TextArea headers = new TextArea(), body = new TextArea();
    private final BodyPane preview = new BodyPane(false);
    private final Label message = new Label();
    private final FlowPane localRow, remoteRow;
    private final VBox mockBox;

    /** True while a click on a rule's Enabled box replaces its row. */
    private boolean toggling;

    MapRulesTab(MapRules rules) {
        super("Local/Mock");
        setClosable(false);
        this.rules = rules;

        TableColumn<Rule, Boolean> enabledCol = new TableColumn<>("Enabled");
        enabledCol.setPrefWidth(72);
        enabledCol.setCellValueFactory(cd -> {
            Rule r = cd.getValue();
            SimpleBooleanProperty p = new SimpleBooleanProperty(r.enabled());
            p.addListener((o, old, v) -> replace(r, with(r, v)));
            return p;
        });
        enabledCol.setCellFactory(CheckBoxTableCell.forTableColumn(enabledCol));
        table.getColumns().add(enabledCol);
        table.getColumns().add(column("Kind", 110, r -> r.kind().label));
        table.getColumns().add(column("Name", 140, Rule::name));
        table.getColumns().add(column("Match → action", 420, r -> (r.method().isEmpty() ? "" : r.method() + " ") + r.describe()));
        table.setPlaceholder(Ui.placeholder("No Local/Mock rules yet. Proxied requests reach their real targets."));
        table.getSelectionModel().selectedItemProperty().addListener((o, a, r) -> {
            if (!toggling) {
                load(r);
            } else if (r != null) {     // only the box changed: keep what is typed in the form
                enabled.setSelected(r.enabled());
            }
        });

        kind.setValue(Kind.MOCK_RESPONSE);
        kind.valueProperty().addListener((o, a, k) -> showKind());
        enabled.setSelected(true);
        name.setPromptText("name");
        host.setPromptText("host glob, e.g. api.example.com or *.example.com");
        host.setPrefColumnCount(18);
        path.setPromptText("path glob, e.g. /api/* (blank = any)");
        method.setPromptText("method (any)");
        method.setPrefColumnCount(6);
        status.setPrefColumnCount(4);
        contentType.setPromptText("Content-Type (guessed from the file)");
        file.setPromptText("file to serve");
        file.setEditable(false);
        file.setPrefColumnCount(22);
        Button pick = new Button("Choose file…");
        pick.setOnAction(e -> {
            FileChooser chooser = new FileChooser();
            chooser.setTitle("File to serve for matching requests");
            File f = chooser.showOpenDialog(getTabPane() == null || getTabPane().getScene() == null ? null : getTabPane().getScene().getWindow());
            if (f != null) file.setText(f.getAbsolutePath());
        });
        scheme.setValue("https");
        targetHost.setPromptText("target host");
        targetPort.setPromptText("port (default)");
        targetPort.setPrefColumnCount(6);
        pathFrom.setPromptText("path prefix, e.g. /api");
        pathTo.setPromptText("becomes, e.g. /v2");
        headers.setPromptText("Response headers, one \"Name: value\" per line");
        headers.setPrefRowCount(3);
        body.setPromptText("Response body");
        body.setPrefRowCount(4);

        Button add = new Button("Add / update"), remove = new Button("Remove"), up = new Button("Up"), down = new Button("Down"),
                fresh = new Button("New"), show = new Button("Preview response");
        add.setOnAction(e -> save());
        remove.setOnAction(e -> {
            Rule sel = table.getSelectionModel().getSelectedItem();
            if (sel == null) return;
            List<Rule> list = new ArrayList<>(rules.rules());
            list.remove(sel);
            commit(list, null);
        });
        up.setOnAction(e -> move(-1));
        down.setOnAction(e -> move(1));
        fresh.setOnAction(e -> { table.getSelectionModel().clearSelection(); load(null); });
        show.setOnAction(e -> previewMock());
        for (Region r : new Region[] {add, remove, up, down, fresh, show, pick, enabled, preserveHost, kind, scheme}) r.setMinWidth(Region.USE_PREF_SIZE);

        FlowPane matchRow = new FlowPane(8, 6, enabled, kind, name, host, path, method);
        localRow = new FlowPane(8, 6, Ui.labeled("Status:", status), contentType, file, pick);
        remoteRow = new FlowPane(8, 6, scheme, targetHost, targetPort, pathFrom, pathTo, preserveHost);
        mockBox = new VBox(6, headers, body, show);
        FlowPane actions = new FlowPane(8, 6, add, remove, up, down, fresh);
        message.setWrapText(true);
        Label hint = Ui.hint("Rules run after Intercept and before any connection: Map Local and mock responses never "
                + "contact the network, Map Remote sends the request to another target (checked by the scope guard) "
                + "while History keeps the browser's URL. Answers a rule produced or rerouted carry an "
                + MapRules.RULE_HEADER + " header. The first enabled matching rule wins.");
        VBox editor = new VBox(6, matchRow, localRow, remoteRow, mockBox, actions, hint, message);
        editor.setPadding(new Insets(8));
        BorderPane center = new BorderPane(table);
        center.setBottom(Ui.titled("Mock response preview (nothing is sent)", preview));
        BorderPane root = new BorderPane(center);
        root.setTop(editor);
        BorderPane.setMargin(table, new Insets(0, 8, 8, 8));
        setContent(root);
        reload();
        showKind();
    }

    private void showKind() {
        Kind k = kind.getValue();
        boolean local = k == Kind.MAP_LOCAL, remote = k == Kind.MAP_REMOTE, mock = k == Kind.MOCK_RESPONSE;
        localRow.setVisible(local || mock); localRow.setManaged(local || mock);
        for (var n : List.of(file, contentType)) { n.setVisible(local); n.setManaged(local); }
        localRow.getChildren().getLast().setVisible(local);
        localRow.getChildren().getLast().setManaged(local);
        remoteRow.setVisible(remote); remoteRow.setManaged(remote);
        mockBox.setVisible(mock); mockBox.setManaged(mock);
    }

    private void reload() {
        items.setAll(rules.rules());
    }

    private void load(Rule r) {
        if (r == null) {
            for (TextField f : List.of(name, host, path, method, contentType, file, targetHost, targetPort, pathFrom, pathTo)) f.clear();
            status.setText("200");
            headers.clear(); body.clear();
            enabled.setSelected(true); preserveHost.setSelected(false);
            return;
        }
        kind.setValue(r.kind());
        enabled.setSelected(r.enabled());
        name.setText(r.name()); host.setText(r.hostPattern()); path.setText(r.pathPattern()); method.setText(r.method());
        status.setText(Integer.toString(r.status())); contentType.setText(r.contentType()); file.setText(r.file());
        scheme.setValue(r.targetScheme()); targetHost.setText(r.targetHost());
        targetPort.setText(r.targetPort() > 0 ? Integer.toString(r.targetPort()) : "");
        pathFrom.setText(r.pathFrom()); pathTo.setText(r.pathTo()); preserveHost.setSelected(r.preserveHost());
        headers.setText(r.headers()); body.setText(r.body());
    }

    Rule formRule() {
        int code;
        int port;
        try {
            code = Integer.parseInt(status.getText().strip());
            port = targetPort.getText().isBlank() ? 0 : Integer.parseInt(targetPort.getText().strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Status and port are numbers");
        }
        return new Rule(enabled.isSelected(), kind.getValue(), name.getText(), host.getText(), path.getText(), method.getText(),
                code, contentType.getText(), file.getText(), scheme.getValue(), targetHost.getText(), port,
                pathFrom.getText(), pathTo.getText(), preserveHost.isSelected(), headers.getText(), body.getText());
    }

    void save() {
        try {
            Rule r = formRule();
            List<Rule> list = new ArrayList<>(rules.rules());
            Rule sel = table.getSelectionModel().getSelectedItem();
            int at = sel == null ? -1 : list.indexOf(sel);
            if (at >= 0) list.set(at, r); else list.add(r);
            commit(list, r);
            message.setText("Saved: " + r.kind().label + " " + r.describe());
        } catch (IllegalArgumentException ex) {
            message.setText(ex.getMessage());
        }
    }

    private void move(int delta) {
        Rule sel = table.getSelectionModel().getSelectedItem();
        if (sel == null) return;
        List<Rule> list = new ArrayList<>(rules.rules());
        int i = list.indexOf(sel), j = i + delta;
        if (i < 0 || j < 0 || j >= list.size()) return;
        list.set(i, list.get(j));
        list.set(j, sel);
        commit(list, sel);
    }

    private void replace(Rule old, Rule now) {
        List<Rule> list = new ArrayList<>(rules.rules());
        int i = list.indexOf(old);
        if (i < 0) return;
        list.set(i, now);
        rules.setRules(list);
        // The row has to become the new rule as well: the next click, Remove, Up and Down look the row's rule up.
        toggling = true;
        try {
            Ui.replaceRow(table, items, items.indexOf(old), now);
        } finally {
            toggling = false;
        }
    }

    private void commit(List<Rule> list, Rule select) {
        rules.setRules(list);
        reload();
        if (select != null) table.getSelectionModel().select(select);
    }

    void previewMock() {
        try {
            Rule r = formRule();
            if (r.kind() != Kind.MOCK_RESPONSE) { message.setText("Preview shows mock responses."); return; }
            var view = RawHttp.toView(MapRules.mock(r), true);
            preview.showView(view);
        } catch (IllegalArgumentException ex) {
            message.setText(ex.getMessage());
        }
    }

    private static Rule with(Rule r, boolean on) {
        return new Rule(on, r.kind(), r.name(), r.hostPattern(), r.pathPattern(), r.method(), r.status(), r.contentType(), r.file(),
                r.targetScheme(), r.targetHost(), r.targetPort(), r.pathFrom(), r.pathTo(), r.preserveHost(), r.headers(), r.body());
    }

    private static TableColumn<Rule, String> column(String title, double width, Function<Rule, String> f) {
        TableColumn<Rule, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
