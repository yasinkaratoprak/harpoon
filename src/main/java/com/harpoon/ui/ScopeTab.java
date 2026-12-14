package com.harpoon.ui;

import com.harpoon.core.Scope;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.Tab;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.net.URI;

/** Hedef kapsamını (in-scope host kuralları) yönetir. */
final class ScopeTab extends Tab {

    private final Scope scope;
    private final ObservableList<String> items = FXCollections.observableArrayList();
    private final ListView<String> list = new ListView<>(items);
    private final TextField testField = new TextField();
    private final Label testResult = new Label();

    ScopeTab(Scope scope) {
        super("Scope");
        this.scope = scope;
        setClosable(false);
        items.setAll(scope.rules());
        list.setPlaceholder(Ui.placeholder("No scope rules defined yet. Add a domain or IP above (e.g. example.com)."));

        TextField field = new TextField();
        field.setPromptText("e.g. example.com  (also covers subdomains)  ·  .example.com subdomains only");
        field.setPrefColumnCount(36);
        HBox.setHgrow(field, Priority.ALWAYS);
        field.textProperty().addListener((o, old, text) -> {
            boolean invalid = text != null && !text.isBlank() && !Scope.isValidRule(text);
            field.getStyleClass().remove("field-invalid");
            if (invalid) {
                field.getStyleClass().add("field-invalid");
            }
            field.setTooltip(invalid ? new javafx.scene.control.Tooltip(
                    "Invalid rule. Use a domain (example.com, .example.com, *.example.com), an IPv4 or IPv6 address, or a CIDR (10.0.0.0/24, 2001:db8::/32).") : null);
        });
        Button add = new Button("Add");
        add.getStyleClass().add("button-primary");
        add.setOnAction(a -> addRule(field));
        field.setOnAction(a -> addRule(field));
        Button remove = new Button("Remove selected");
        remove.getStyleClass().add("button-danger");
        remove.setOnAction(a -> {
            String sel = list.getSelectionModel().getSelectedItem();
            if (sel != null) {
                scope.remove(sel);
                items.setAll(scope.rules());
                evaluateTestHost();
            }
        });

        HBox addBar = new HBox(8, field, add, remove);
        addBar.setPadding(new Insets(8, 8, 4, 8));
        addBar.setAlignment(Pos.CENTER_LEFT);

        testField.setPromptText("Test a URL or host, e.g. api.example.com");
        testField.setPrefColumnCount(30);
        testField.textProperty().addListener((obs, old, v) -> evaluateTestHost());
        HBox testBar = new HBox(8, new Label("Rule tester:"), testField, testResult);
        testBar.setPadding(new Insets(0, 8, 4, 8));
        testBar.setAlignment(Pos.CENTER_LEFT);

        Label hint = Ui.hint("While the scope is empty, the 'In-scope only' filter in History hides everything. "
                + "You can also add a host by right-clicking a row in the History table and choosing 'Add to scope (host)'.");
        hint.setPadding(new Insets(0, 8, 4, 8));
        VBox top = new VBox(4, addBar, testBar, hint);

        BorderPane root = new BorderPane(list);
        root.setTop(top);
        BorderPane.setMargin(list, new Insets(0, 8, 8, 8));
        setContent(root);
    }

    /** Dışarıdan (ör. Geçmiş sağ tık) kapsama host eklenince listeyi tazeler. */
    void refresh() {
        items.setAll(scope.rules());
        evaluateTestHost();
    }

    private void addRule(TextField field) {
        String text = field.getText().strip();
        if (!text.isEmpty() && Scope.isValidRule(text)) {
            scope.add(text);
            items.setAll(scope.rules());
            field.clear();
            evaluateTestHost();
        }
    }

    private void evaluateTestHost() {
        String raw = testField.getText();
        testResult.getStyleClass().removeAll("status-ok", "status-warn", "status-err");
        if (raw == null || raw.isBlank()) {
            testResult.setText("");
            return;
        }
        String host = extractHost(raw.strip());
        if (host.isEmpty()) {
            testResult.setText("Invalid host/URL");
            testResult.getStyleClass().add("status-warn");
            return;
        }
        boolean matched = scope.contains(host);
        if (matched) {
            testResult.setText("✓ IN SCOPE (" + host + ")");
            testResult.getStyleClass().add("status-ok");
        } else {
            testResult.setText("✗ OUT OF SCOPE (" + host + ")");
            testResult.getStyleClass().add("status-err");
        }
    }

    private static String extractHost(String input) {
        if (input.contains("://")) {
            try {
                URI uri = URI.create(input);
                if (uri.getHost() != null) {
                    return uri.getHost();
                }
            } catch (IllegalArgumentException ignored) {
            }
        }
        String s = input;
        int schemeIdx = s.indexOf("://");
        if (schemeIdx >= 0) {
            s = s.substring(schemeIdx + 3);
        }
        int slashIdx = s.indexOf('/');
        if (slashIdx >= 0) {
            s = s.substring(0, slashIdx);
        }
        int colonIdx = s.indexOf(':');
        if (colonIdx >= 0) {
            s = s.substring(0, colonIdx);
        }
        return s.strip();
    }
}
