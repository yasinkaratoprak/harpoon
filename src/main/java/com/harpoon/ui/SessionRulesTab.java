package com.harpoon.ui;

import com.harpoon.core.Macro;
import com.harpoon.core.OAuth2TokenAcquirer;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRules;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.cell.CheckBoxTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Oturum yönetimi arayüzü: üstte iki iç sekme — "Macro'lar" (sıralı istek dizilerini düzenle/test et)
 * ve "Kurallar" (hangi yanıtın hangi macro'yu tetikleyip çıkan değeri nereye enjekte edeceği).
 * Oturum kuralları ve makro ekranı.
 */
final class SessionRulesTab extends Tab {

    private final SessionRules rules;
    private final java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup;
    /** Macro "Test" sends; the app passes a sender tagged {@code MACRO} for the scope guard. */
    private final com.harpoon.core.RequestSender upstream;

    // Macro bölümü
    private final ObservableList<Macro> macroItems = FXCollections.observableArrayList();
    private final ListView<Macro> macroList = new ListView<>(macroItems);
    private final VBox stepsBox = new VBox(8);
    private final List<StepRow> stepRows = new ArrayList<>();
    private Macro editing;
    private final TextField testHost = new TextField();
    private final TextField testPort = new TextField();
    private final CheckBox testTls = new CheckBox("HTTPS");
    private final Button testButton = new Button("Test macro");
    private final Label testResult = new Label();

    // Kural bölümü
    private final ObservableList<SessionRule> ruleItems = FXCollections.observableArrayList();
    private final TableView<SessionRule> ruleTable = new TableView<>(ruleItems);
    private final ObservableList<String> macroNameItems = FXCollections.observableArrayList();
    private final ListView<String> ruleMacroPicker = new ListView<>(macroNameItems);

    SessionRulesTab(SessionRules rules, com.harpoon.core.RequestSender upstream) {
        this(rules, upstream, () -> java.util.concurrent.CompletableFuture.completedFuture(null));
    }
    SessionRulesTab(SessionRules rules, com.harpoon.core.RequestSender upstream,
                    java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup) {
        super("Session Handling");
        this.backup = backup;
        this.rules = rules;
        this.upstream = upstream;
        setClosable(false);

        TabPane inner = new TabPane();
        Tab macrosTab = new Tab("Macros", buildMacrosSection());
        macrosTab.setClosable(false);
        Tab rulesTab = new Tab("Rules", buildRulesSection());
        rulesTab.setClosable(false);
        Tab oauthTab = new Tab("OAuth2 tokens", buildOAuth2Section());
        oauthTab.setClosable(false);
        inner.getTabs().addAll(macrosTab, rulesTab, oauthTab);
        setContent(inner);

        reloadMacros();
        reloadRules();
    }

    // ---- Macro bölümü ----

    private Node buildMacrosSection() {
        macroList.setPlaceholder(Ui.placeholder("No macros yet. Click Add new macro."));
        macroList.setCellFactory(lv -> macroCell());
        macroList.getSelectionModel().selectedItemProperty().addListener((o, old, m) -> showMacro(m));

        Button add = new Button("Add new macro");
        add.setOnAction(a -> {
            TextInputDialog d = Ui.styleDialog(new TextInputDialog());
            d.setTitle("New macro");
            d.setHeaderText(null);
            d.setContentText("Macro name:");
            d.showAndWait().ifPresent(ad -> {
                String n = ad.strip();
                if (!n.isEmpty()) {
                    if (rules.findMacro(n).isPresent()) {
                        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                                "A macro named \"" + n + "\" already exists. Overwrite it?",
                                ButtonType.OK, ButtonType.CANCEL);
                        confirm.setTitle("Duplicate macro name");
                        confirm.setHeaderText(null);
                        if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                            return;
                        }
                    }
                    Runnable save = () -> {
                        rules.add(new Macro(n, List.of())); reloadMacros();
                        macroList.getSelectionModel().select(findByName(n));
                    };
                    if (rules.findMacro(n).isPresent()) BackupActions.run(getContent(), backup, save);
                    else save.run();
                }
            });
        });
        Button del = new Button("Delete macro");
        del.setOnAction(a -> {
            Macro m = macroList.getSelectionModel().getSelectedItem();
            if (m != null) {
                long refCount = rules.rules().stream()
                        .filter(r -> m.name().equals(r.macroName()))
                        .count();
                if (refCount > 0) {
                    Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                            "Macro \"" + m.name() + "\" is referenced by " + refCount
                                    + " session rule(s). Delete it anyway?",
                            ButtonType.OK, ButtonType.CANCEL);
                    confirm.setTitle("Macro in use");
                    confirm.setHeaderText(null);
                    if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                        return;
                    }
                }
                BackupActions.run(getContent(), backup, () -> {
                    rules.remove(m); reloadMacros(); showMacro(null);
                });
            }
        });
        HBox leftBar = new HBox(8, add, del);
        VBox left = new VBox(4, new Label("Macros"), macroList, leftBar);
        VBox.setVgrow(macroList, Priority.ALWAYS);
        left.setPadding(new Insets(8));

        Button addStep = new Button("Add step");
        addStep.setOnAction(a -> {
            if (editing != null) {
                addStepRow(new Macro.Step("", null, ""));
            }
        });
        Button save = new Button("Save");
        save.setOnAction(a -> saveSteps());
        HBox stepBar = new HBox(8, addStep, save);

        testHost.setPromptText("host");
        testHost.setPrefColumnCount(18);
        testPort.setPromptText("port");
        testPort.setPrefColumnCount(5);
        testButton.setOnAction(a -> testMacro());
        HBox testBar = new HBox(8, new Label("Host:"), testHost, new Label("Port:"), testPort, testTls, testButton);
        testBar.setAlignment(Pos.CENTER_LEFT);
        testResult.setWrapText(true);
        testResult.getStyleClass().add("mono-label");

        Label hint = Ui.hint("Steps are sent in order. If a step's «Extraction regex» is filled in, capture "
                + "group 1 is extracted from the response and stored under «Variable name»; it can then be used "
                + "in later steps' templates as {{variableName}}. Click «Save» after editing. Test runs the "
                + "selected (saved) macro.");

        VBox rightInner = new VBox(10, hint, stepsBox, stepBar, new Separator(), testBar, testResult);
        rightInner.setPadding(new Insets(8));
        ScrollPane right = new ScrollPane(rightInner);
        right.setFitToWidth(true);

        SplitPane sp = new SplitPane(left, right);
        sp.setDividerPositions(0.28);
        return sp;
    }

    /** ListView seçimi değişince sağdaki adım editörlerini yeniden kurar. */
    private void showMacro(Macro m) {
        editing = m;
        stepRows.clear();
        stepsBox.getChildren().clear();
        testResult.setText("");
        if (m == null) {
            return;
        }
        for (Macro.Step s : m.steps()) {
            addStepRow(s);
        }
    }

    private void addStepRow(Macro.Step s) {
        StepRow row = new StepRow();
        row.template.setText(s.requestTemplate() == null ? "" : s.requestTemplate());
        row.template.setPrefRowCount(6);
        row.regex.setText(s.extractRegexOrNull() == null ? "" : s.extractRegexOrNull());
        row.regex.setPromptText("Extraction regex (optional), e.g. \"token\":\"([^\"]+)\"");
        row.var.setText(s.variableName() == null ? "" : s.variableName());
        row.var.setPromptText("Variable name, e.g. token");

        Button rm = new Button("Delete step");
        rm.setOnAction(a -> {
            stepRows.remove(row);
            rebuildStepsBox();
        });
        HBox head = new HBox(8, row.title, rm);
        head.setAlignment(Pos.CENTER_LEFT);
        row.node = new VBox(4, head,
                new Label("Request template (raw HTTP):"), row.template,
                new Label("Extraction regex:"), row.regex,
                new Label("Variable name:"), row.var);
        row.node.setPadding(new Insets(6));
        row.node.getStyleClass().add("step-box");

        stepRows.add(row);
        rebuildStepsBox();
    }

    private void rebuildStepsBox() {
        stepsBox.getChildren().clear();
        for (int i = 0; i < stepRows.size(); i++) {
            StepRow r = stepRows.get(i);
            r.title.setText("Step " + (i + 1));
            stepsBox.getChildren().add(r.node);
        }
    }

    private void saveSteps() {
        if (editing == null) {
            return;
        }
        List<Macro.Step> steps = new ArrayList<>();
        for (StepRow r : stepRows) {
            String rx = r.regex.getText();
            steps.add(new Macro.Step(
                    r.template.getText(),
                    rx == null || rx.isEmpty() ? null : rx,
                    r.var.getText() == null ? "" : r.var.getText().strip()));
        }
        String name = editing.name();
        // onChange tetiklensin diye eskisini çıkarıp yenisini ekle (basit yaklaşım).
        rules.remove(editing);
        rules.add(new Macro(name, steps));
        reloadMacros();
        macroList.getSelectionModel().select(findByName(name));
        testResult.setText("Saved.");
    }

    private void testMacro() {
        Macro m = macroList.getSelectionModel().getSelectedItem();
        if (m == null) {
            testResult.setText("Select a macro first.");
            return;
        }
        String host = testHost.getText().strip();
        if (host.isEmpty()) {
            testResult.setText("Host cannot be empty.");
            return;
        }
        int port;
        try {
            port = Ui.port(testPort.getText());
        } catch (NumberFormatException e) {
            testResult.setText("Invalid port.");
            return;
        }
        boolean tls = testTls.isSelected();
        testButton.setDisable(true);
        testResult.setText("Running…");
        // Macro bloklayıcı çalışır; arayüz iş parçacığını kilitlememek için arka planda koştur.
        Thread t = new Thread(() -> {
            try {
                Map<String, String> vars = m.run(upstream, host, port, tls);
                StringBuilder sb = new StringBuilder();
                if (vars.isEmpty()) {
                    sb.append("(no variables extracted)");
                } else {
                    vars.forEach((k, v) -> sb.append(k).append(" = ").append(v).append('\n'));
                }
                Platform.runLater(() -> {
                    testResult.setText(sb.toString());
                    testButton.setDisable(false);
                });
            } catch (Exception ex) {
                Platform.runLater(() -> {
                    testResult.setText("Error: " + Ui.message(ex));
                    testButton.setDisable(false);
                });
            }
        }, "harpoon-macro-test");
        t.setDaemon(true);
        t.start();
    }

    private Macro findByName(String name) {
        for (Macro m : macroItems) {
            if (m.name().equals(name)) {
                return m;
            }
        }
        return null;
    }

    // ---- Kural bölümü ----

    private Node buildRulesSection() {
        TableColumn<SessionRule, Boolean> enabledCol = new TableColumn<>("Enabled");
        enabledCol.setPrefWidth(72);
        enabledCol.setCellValueFactory(cd -> {
            SessionRule r = cd.getValue();
            SimpleBooleanProperty p = new SimpleBooleanProperty(r.isEnabled());
            p.addListener((o, old, v) -> r.setEnabled(v));
            return p;
        });
        enabledCol.setCellFactory(CheckBoxTableCell.forTableColumn(enabledCol));
        ruleTable.getColumns().add(enabledCol);
        ruleTable.getColumns().add(column("Host pattern", 150, SessionRule::hostPattern));
        ruleTable.getColumns().add(column("Trigger", 180, SessionRulesTab::triggerLabel));
        ruleTable.getColumns().add(column("Macro", 120, SessionRule::macroName));
        ruleTable.getColumns().add(column("Injection", 200, SessionRulesTab::injectLabel));
        ruleTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        ruleTable.setTableMenuButtonVisible(true);
        ruleTable.setPlaceholder(Ui.placeholder("No session handling rules defined yet. Fill in the form below and click Add new rule."));

        CheckBox enabled = new CheckBox("Enabled");
        enabled.setSelected(true);
        ComboBox<SessionRule.TriggerType> trigger =
                new ComboBox<>(FXCollections.observableArrayList(SessionRule.TriggerType.values()));
        trigger.setButtonCell(triggerCell());
        trigger.setCellFactory(cb -> triggerCell());
        trigger.getSelectionModel().select(SessionRule.TriggerType.STATUS_CODE);
        TextField triggerParam = new TextField();
        triggerParam.setPromptText("e.g. 401  or  session expired");
        TextField host = new TextField();
        host.setPromptText("e.g. example.com  or  .example.com (subdomains)");
        ComboBox<SessionRule.InjectTarget> inject =
                new ComboBox<>(FXCollections.observableArrayList(SessionRule.InjectTarget.values()));
        inject.setButtonCell(injectCell());
        inject.setCellFactory(cb -> injectCell());
        inject.getSelectionModel().select(SessionRule.InjectTarget.HEADER);
        TextField injectName = new TextField();
        injectName.setPromptText("e.g. Authorization  or  session");
        TextField varName = new TextField();
        varName.setPromptText("macro variable, e.g. token");
        ruleMacroPicker.setPlaceholder(Ui.placeholder("No macros yet. Create one in the Macros tab first."));
        ruleMacroPicker.setPrefHeight(90);
        ruleMacroPicker.setCellFactory(lv -> new ListCell<>() {
            @Override
            protected void updateItem(String name, boolean empty) {
                super.updateItem(name, empty);
                setText(empty || name == null ? null
                        : rules.findMacro(name).isEmpty() && rules.findOAuth2(name).isPresent() ? name + "  (OAuth2 token)" : name);
            }
        });

        Button add = new Button("Add new rule");
        add.setOnAction(a -> {
            String macroName = ruleMacroPicker.getSelectionModel().getSelectedItem();
            if (macroName == null || host.getText().strip().isEmpty()) {
                return;
            }
            rules.add(new SessionRule(enabled.isSelected(), trigger.getValue(), triggerParam.getText(),
                    host.getText().strip(), macroName, varName.getText().strip(),
                    inject.getValue(), injectName.getText().strip()));
            reloadRules();
            host.clear();
            triggerParam.clear();
            injectName.clear();
            varName.clear();
        });
        Button remove = new Button("Remove selected rule");
        remove.setOnAction(a -> {
            SessionRule sel = ruleTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                rules.remove(sel);
                reloadRules();
            }
        });

        GridPane form = new GridPane();
        form.setHgap(8);
        form.setVgap(6);
        // Etiket ve seçici sütunları içeriğine göre; alan sütunu kalan genişliği alır (alanlar dar kalmasın).
        ColumnConstraints labelColumn = new ColumnConstraints();
        labelColumn.setMinWidth(Region.USE_PREF_SIZE);
        ColumnConstraints selectorColumn = new ColumnConstraints();
        selectorColumn.setMinWidth(Region.USE_PREF_SIZE);
        ColumnConstraints fieldColumn = new ColumnConstraints();
        fieldColumn.setHgrow(Priority.ALWAYS);
        form.getColumnConstraints().addAll(labelColumn, selectorColumn, fieldColumn);
        form.setMaxWidth(760);
        form.add(enabled, 0, 0);
        form.add(new Label("Trigger:"), 0, 1);
        form.add(trigger, 1, 1);
        form.add(triggerParam, 2, 1);
        form.add(new Label("Host pattern:"), 0, 2);
        form.add(host, 1, 2, 2, 1);
        form.add(new Label("Injection:"), 0, 3);
        form.add(inject, 1, 3);
        form.add(injectName, 2, 3);
        form.add(new Label("Variable:"), 0, 4);
        form.add(varName, 1, 4, 2, 1);
        form.add(new Label("Select macro:"), 0, 5);
        form.add(ruleMacroPicker, 1, 5, 2, 1);
        form.add(new HBox(8, add, remove), 1, 6, 2, 1);

        Label hint = Ui.hint("If the response's host matches the pattern and the trigger condition is met, the "
                + "selected macro (or OAuth2 token profile) runs; the resulting variable is injected into the relevant request and the "
                + "request is sent once more. Host pattern: 'example.com' matches only that exact host and "
                + "'.example.com' matches its subdomains only — unlike Scope, a bare domain does not cover subdomains.");

        VBox formBox = new VBox(8, hint, form);
        formBox.setPadding(new Insets(8));

        BorderPane root = new BorderPane(ruleTable);
        root.setBottom(formBox);
        BorderPane.setMargin(ruleTable, new Insets(8));
        return root;
    }

    // ---- ortak yardımcılar ----

    private void reloadMacros() {
        macroItems.setAll(rules.macros());
        List<String> names = new ArrayList<>();
        for (Macro m : rules.macros()) {
            names.add(m.name());
        }
        // Kurallar OAuth2 token profillerini de macro gibi adıyla seçer.
        for (OAuth2TokenAcquirer a : rules.oauth2()) {
            if (!names.contains(a.name())) {
                names.add(a.name());
            }
        }
        macroNameItems.setAll(names);
    }

    // ---- OAuth2 token profilleri ----

    private final ObservableList<OAuth2TokenAcquirer> oauthItems = FXCollections.observableArrayList();
    private final ListView<OAuth2TokenAcquirer> oauthList = new ListView<>(oauthItems);

    private Node buildOAuth2Section() {
        TextField name = new TextField();
        name.setPromptText("e.g. api-token");
        TextField url = new TextField();
        url.setPromptText("https://auth.example.com/oauth/token");
        ComboBox<OAuth2TokenAcquirer.Grant> grant = new ComboBox<>(FXCollections.observableArrayList(OAuth2TokenAcquirer.Grant.values()));
        grant.getSelectionModel().select(OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS);
        TextField clientId = new TextField();
        PasswordField clientSecret = new PasswordField();
        clientSecret.setPromptText("leave empty to keep the stored secret");
        TextField scope = new TextField();
        scope.setPromptText("optional, space-separated");
        PasswordField refresh = new PasswordField();
        refresh.setPromptText("refresh_token grant: paste one (kept owner-only)");
        ComboBox<OAuth2TokenAcquirer.ClientAuth> auth = new ComboBox<>(FXCollections.observableArrayList(OAuth2TokenAcquirer.ClientAuth.values()));
        auth.getSelectionModel().select(OAuth2TokenAcquirer.ClientAuth.BASIC);
        TextField variable = new TextField("token");
        CheckBox bearer = new CheckBox("Value is \"Bearer <token>\" (for an Authorization header)");
        bearer.setSelected(true);
        Label status = new Label();
        status.setWrapText(true);

        oauthList.setPlaceholder(Ui.placeholder("No profiles yet. Fill in the form and click Save profile."));
        oauthList.setCellFactory(lv -> new ListCell<>() {
            @Override
            protected void updateItem(OAuth2TokenAcquirer a, boolean empty) {
                super.updateItem(a, empty);
                setText(empty || a == null ? null : a.name() + "  —  " + a.config().grant() + "  " + a.config().tokenUrl());
            }
        });
        oauthList.getSelectionModel().selectedItemProperty().addListener((o, was, a) -> {
            if (a == null) {
                return;
            }
            OAuth2TokenAcquirer.Config c = a.config();
            name.setText(c.name());
            url.setText(c.tokenUrl());
            grant.setValue(c.grant());
            clientId.setText(c.clientId());
            clientSecret.clear();
            scope.setText(c.scope());
            refresh.clear();
            auth.setValue(c.clientAuth());
            variable.setText(c.variable());
            bearer.setSelected(c.bearerPrefix());
            status.setText((a.hasClientSecret() ? "Client secret stored. " : "") + (a.refreshToken() != null ? "Refresh token stored." : ""));
        });

        Button save = new Button("Save profile");
        save.getStyleClass().add("button-primary");
        save.setOnAction(e -> {
            try {
                OAuth2TokenAcquirer.Config c = new OAuth2TokenAcquirer.Config(name.getText(), url.getText(), grant.getValue(),
                        clientId.getText(), scope.getText(), auth.getValue(), variable.getText(), bearer.isSelected());
                OAuth2TokenAcquirer old = rules.findOAuth2(c.name()).orElse(null);
                String secret = clientSecret.getText().isEmpty() && old != null ? old.clientSecret() : clientSecret.getText();
                String rt = refresh.getText().isEmpty() && old != null ? old.refreshToken() : refresh.getText();
                rules.add(new OAuth2TokenAcquirer(c, secret, rt));
                reloadOAuth2();
                reloadMacros();
                clientSecret.clear();
                refresh.clear();
                status.setText("Saved. Pick \"" + c.name() + "\" as the macro of a session rule to use it.");
            } catch (IllegalArgumentException ex) {
                status.setText(ex.getMessage());
            }
        });
        Button delete = new Button("Delete profile");
        delete.setOnAction(e -> {
            OAuth2TokenAcquirer a = oauthList.getSelectionModel().getSelectedItem();
            if (a != null) {
                rules.remove(a);
                reloadOAuth2();
                reloadMacros();
            }
        });
        Button test = new Button("Get token now");
        test.setOnAction(e -> {
            OAuth2TokenAcquirer a = oauthList.getSelectionModel().getSelectedItem();
            if (a == null) {
                status.setText("Select a saved profile first.");
                return;
            }
            test.setDisable(true);
            status.setText("Requesting a token…");
            Thread t = new Thread(() -> {
                String msg;
                try {
                    a.invalidate();
                    OAuth2TokenAcquirer.Token tok = a.acquire(upstream);
                    msg = "Got a token: " + tok;
                } catch (RuntimeException ex) {
                    msg = Ui.message(ex);
                }
                String m = msg;
                Platform.runLater(() -> {
                    test.setDisable(false);
                    status.setText(m);
                });
            }, "harpoon-oauth2-test");
            t.setDaemon(true);
            t.start();
        });

        GridPane form = new GridPane();
        form.setHgap(8);
        form.setVgap(6);
        ColumnConstraints labelColumn = new ColumnConstraints();
        labelColumn.setMinWidth(Region.USE_PREF_SIZE);
        ColumnConstraints fieldColumn = new ColumnConstraints();
        fieldColumn.setHgrow(Priority.ALWAYS);
        form.getColumnConstraints().addAll(labelColumn, fieldColumn);
        form.setMaxWidth(760);
        int r = 0;
        form.addRow(r++, new Label("Name:"), name);
        form.addRow(r++, new Label("Token URL:"), url);
        form.addRow(r++, new Label("Grant:"), grant);
        form.addRow(r++, new Label("Client ID:"), clientId);
        form.addRow(r++, new Label("Client secret:"), clientSecret);
        form.addRow(r++, new Label("Client auth:"), auth);
        form.addRow(r++, new Label("Scope:"), scope);
        form.addRow(r++, new Label("Refresh token:"), refresh);
        form.addRow(r++, new Label("Variable:"), variable);
        form.add(bearer, 1, r++);
        javafx.scene.layout.FlowPane buttons = new javafx.scene.layout.FlowPane(8, 6, save, delete, test);
        form.add(buttons, 1, r++);
        form.add(status, 1, r);

        Label hint = Ui.hint("Token requests follow RFC 6749 (client_credentials, or refresh_token when one is stored; a "
                + "rotated refresh token is saved). The request goes through the session sender, so Scope and the scope "
                + "guard apply. Client secret and refresh token are stored owner-only in oauth2.secrets, never in session.txt.");
        oauthList.setPrefHeight(110);
        VBox box = new VBox(8, hint, oauthList, form);
        box.setPadding(new Insets(8));
        reloadOAuth2();
        ScrollPane scroll = new ScrollPane(box);
        scroll.setFitToWidth(true);
        return scroll;
    }

    private void reloadOAuth2() {
        oauthItems.setAll(rules.oauth2());
    }

    private void reloadRules() {
        ruleItems.setAll(rules.rules());
    }

    private static String triggerLabel(SessionRule r) {
        return switch (r.triggerType()) {
            case ALWAYS -> r.triggerType().label();
            case STATUS_CODE, RESPONSE_CONTENT -> r.triggerType().label() + ": " + r.triggerParam();
        };
    }

    private static String injectLabel(SessionRule r) {
        return r.injectTarget().label() + " · " + r.injectName();
    }

    private static TableColumn<SessionRule, String> column(String title, double width, Function<SessionRule, String> f) {
        TableColumn<SessionRule, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    private static ListCell<Macro> macroCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(Macro item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.name());
            }
        };
    }

    private static ListCell<SessionRule.TriggerType> triggerCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(SessionRule.TriggerType item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static ListCell<SessionRule.InjectTarget> injectCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(SessionRule.InjectTarget item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    /** Tek bir adımın düzenlenebilir denetimleri. */
    private static final class StepRow {
        final TextArea template = Ui.mono(true);
        final TextField regex = new TextField();
        final TextField var = new TextField();
        final Label title = new Label();
        VBox node;
    }
}
