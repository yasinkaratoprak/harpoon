package com.harpoon.ui;

import com.harpoon.core.AttackType;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.EnvironmentStore;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.FuzzerResultExport;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.PayloadGenerators;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequestPipeline;
import com.harpoon.core.RequestSender;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Bir istekte §...§ ile işaretlenmiş pozisyonlara payload listeleri uygulayıp toplu gönderir.
 * Single/Uniform tek bir payload listesi, Parallel/Cartesian her pozisyon için ayrı liste kullanır.
 */
final class FuzzerTab extends Tab {

    private final Engine engine;
    private final Path projectDir;
    private final RequestArea requestArea = new RequestArea();
    private final TextField host = new TextField();
    private final TextField port = new TextField();
    private final CheckBox tls = new CheckBox("HTTPS");
    private final ComboBox<AttackType> attackType = new ComboBox<>(FXCollections.observableArrayList(AttackType.values()));
    private final TextField concurrency = new TextField("5");
    private final CheckBox applySessionRules = new CheckBox("Apply session rules");
    private final CheckBox applyRewrite = new CheckBox("Apply Rewrite Rules");
    private final CheckBox applyExtensions = new CheckBox("Apply extensions");
    private final Label pipelineInfo = new Label();
    private final VBox payloadPanel = new VBox(10);
    private final PayloadTransformsEditor rulesEditor = new PayloadTransformsEditor();
    private final TextField grepRegex = new TextField();
    private final ComboBox<String> grepMode = new ComboBox<>(FXCollections.observableArrayList("Match", "Extract"));
    private final Label positionInfo = new Label();
    private final Button start = new Button("Start attack");
    private final Button stop = new Button("Stop");
    private final Label progress = new Label();
    private final ObservableList<FuzzerEngine.Result> results = FXCollections.observableArrayList();
    private final FilteredList<FuzzerEngine.Result> filteredResults = new FilteredList<>(results);
    private final TableView<FuzzerEngine.Result> table = new TableView<>();
    private final TextField resultFilter = new TextField();
    private final CheckBox matchesOnly = new CheckBox("Regex matches only");
    private final BodyPane reqDetail = new BodyPane(false);
    private final BodyPane resDetail = new BodyPane(false);
    private final List<PayloadEditorBox> editors = new ArrayList<>();
    /** Kullanıcı istek metnini düzenlerken ya da saldırı tipini değiştirirken doldurulmuş payload
     *  listelerinin silinmemesi için editör kutularını sekme ömrü boyunca saklayan havuz. */
    private final List<PayloadEditorBox> retainedEditors = new ArrayList<>();
    private Charset charset;
    private final Consumer<Entry> sendToRequester;
    private FuzzerEngine.Handle running;
    /** True from Start until the last answer of the attack is in (or was given up after Stop). */
    private boolean attacking;
    private int positionCount;
    private final ComboBox<String> savedAttacks = new ComboBox<>();
    private final Button saveAttack = new Button("Save attack as…");
    private final Button loadAttack = new Button("Load attack");
    private final Button deleteAttack = new Button("Delete saved attack");
    private final Button exportResults = new Button("Export results CSV");
    private final EnvironmentPicker environment;
    /** Environment of the attack that produced the table; used to mask its secrets in the detail panes. */
    private String attackEnvironment;
    /** Target of that attack: the fields can already name the next one when a result is sent to Requester. */
    private String attackHost;
    private int attackPort;
    private boolean attackTls;
    /** The History entry this tab was opened from (0 = none), for the scope guard audit. */
    private final long sourceEntryId;

    FuzzerTab(Engine engine, String title, Entry source, Consumer<String> sendToDecoder, Consumer<Entry> sendToRequester) {
        super(title);
        this.engine = engine;
        this.sourceEntryId = source.id();
        this.projectDir = engine.projectDir();
        this.environment = new EnvironmentPicker(engine.environments);
        environment.combo().valueProperty().addListener((o, old, v) -> refreshPositions());
        pipelineInfo.getStyleClass().add("hint-label");
        this.sendToRequester = sendToRequester;
        setClosable(true);
        Ui.enableTabRename(this);

        var view = RawHttp.toView(source.request(), false);
        this.charset = view.bodyCharset();
        requestArea.setFullText(view.text());      // never clipped: this text is what the attack sends
        host.setText(source.host());
        port.setText(Integer.toString(source.port()));
        tls.setSelected(source.tls());
        host.setPrefColumnCount(20);
        port.setPrefColumnCount(5);
        concurrency.setPrefColumnCount(4);
        Ui.attachDecoderMenu(requestArea, sendToDecoder);
        Ui.attachDecoderMenu(reqDetail.area(), sendToDecoder);
        Ui.attachDecoderMenu(resDetail.area(), sendToDecoder);

        grepRegex.setPromptText("Optional grep regex, e.g. error|success");
        grepRegex.setPrefColumnCount(20);
        grepMode.getSelectionModel().selectFirst();

        attackType.setCellFactory(cb -> labelCell());
        attackType.setButtonCell(labelCell());
        attackType.getItems().setAll(AttackType.values());
        attackType.getSelectionModel().selectFirst();
        attackType.valueProperty().addListener((o, old, v) -> refreshPositions());
        requestArea.textProperty().addListener((o, old, v) -> refreshPositions());

        start.getStyleClass().add("button-primary");
        start.setOnAction(a -> startAttack());
        stop.getStyleClass().add("button-danger");
        stop.setOnAction(a -> {
            stop.setDisable(true);
            progress.setText("Stopping…");
            if (running != null) {
                running.cancel();
            }
        });
        stop.setDisable(true);
        // Nothing could stop the attack once its tab is gone.
        Ui.onTabClosed(this, () -> {
            if (running != null) {
                running.cancel();
            }
        });

        savedAttacks.setPromptText("Saved attacks");
        savedAttacks.setPrefWidth(180);
        savedAttacks.setMinWidth(Region.USE_PREF_SIZE);
        loadAttack.setOnAction(a -> loadSelectedAttack());
        deleteAttack.setOnAction(a -> deleteSelectedAttack());
        saveAttack.setOnAction(a -> saveCurrentAttack());
        exportResults.setOnAction(a -> exportCurrentResults());
        savedAttacks.valueProperty().addListener((o, old, value) -> {
            boolean noSelection = value == null || value.isBlank();
            updateLoad();
            deleteAttack.setDisable(noSelection);
        });
        loadAttack.setDisable(true);
        deleteAttack.setDisable(true);

        table.getColumns().add(Ui.numeric(column("#", 50, r -> Integer.toString(r.id()))));
        table.getColumns().add(column("Payload", 280, r -> String.join("  |  ", r.payloads())));
        table.getColumns().add(Ui.numeric(column("Status", 60, r -> r.status() == 0 ? "error" : Integer.toString(r.status()))));
        table.getColumns().add(Ui.numeric(column("Size", 70, r -> Integer.toString(r.length()))));
        table.getColumns().add(Ui.numeric(column("ms", 60, r -> Long.toString(r.durationMillis()))));
        table.getColumns().add(column("Regex match", 90,
                r -> r.grepMatch() == null ? "" : (r.grepMatch() ? "match" : "no match")));
        table.getColumns().add(column("Regex extract", 160, r -> r.grepExtract() == null ? "" : r.grepExtract()));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No attack results yet. Mark §positions§ and click Start attack."));
        SortedList<FuzzerEngine.Result> sortedResults = new SortedList<>(filteredResults);
        sortedResults.comparatorProperty().bind(table.comparatorProperty());
        table.setItems(sortedResults);
        table.getSelectionModel().selectedItemProperty().addListener((o, old, r) -> showDetail(r));

        resultFilter.setPromptText("Filter results: payload, status, or grep…");
        resultFilter.textProperty().addListener((o, old, q) -> applyResultFilter());
        matchesOnly.setOnAction(a -> applyResultFilter());
        resultFilter.setPrefColumnCount(14);
        matchesOnly.setMinWidth(Region.USE_PREF_SIZE);
        FlowPane filterBar = new FlowPane(8, 4, resultFilter, matchesOnly);     // wraps next to a wide message view
        filterBar.setPadding(new Insets(4));
        filterBar.setAlignment(Pos.CENTER_LEFT);
        VBox tableBox = new VBox(2, filterBar, table);
        VBox.setVgrow(table, Priority.ALWAYS);

        table.setContextMenu(SendToMenu.forEntry(table, () -> {
                    FuzzerEngine.Result r = table.getSelectionModel().getSelectedItem();
                    return r != null && r.request() != null ? toEntry(r) : null;
                })
                .entry(SendToMenu.Destination.REQUESTER, "Send to Requester", this.sendToRequester)
                .build());

        HBox topBar = new HBox(8, new Label("Host:"), host, new Label("Port:"), port, tls);
        topBar.setPadding(new Insets(6));
        topBar.setAlignment(Pos.CENTER_LEFT);

        Label hint = new Label("Mark positions in the request with §markers§ (select text and wrap it manually with the § character).");
        hint.setWrapText(true);
        hint.setMinHeight(Region.USE_PREF_SIZE);
        VBox templateBox = new VBox(6, hint, requestArea, positionInfo);
        VBox.setVgrow(requestArea, Priority.ALWAYS);
        templateBox.setPadding(new Insets(6));

        // Varsayılan KAPALI: toplu/hızlı bir fuzzing koşusunda, ilgisiz bir payload'ın tetiklediği
        // bir macro yeniden-denemesi zamanlama tabanlı kontrolleri bozabilir ve koşuyu yavaşlatabilir.
        FlowPane configTop = new FlowPane(8, 6, Ui.labeled("Attack type:", attackType),
                Ui.labeled("Concurrency:", concurrency), applySessionRules, applyRewrite, applyExtensions,
                environment.control(), environment.indicator(), start, stop, pipelineInfo);
        configTop.setAlignment(Pos.CENTER_LEFT);
        configTop.setRowValignment(VPos.CENTER);
        FlowPane grepRow = new FlowPane(8, 6, Ui.labeled("Response regex:", grepRegex), grepMode);
        grepRow.setAlignment(Pos.CENTER_LEFT);
        grepRow.setRowValignment(VPos.CENTER);
        FlowPane attackFiles = new FlowPane(8, 6, new Label("Saved attack:"), savedAttacks,
                saveAttack, loadAttack, deleteAttack, exportResults);
        attackFiles.setAlignment(Pos.CENTER_LEFT);
        attackFiles.setRowValignment(VPos.CENTER);
        VBox configBox = new VBox(10, attackFiles, configTop, grepRow, progress, rulesEditor, payloadPanel);
        configBox.setPadding(new Insets(6));
        ScrollPane configScroll = new ScrollPane(configBox);
        configScroll.setFitToWidth(true);

        SplitPane topSplit = new SplitPane(templateBox, configScroll);
        topSplit.setDividerPositions(0.55);

        SplitPane detailSplit = new SplitPane(Ui.titled("Request", reqDetail), Ui.titled("Response", resDetail));
        SplitPane bottomSplit = new SplitPane(tableBox, detailSplit);
        bottomSplit.setDividerPositions(0.4);

        SplitPane mainSplit = new SplitPane(topSplit, bottomSplit);
        mainSplit.setOrientation(Orientation.VERTICAL);
        mainSplit.setDividerPositions(0.45);

        BorderPane root = new BorderPane(mainSplit);
        root.setTop(topBar);
        setContent(root);

        refreshPositions();
        refreshSavedAttacks();
    }

    private void saveCurrentAttack() {
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog("fuzzer-attack"));
        dialog.setTitle("Save Fuzzer attack");
        dialog.setHeaderText("Save this attack definition in the current project");
        dialog.setContentText("Attack name:");
        Optional<String> answer = dialog.showAndWait();
        if (answer.isEmpty() || answer.get().isBlank()) {
            return;
        }
        final Path file;
        try {
            file = FuzzerAttackDefinition.pathForName(projectDir, answer.get());
        } catch (IllegalArgumentException e) {
            Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR, e.getMessage());
            return;
        }
        FuzzerAttackDefinition definition = snapshotDefinition();
        saveAttack.setDisable(true);
        String requested = answer.get().trim();
        CompletableFuture.supplyAsync(() -> {
            try {
                return FuzzerAttackDefinition.existingName(projectDir, requested);
            } catch (java.io.IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((existing, lookupError) -> Platform.runLater(() -> {
            if (lookupError != null) {
                saveAttack.setDisable(false);
                Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                        "Failed to save attack: " + rootMessage(lookupError));
                return;
            }
            String target = existing.orElse(requested);
            if (existing.isPresent() && !confirmOverwrite(existing.get())) {
                saveAttack.setDisable(false);
                return;
            }
            Path targetFile = FuzzerAttackDefinition.pathForName(projectDir, target);
            CompletableFuture.runAsync(() -> {
                try {
                    definition.save(targetFile);
                } catch (java.io.IOException e) {
                    throw new java.util.concurrent.CompletionException(e);
                }
            }).whenComplete((ignored, error) -> Platform.runLater(() -> {
                saveAttack.setDisable(false);
                if (error != null) {
                    Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                            "Failed to save attack: " + rootMessage(error));
                } else {
                    refreshSavedAttacks(target);
                }
            }));
        }));
    }

    private boolean confirmOverwrite(String name) {
        javafx.scene.control.Alert confirm = Ui.alert(javafx.scene.control.Alert.AlertType.CONFIRMATION,
                "A saved attack named '" + name + "' already exists. Overwrite it?",
                javafx.scene.control.ButtonType.CANCEL, javafx.scene.control.ButtonType.OK);
        confirm.setTitle("Overwrite saved attack");
        Optional<javafx.scene.control.ButtonType> choice = confirm.showAndWait();
        return choice.isPresent() && choice.get() == javafx.scene.control.ButtonType.OK;
    }

    /** Not during an attack: loading clears the results and changes the request they belong to. */
    private void updateLoad() {
        String name = savedAttacks.getValue();
        loadAttack.setDisable(attacking || name == null || name.isBlank());
    }

    private void loadSelectedAttack() {
        String name = savedAttacks.getValue();
        if (name == null || name.isBlank()) {
            return;
        }
        loadAttack.setDisable(true);
        CompletableFuture.supplyAsync(() -> {
            try {
                return FuzzerAttackDefinition.load(FuzzerAttackDefinition.pathForName(projectDir, name));
            } catch (java.io.IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((definition, error) -> Platform.runLater(() -> {
            updateLoad();
            if (attacking) {
                return;     // started while the file was read: its rows belong to the request on screen
            }
            if (error != null) {
                Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                        "Failed to load attack: " + rootMessage(error));
            } else {
                restoreDefinition(definition);
            }
        }));
    }

    private void deleteSelectedAttack() {
        String name = savedAttacks.getValue();
        if (name == null || name.isBlank()) {
            return;
        }
        javafx.scene.control.Alert confirm = Ui.alert(javafx.scene.control.Alert.AlertType.CONFIRMATION,
                "Delete saved attack '" + name + "'?",
                javafx.scene.control.ButtonType.CANCEL, javafx.scene.control.ButtonType.OK);
        confirm.setTitle("Delete saved attack");
        Optional<javafx.scene.control.ButtonType> answer = confirm.showAndWait();
        if (answer.isEmpty() || answer.get() != javafx.scene.control.ButtonType.OK) {
            return;
        }
        deleteAttack.setDisable(true);
        CompletableFuture.runAsync(() -> {
            try {
                engine.backupBeforeDestructive().join();
                FuzzerAttackDefinition.delete(projectDir, name);
            } catch (java.io.IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((ignored, error) -> Platform.runLater(() -> {
            if (error != null) {
                Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                        "Failed to delete attack: " + rootMessage(error));
            }
            refreshSavedAttacks();
        }));
    }

    private void refreshSavedAttacks() {
        refreshSavedAttacks(null);
    }

    private void refreshSavedAttacks(String selectName) {
        CompletableFuture.supplyAsync(() -> {
            try {
                return FuzzerAttackDefinition.savedNames(projectDir);
            } catch (java.io.IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((names, error) -> Platform.runLater(() -> {
            if (error != null) {
                return;
            }
            savedAttacks.getItems().setAll(names);
            if (selectName != null && names.contains(selectName)) {
                savedAttacks.getSelectionModel().select(selectName);
            }
        }));
    }

    private void exportCurrentResults() {
        if (table.getItems().isEmpty()) {
            Ui.showAlert(javafx.scene.control.Alert.AlertType.INFORMATION, "There are no Fuzzer results to export.");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export Fuzzer results as CSV");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV file", "*.csv"));
        chooser.setInitialFileName("harpoon-fuzzer-results.csv");
        File file = chooser.showSaveDialog(getTabPane() == null ? null : getTabPane().getScene().getWindow());
        if (file == null) {
            return;
        }
        List<FuzzerEngine.Result> snapshot = List.copyOf(table.getItems());
        exportResults.setDisable(true);
        CompletableFuture.runAsync(() -> {
            try {
                java.nio.file.Files.writeString(file.toPath(), FuzzerResultExport.toCsv(snapshot),
                        StandardCharsets.UTF_8);
            } catch (java.io.IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((ignored, error) -> Platform.runLater(() -> {
            exportResults.setDisable(false);
            if (error != null) {
                Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR,
                        "Failed to export results: " + rootMessage(error));
            }
        }));
    }

    FuzzerAttackDefinition snapshotDefinition() {
        int savedPort;
        try {
            savedPort = Ui.port(port.getText());
        } catch (NumberFormatException e) {
            savedPort = tls.isSelected() ? 443 : 80;
        }
        int savedConcurrency;
        try {
            savedConcurrency = Integer.parseInt(concurrency.getText().trim());
        } catch (NumberFormatException e) {
            savedConcurrency = 5;
        }
        List<FuzzerAttackDefinition.PayloadSource> sources = editors.stream()
                .map(PayloadEditorBox::definition)
                .toList();
        return new FuzzerAttackDefinition(requestArea.fullText(), charset, host.getText(),
                savedPort, tls.isSelected(), attackType.getValue(), sources, rulesEditor.rules().rules(),
                savedConcurrency, applySessionRules.isSelected(), grepRegex.getText(), grepMode.getValue())
                .withPipeline(applyRewrite.isSelected(), applyExtensions.isSelected());
    }

    void restoreDefinition(FuzzerAttackDefinition definition) {
        charset = definition.charset();
        retainedEditors.clear();
        requestArea.setFullText(definition.requestText());
        host.setText(definition.host());
        port.setText(Integer.toString(definition.port()));
        tls.setSelected(definition.tls());
        attackType.setValue(definition.attackType());
        concurrency.setText(Integer.toString(definition.concurrency()));
        applySessionRules.setSelected(definition.applySessionRules());
        applyRewrite.setSelected(definition.applyRewrite());
        applyExtensions.setSelected(definition.applyExtensions());
        grepRegex.setText(definition.grepRegex());
        grepMode.setValue(definition.grepMode());
        rulesEditor.setRules(definition.processingRules());
        refreshPositions();
        for (int i = 0; i < editors.size() && i < definition.payloadSources().size(); i++) {
            editors.get(i).restore(definition.payloadSources().get(i));
        }
        results.clear();
        progress.setText("");
    }

    private static String rootMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null) {
            current = current.getCause();
        }
        return current.getMessage() == null ? current.toString() : current.getMessage();
    }

    private void refreshPositions() {
        FuzzerTemplate t;
        // Explicit "apply environment" step: {{key}} in the template (not in payloads) before positions are read.
        String envName = environment.selected();
        String templateText = requestArea.fullText();
        if (envName != null) {
            EnvironmentStore.Applied applied = engine.environments.applyText(templateText, envName);
            templateText = applied.text();
            environment.show(applied);
        } else {
            environment.show(null);
        }
        try {
            t = FuzzerTemplate.parse(templateText);
        } catch (IllegalArgumentException e) {
            // Kullanıcı henüz ikinci § işaretini yazmamış olabilir; mevcut payload kutularını SİLME,
            // yalnızca uyarı göster ve Start butonunu devre dışı bırak.
            positionInfo.setText("Error: " + e.getMessage());
            positionCount = 0;
            updateStart();
            return;
        }
        positionInfo.setText(t.positionCount + " position(s) found");
        positionCount = t.positionCount;
        updateStart();

        AttackType type = attackType.getValue();
        boolean sharedList = type == AttackType.SINGLE || type == AttackType.UNIFORM;
        int needed = t.positionCount == 0 ? 0 : (sharedList ? 1 : t.positionCount);

        payloadPanel.getChildren().clear();
        editors.clear();
        for (int i = 0; i < needed; i++) {
            String label = sharedList
                    ? "Payload list (applied to every position, in sequence or simultaneously)"
                    : "Position " + (i + 1) + " payloads — base value: " + t.baseValue(i);
            PayloadEditorBox box;
            if (i < retainedEditors.size()) {
                box = retainedEditors.get(i);
                box.setLabelText(label);
            } else {
                box = new PayloadEditorBox(label);
                retainedEditors.add(box);
            }
            editors.add(box);
            payloadPanel.getChildren().add(box);
        }
    }

    /** One attack at a time: editing the request while one runs must not offer Start again. */
    private void updateStart() {
        start.setDisable(attacking || positionCount == 0);
        updateLoad();
    }

    private void startAttack() {
        refreshPositions();     // the environment's values may have been edited since the request was typed
        String envName = environment.selected();
        String templateText = envName == null ? requestArea.fullText()
                : engine.environments.applyText(requestArea.fullText(), envName).text();
        FuzzerTemplate t;
        try {
            t = FuzzerTemplate.parse(templateText);
        } catch (IllegalArgumentException e) {
            progress.setText("Error: " + e.getMessage());
            return;
        }
        if (t.positionCount == 0) {
            progress.setText("Mark at least one position first: select text and add § before and after it.");
            return;
        }
        List<List<String>> payloadSets = new ArrayList<>();
        try {
            for (PayloadEditorBox box : editors) {
                List<String> processed = new ArrayList<>();
                for (String v : box.values()) {
                    processed.add(rulesEditor.rules().applyAll(v));
                }
                payloadSets.add(processed);
            }
        } catch (IllegalArgumentException e) {
            progress.setText(e.getMessage());
            return;
        }
        if (payloadSets.isEmpty() || payloadSets.get(0).isEmpty()) {
            progress.setText("Payload list is empty.");
            return;
        }
        List<String> baseValues = new ArrayList<>();
        for (int i = 0; i < t.positionCount; i++) {
            baseValues.add(t.baseValue(i));
        }

        AttackType type = attackType.getValue();
        List<List<String>> combos = type.combinations(t.positionCount, payloadSets, baseValues);
        if (combos.isEmpty()) {
            progress.setText("No combinations were generated (lists may be empty).");
            return;
        }
        if (combos.size() > 50_000) {
            progress.setText("Too many combinations (" + combos.size() + "); reduce the lists.");
            return;
        }
        int conc;
        try {
            conc = Math.max(1, Integer.parseInt(concurrency.getText().trim()));
        } catch (NumberFormatException e) {
            conc = 5;
        }
        int p;
        try {
            p = Ui.port(port.getText());
        } catch (NumberFormatException e) {
            progress.setText("Invalid port");
            return;
        }

        FuzzerEngine.GrepConfig grep = null;
        String grepText = grepRegex.getText().trim();
        if (!grepText.isEmpty()) {
            try {
                Pattern pattern = Pattern.compile(grepText);
                FuzzerEngine.GrepConfig.Mode mode = "Extract".equals(grepMode.getValue())
                        ? FuzzerEngine.GrepConfig.Mode.EXTRACT : FuzzerEngine.GrepConfig.Mode.MATCH;
                grep = new FuzzerEngine.GrepConfig(pattern, mode);
            } catch (PatternSyntaxException e) {
                progress.setText("Invalid grep regex: " + e.getMessage());
                return;
            }
        }

        results.clear();
        attackEnvironment = envName;
        attackHost = host.getText().trim();
        attackPort = p;
        attackTls = tls.isSelected();
        attacking = true;
        updateStart();
        stop.setDisable(false);
        int total = combos.size();
        int[] done = {0};
        progress.setText("0 / " + total);

        // Varsayılan (M&R ve eklentiler kapalı) bugünkü yol: doğrudan gönderici. Açılırsa her istek boru hattından geçer.
        RequestPipeline.Options options = RequestPipeline.Options.defaults(RequestPipeline.Source.FUZZER)
                .withSession(applySessionRules.isSelected())
                .withRewrite(applyRewrite.isSelected())
                .withExtensions(applyExtensions.isSelected());
        // Every request of the attack is audited with the History entry the tab was opened from (if any).
        RequestSender sender = com.harpoon.core.ScopeGuard.tagEntry(sourceEntryId,
                options.applyRewrite() || options.applyExtensions()
                ? engine.pipeline.asSender(RequestPipeline.Source.FUZZER, options)
                : options.applySession() ? engine.senderFor(com.harpoon.core.ScopeGuard.Source.FUZZER)
                : engine.upstreamFor(com.harpoon.core.ScopeGuard.Source.FUZZER));
        pipelineInfo.setText(pipelineSummary(options));
        running = FuzzerEngine.run(sender, attackHost, attackPort, attackTls,
                t, charset, combos, conc, grep,
                r -> Platform.runLater(() -> {
                    results.add(r);
                    done[0]++;
                    progress.setText(done[0] + " / " + total);
                }),
                () -> Platform.runLater(() -> {
                    attacking = false;
                    updateStart();
                    stop.setDisable(true);
                    if (running != null && running.cancelled().get()) {
                        progress.setText("Stopped: " + done[0] + " / " + total);
                    }
                }));
    }

    /** Which pipeline stages each attack request goes through, for the toolbar. */
    static String pipelineSummary(RequestPipeline.Options o) {
        List<String> on = new ArrayList<>();
        if (o.applyRewrite()) {
            on.add("Rewrite Rules");
        }
        if (o.applyExtensions()) {
            on.add("extensions");
        }
        if (o.applySession()) {
            on.add("session rules");
        }
        return on.isEmpty() ? "Each request is sent as built" : "Each request: " + String.join(", ", on);
    }

    private Entry toEntry(FuzzerEngine.Result r) {
        String[] firstLine = RawHttp.firstLine(r.request()).split(" ", 3);
        String method = firstLine.length > 0 ? firstLine[0] : "";
        String path = firstLine.length > 1 ? firstLine[1] : "";
        return new Entry(0, System.currentTimeMillis(), attackTls, attackHost, attackPort,
                method, path, r.status(), r.request(), r.response(), r.durationMillis());
    }

    private void applyResultFilter() {
        String q = resultFilter.getText() == null ? "" : resultFilter.getText().trim().toLowerCase(Locale.ROOT);
        boolean onlyMatches = matchesOnly.isSelected();
        filteredResults.setPredicate(r -> {
            if (onlyMatches && !Boolean.TRUE.equals(r.grepMatch())) {
                return false;
            }
            if (q.isEmpty()) {
                return true;
            }
            String statusStr = r.status() == 0 ? "error" : Integer.toString(r.status());
            if (statusStr.contains(q) || Integer.toString(r.length()).contains(q)) {
                return true;
            }
            for (String p : r.payloads()) {
                if (p != null && p.toLowerCase(Locale.ROOT).contains(q)) {
                    return true;
                }
            }
            return r.grepExtract() != null && r.grepExtract().toLowerCase(Locale.ROOT).contains(q);
        });
    }

    private void showDetail(FuzzerEngine.Result r) {
        if (r == null) {
            reqDetail.clear();
            resDetail.clear();
            return;
        }
        if (r.request() == null) {
            reqDetail.clear();
        } else {
            var rv = RawHttp.toView(r.request(), false);
            reqDetail.showHeadAndBody(engine.environments.mask(rv.text(), attackEnvironment), rv.bodyCharset());
        }
        if (r.response() == null) {
            resDetail.showPlain("(no response received: " + r.error() + ")");
        } else {
            var resView = RawHttp.toView(r.response(), true);
            resDetail.showHeadAndBody(engine.environments.mask(resView.text(), attackEnvironment), resView.bodyCharset());
        }
    }

    private static ListCell<AttackType> labelCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(AttackType item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static TableColumn<FuzzerEngine.Result, String> column(
            String title, double width, java.util.function.Function<FuzzerEngine.Result, String> f) {
        TableColumn<FuzzerEngine.Result, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    /** Tek bir pozisyon için payload kaynağı: sabit liste, sayı aralığı ya da diskten wordlist dosyası. */
    private static final class PayloadEditorBox extends VBox {
        private static final String MODE_LIST = "List";
        private static final String MODE_RANGE = "Number range";
        private static final String MODE_FILE = "File";

        private final ComboBox<String> mode =
                new ComboBox<>(FXCollections.observableArrayList(MODE_LIST, MODE_RANGE, MODE_FILE));
        private final TextArea list = Ui.mono(true);
        private final TextField from = new TextField("0");
        private final TextField to = new TextField("9");
        private final TextField step = new TextField("1");
        private final Button loadFile = new Button("Load from file…");
        private final Label fileLabel = new Label("No file selected");
        private final Label titleLabel;
        private final StackPane body = new StackPane();
        private Path selectedFile;

        PayloadEditorBox(String label) {
            super(4);
            this.titleLabel = new Label(label);
            list.setPrefRowCount(5);
            from.setPrefColumnCount(5);
            to.setPrefColumnCount(5);
            step.setPrefColumnCount(3);
            HBox numberRow = new HBox(6, new Label("From:"), from, new Label("To:"), to, new Label("Step:"), step);
            numberRow.setAlignment(Pos.CENTER_LEFT);
            loadFile.setOnAction(a -> chooseFile());
            HBox fileRow = new HBox(6, loadFile, fileLabel);
            fileRow.setAlignment(Pos.CENTER_LEFT);
            body.getChildren().add(list);
            mode.getSelectionModel().select(0);
            mode.valueProperty().addListener((o, old, v) -> {
                if (MODE_LIST.equals(v)) {
                    body.getChildren().setAll(list);
                } else if (MODE_RANGE.equals(v)) {
                    body.getChildren().setAll(numberRow);
                } else {
                    body.getChildren().setAll(fileRow);
                }
            });
            getChildren().addAll(titleLabel, mode, body);
        }

        void setLabelText(String label) {
            titleLabel.setText(label);
        }

        private void chooseFile() {
            FileChooser chooser = new FileChooser();
            chooser.setTitle("Select wordlist file");
            chooser.getExtensionFilters().addAll(
                    new FileChooser.ExtensionFilter("Text files", "*.txt"),
                    new FileChooser.ExtensionFilter("All files", "*.*"));
            File f = chooser.showOpenDialog(loadFile.getScene() == null ? null : loadFile.getScene().getWindow());
            if (f != null) {
                selectedFile = f.toPath();
                fileLabel.setText(f.getName());
            }
        }

        List<String> values() {
            if (MODE_RANGE.equals(mode.getValue())) {
                try {
                    return PayloadGenerators.numberRange(
                            Long.parseLong(from.getText().trim()),
                            Long.parseLong(to.getText().trim()),
                            Long.parseLong(step.getText().trim()));
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid number range: " + e.getMessage());
                }
            }
            if (MODE_FILE.equals(mode.getValue())) {
                if (selectedFile == null) {
                    throw new IllegalArgumentException("No wordlist file selected.");
                }
                try {
                    return PayloadGenerators.fromFile(selectedFile);
                } catch (java.nio.charset.CharacterCodingException e) {
                    throw new IllegalArgumentException("The wordlist file is not UTF-8 text; convert it first.");
                } catch (IOException e) {
                    throw new IllegalArgumentException("Failed to read wordlist file: " + Ui.message(e));
                }
            }
            return PayloadGenerators.fromLines(list.getText());
        }

        FuzzerAttackDefinition.PayloadSource definition() {
            return new FuzzerAttackDefinition.PayloadSource(mode.getValue(), list.getText(), from.getText(),
                    to.getText(), step.getText(), selectedFile == null ? "" : selectedFile.toString());
        }

        void restore(FuzzerAttackDefinition.PayloadSource source) {
            mode.setValue(source.mode());
            list.setText(source.listText());
            from.setText(source.from());
            to.setText(source.to());
            step.setText(source.step());
            selectedFile = source.filePath().isBlank() ? null : Path.of(source.filePath());
            fileLabel.setText(selectedFile == null ? "No file selected" : selectedFile.getFileName().toString());
        }
    }
}
