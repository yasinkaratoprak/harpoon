package com.harpoon.ui;

import com.harpoon.core.classify.ClassificationCatalog;
import com.harpoon.core.classify.Cvss;
import com.harpoon.core.classify.FindingClassification;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/** Explicit, optional finding metadata. All scoring is local and independent of severity. */
final class ClassificationEditor extends VBox {
    private final CheckBox enabled = new CheckBox("Attach CVSS");
    private final ComboBox<String> version = new ComboBox<>(FXCollections.observableArrayList("3.1","4.0"));
    private final FlowPane metrics = new FlowPane(8,8);
    private final Map<String,ComboBox<String>> choices = new LinkedHashMap<>();
    private final TextField vector = new TextField();
    private final Label score = new Label("CVSS is optional; severity is unchanged.");
    private final Picker cwe = new Picker("Search CWE id or name");
    private final Picker owasp = new Picker("Search OWASP id, edition or name");
    private final Button apply = new Button("Apply classification");
    private boolean loading;
    private boolean catalogReady;
    private boolean vectorDirty;

    ClassificationEditor(Consumer<FindingClassification> save) {
        super(8);
        setPadding(new Insets(6));
        version.setValue("3.1");
        vector.setPromptText("Paste a CVSS:3.1/… or CVSS:4.0/… vector");
        Button load = new Button("Load vector");
        load.setOnAction(e -> {
            try {
                Cvss parsed = Cvss.parse(vector.getText());
                fill(parsed);
                enabled.setSelected(true);
                updateScore();
            } catch (IllegalArgumentException ex) { score.setText(ex.getMessage()); apply.setDisable(true); }
        });
        version.setOnAction(e -> { if (!loading) { build(null); updateScore(); } });
        enabled.setOnAction(e -> updateScore());
        apply.setOnAction(e -> {
            try {
                save.accept(new FindingClassification(enabled.isSelected() ? current() : null,cwe.selected,owasp.selected));
            } catch (IllegalArgumentException ex) { score.setText(ex.getMessage()); }
        });
        vector.textProperty().addListener((o,a,b) -> { if (!loading) { vectorDirty = true; score.setText("Load vector to validate before applying."); apply.setDisable(true); } });
        var top = new FlowPane(8,6,enabled,version,load,apply);
        for (var child : top.getChildren()) if (child instanceof Region r) r.setMinWidth(Region.USE_PREF_SIZE);
        score.setWrapText(true);
        var cwePane = new TitledPane("CWE (optional)",cwe);
        var owaspPane = new TitledPane("OWASP 2021 / 2025 (optional)",owasp);
        cwePane.setExpanded(false);
        owaspPane.setExpanded(false);
        getChildren().addAll(top,vector,score,metrics,cwePane,owaspPane);
        build(null);
        // Read the bundled catalog off the JavaFX thread; no network is involved.
        apply.setDisable(true);
        CompletableFuture.supplyAsync(() -> List.of(ClassificationCatalog.cwe(),ClassificationCatalog.owasp()))
                .whenComplete((catalog,error) -> Platform.runLater(() -> {
                    if (error != null) { score.setText("Unable to load classification catalogs."); return; }
                    cwe.setSource(catalog.get(0)); owasp.setSource(catalog.get(1));
                    catalogReady = true;
                    apply.setDisable(vectorDirty);
                }));
    }
    void show(FindingClassification value) {
        enabled.setSelected(value.cvss() != null);
        if (value.cvss() != null) fill(value.cvss());
        else {
            loading=true; version.setValue("3.1"); build(null); loading=false;
        }
        cwe.show(value.cwe()); owasp.show(value.owasp());
        updateScore();
    }
    private void fill(Cvss value) {
        loading=true;
        version.setValue(value.version()); build(value);
        loading=false;
    }
    private void build(Cvss value) {
        metrics.getChildren().clear(); choices.clear();
        Cvss.schema(version.getValue()).forEach((key,values) -> {
            ComboBox<String> combo = new ComboBox<>(FXCollections.observableArrayList(values));
            combo.setValue(value == null ? values.getFirst() : value.value(key));
            combo.setId("cvss-"+key);
            combo.setAccessibleText("CVSS "+key);
            combo.setOnAction(e -> { if (!loading) updateScore(); });
            choices.put(key,combo);
            metrics.getChildren().add(Ui.labeled(key,combo));
        });
    }
    private Cvss current() {
        Map<String,String> selected = new LinkedHashMap<>();
        choices.forEach((k,c) -> selected.put(k,c.getValue()));
        return new Cvss(version.getValue(),selected);
    }
    private void updateScore() {
        Cvss value=current();
        vectorDirty = false;
        loading=true; vector.setText(enabled.isSelected() ? value.vector() : ""); loading=false;
        score.setText(enabled.isSelected() ? "CVSS "+value.version()+": "+value.score()+" — severity is unchanged."
                : "CVSS is optional; severity is unchanged.");
        apply.setDisable(!catalogReady);
    }
    private static final class Picker extends VBox {
        private final TextField search = new TextField();
        private final ListView<ClassificationCatalog.Category> list = new ListView<>();
        private final Label chosen = new Label("None");
        private List<ClassificationCatalog.Category> source = List.of();
        private ClassificationCatalog.Category selected;
        Picker(String prompt) {
            super(4);
            search.setPromptText(prompt);
            list.setPrefHeight(110);
            chosen.setWrapText(true);
            search.textProperty().addListener((o,a,b) -> filter());
            list.getSelectionModel().selectedItemProperty().addListener((o,a,b) -> { if (b != null) select(b); });
            Button clear = new Button("Remove selection");
            clear.setMinWidth(Region.USE_PREF_SIZE);
            clear.setOnAction(e -> { list.getSelectionModel().clearSelection(); select(null); });
            getChildren().addAll(search,list,chosen,clear);
        }
        void setSource(List<ClassificationCatalog.Category> value) { source=value; filter(); }
        void filter() { list.getItems().setAll(ClassificationCatalog.search(source,search.getText())); }
        /** The category of another finding: a row left selected in the list could not be chosen again. */
        void show(ClassificationCatalog.Category value) { list.getSelectionModel().clearSelection(); select(value); }
        void select(ClassificationCatalog.Category value) { selected=value; chosen.setText(value == null ? "None" : value.toString()); }
    }
}
