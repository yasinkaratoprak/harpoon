package com.harpoon.ui;

import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.stage.Window;

/**
 * Modal, keyboard-driven picker over a {@link CommandRegistry}: type to filter (fuzzy), Up/Down to move,
 * Enter or double-click to run, Escape to close. Only enabled commands are listed; the list is rebuilt on
 * every keystroke so a command that became enabled since the last open shows up.
 */
final class CommandPalette {

    private final CommandRegistry registry;
    private final TextField query = new TextField();
    private final ObservableList<CommandRegistry.Command> items = FXCollections.observableArrayList();
    private final ListView<CommandRegistry.Command> list = new ListView<>(items);
    private final VBox root = new VBox(8);
    private Stage stage;

    CommandPalette(CommandRegistry registry) {
        this.registry = registry;
        query.setPromptText("Type a command… (e.g. \"requester\", \"curl\", \"scope\")");
        list.setPlaceholder(Ui.placeholder("No command matches."));
        list.setPrefHeight(320);
        list.setCellFactory(l -> new ListCell<>() {
            private final Label name = new Label();
            private final Label shortcut = new Label();
            private final Region spacer = new Region();
            private final HBox row = new HBox(10, name, spacer, shortcut);

            {
                HBox.setHgrow(spacer, Priority.ALWAYS);
                shortcut.setMinWidth(Region.USE_PREF_SIZE);
                shortcut.getStyleClass().add("hint-label");
                row.setAlignment(Pos.CENTER_LEFT);
            }

            @Override
            protected void updateItem(CommandRegistry.Command item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    return;
                }
                name.setText(item.name());
                shortcut.setText(item.shortcutText());
                setGraphic(row);
            }
        });
        query.textProperty().addListener((o, old, text) -> refresh());
        query.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (ev.getCode() == KeyCode.DOWN) {
                move(1);
                ev.consume();
            } else if (ev.getCode() == KeyCode.UP) {
                move(-1);
                ev.consume();
            } else if (ev.getCode() == KeyCode.ENTER) {
                runSelected();
                ev.consume();
            }
        });
        list.setOnMouseClicked(ev -> {
            if (ev.getButton() == MouseButton.PRIMARY && ev.getClickCount() == 2) {
                runSelected();
            }
        });
        VBox.setVgrow(list, Priority.ALWAYS);
        root.setPadding(new Insets(10));
        root.getChildren().addAll(query, list,
                Ui.hint("Enter runs the highlighted command, Esc closes. Only commands that apply right now are listed."));
        refresh();
    }

    /** The search field (tests and callers can pre-fill or focus it). */
    TextField queryField() {
        return query;
    }

    /** The commands currently listed, in display order. */
    ObservableList<CommandRegistry.Command> shown() {
        return items;
    }

    /** Re-applies the current query against the registry and selects the best match. */
    void refresh() {
        items.setAll(registry.search(query.getText()));
        if (!items.isEmpty()) {
            list.getSelectionModel().select(0);
            list.scrollTo(0);
        }
    }

    /** Shows the palette over {@code owner} (may be {@code null}); returns immediately. */
    void show(Window owner) {
        if (stage != null && stage.isShowing()) {
            stage.toFront();
            return;
        }
        query.clear();
        refresh();
        if (stage != null) {
            stage.getScene().setRoot(new Region());     // a node can be the root of one scene only
        }
        stage = new Stage(StageStyle.UTILITY);
        stage.setTitle("Command palette");
        stage.initModality(Modality.APPLICATION_MODAL);
        if (owner != null) {
            stage.initOwner(owner);
        }
        Scene scene = new Scene(root, 560, 440);
        scene.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (ev.getCode() == KeyCode.ESCAPE) {
                stage.hide();
                ev.consume();
            }
        });
        Theme.load().applyTo(scene);
        stage.setScene(scene);
        stage.setOnShown(e -> query.requestFocus());
        stage.show();
    }

    /** Closes the palette and runs the highlighted command after the modal window is gone. */
    void runSelected() {
        CommandRegistry.Command chosen = list.getSelectionModel().getSelectedItem();
        if (stage != null) {
            stage.hide();
        }
        if (chosen != null && chosen.isEnabled()) {
            Platform.runLater(chosen.action());
        }
    }

    boolean isShowing() {
        return stage != null && stage.isShowing();
    }

    void close() {
        if (stage != null) {
            stage.hide();
        }
    }

    private void move(int delta) {
        if (items.isEmpty()) {
            return;
        }
        int next = Math.floorMod(list.getSelectionModel().getSelectedIndex() + delta, items.size());
        list.getSelectionModel().select(next);
        list.scrollTo(next);
    }
}
