package com.harpoon.ui;

import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.Locale;

/** Searchable Help dialog for the keyboard shortcuts that are actually wired in the UI. */
final class KeyboardShortcutsDialog {

    private KeyboardShortcutsDialog() {
    }

    static void show(javafx.stage.Window owner) {
        Dialog<Void> dialog = create();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.showAndWait();
    }

    static Dialog<Void> create() {
        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Keyboard shortcuts");
        dialog.setHeaderText("Shortcuts available in the current context");
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dialog.getDialogPane().setPrefWidth(780);
        dialog.getDialogPane().setPrefHeight(520);

        TextField filter = new TextField();
        filter.setPromptText("Filter by action, shortcut, or context…");
        HBox.setHgrow(filter, Priority.ALWAYS);
        Label filterLabel = new Label("Search:");
        filterLabel.setMinWidth(Region.USE_PREF_SIZE);
        HBox filterBar = new HBox(8, filterLabel, filter);
        filterBar.setAlignment(javafx.geometry.Pos.CENTER_LEFT);

        FilteredList<KeyboardShortcuts.Shortcut> shown = new FilteredList<>(
                FXCollections.observableArrayList(KeyboardShortcuts.all()));
        TableView<KeyboardShortcuts.Shortcut> table = new TableView<>(shown);
        table.setPlaceholder(Ui.placeholder("No shortcuts match the filter."));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(false);
        table.getColumns().add(column("Action", 300, KeyboardShortcuts.Shortcut::action));
        table.getColumns().add(column("Shortcut", 150, KeyboardShortcuts.Shortcut::shortcut));
        table.getColumns().add(column("Context", 260, KeyboardShortcuts.Shortcut::context));
        VBox.setVgrow(table, Priority.ALWAYS);
        filter.textProperty().addListener((o, old, value) -> {
            String query = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
            shown.setPredicate(item -> query.isEmpty()
                    || item.action().toLowerCase(Locale.ROOT).contains(query)
                    || item.shortcut().toLowerCase(Locale.ROOT).contains(query)
                    || item.context().toLowerCase(Locale.ROOT).contains(query));
        });

        VBox content = new VBox(8, filterBar, table);
        content.setPadding(new Insets(4));
        dialog.getDialogPane().setContent(content);
        Ui.styleDialog(dialog);
        dialog.setResultConverter(button -> null);
        return dialog;
    }

    private static TableColumn<KeyboardShortcuts.Shortcut, String> column(
            String title, double width, java.util.function.Function<KeyboardShortcuts.Shortcut, String> value) {
        TableColumn<KeyboardShortcuts.Shortcut, String> column = new TableColumn<>(title);
        column.setPrefWidth(width);
        column.setMinWidth(Region.USE_PREF_SIZE);
        column.setCellValueFactory(cell -> new ReadOnlyStringWrapper(value.apply(cell.getValue())));
        return column;
    }
}
