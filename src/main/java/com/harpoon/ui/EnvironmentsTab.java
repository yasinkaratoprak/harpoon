package com.harpoon.ui;

import com.harpoon.core.EnvironmentStore;
import javafx.application.Platform;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.cell.CheckBoxTableCell;
import javafx.scene.control.cell.TextFieldTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;

/**
 * Environment manager: create, rename and delete named environments and edit their variables. A variable
 * marked Secret is shown as {@code ••••} everywhere here and its value is changed through a password prompt;
 * it is stored apart from the plain project file (see {@link EnvironmentStore}).
 */
final class EnvironmentsTab extends Tab {

    /** Editable row; the table works on these and the store only sees the result of Save. */
    static final class Row {
        final SimpleStringProperty key = new SimpleStringProperty("");
        final SimpleStringProperty value = new SimpleStringProperty("");
        final SimpleBooleanProperty secret = new SimpleBooleanProperty(false);
    }

    private final EnvironmentStore store;
    private final java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup;
    private final ListView<String> names = new ListView<>();
    private final ObservableList<Row> rows = FXCollections.observableArrayList(r -> new javafx.beans.Observable[] {r.secret});
    private final TableView<Row> table = new TableView<>(rows);
    private final Label status = new Label();
    private final Button save = new Button("Save");
    private String editing;
    private boolean syncing;

    EnvironmentsTab(EnvironmentStore store) { this(store, () -> java.util.concurrent.CompletableFuture.completedFuture(null)); }
    EnvironmentsTab(EnvironmentStore store, java.util.function.Supplier<java.util.concurrent.CompletableFuture<java.nio.file.Path>> backup) {
        super("Environments"); this.backup = backup;
        setClosable(false);
        this.store = store;

        names.setPlaceholder(Ui.placeholder("No environments yet. Click New."));
        Button add = new Button("New");
        Button rename = new Button("Rename");
        Button delete = new Button("Delete");
        add.setOnAction(a -> promptNew());
        rename.setOnAction(a -> promptRename());
        delete.setOnAction(a -> promptDelete());
        FlowPane nameButtons = new FlowPane(6, 6, add, rename, delete);
        VBox left = new VBox(6, new Label("Environments"), names, nameButtons);
        VBox.setVgrow(names, Priority.ALWAYS);
        left.setPadding(new Insets(6));

        table.setEditable(true);
        rows.addListener((javafx.collections.ListChangeListener<Row>) c -> {
            while (c.next()) {
                if (c.wasUpdated()) {
                    table.refresh();        // the Secret box changed: the value cell shows the mask or the value
                }
            }
        });
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(Ui.placeholder("Select an environment, then add variables."));
        TableColumn<Row, String> keyCol = new TableColumn<>("Key");
        keyCol.setCellValueFactory(c -> c.getValue().key);
        keyCol.setCellFactory(TextFieldTableCell.forTableColumn());
        keyCol.setOnEditCommit(e -> e.getRowValue().key.set(e.getNewValue().strip()));
        keyCol.setPrefWidth(200);
        TableColumn<Row, String> valueCol = new TableColumn<>("Value");
        valueCol.setCellValueFactory(c -> c.getValue().value);
        valueCol.setCellFactory(col -> new ValueCell());
        valueCol.setPrefWidth(380);
        TableColumn<Row, Boolean> secretCol = new TableColumn<>("Secret");
        secretCol.setCellValueFactory(c -> c.getValue().secret);
        secretCol.setCellFactory(CheckBoxTableCell.forTableColumn(secretCol));
        secretCol.setEditable(true);
        secretCol.setPrefWidth(80);
        secretCol.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        table.getColumns().addAll(List.of(keyCol, valueCol, secretCol));

        Button addVar = new Button("Add variable");
        Button removeVar = new Button("Remove variable");
        addVar.setOnAction(a -> {
            if (editing != null) {
                rows.add(new Row());
            }
        });
        removeVar.setOnAction(a -> {
            Row sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) {
                rows.remove(sel);
            }
        });
        save.setDefaultButton(false);
        save.getStyleClass().add("button-primary");
        save.setOnAction(a -> saveCurrent());
        Button exportJson = new Button("Copy export (no secrets)");
        exportJson.setTooltip(new javafx.scene.control.Tooltip(
                "Copies all environments as JSON; secret values are left out"));
        exportJson.setOnAction(a -> {
            Ui.copyToClipboard(store.exportJson());
            status.setText("Copied a JSON export without secret values.");
        });
        Label notSaved = Ui.notSavedNotice("Changes to environments", "a project file with environments");
        Ui.showNotSaved(notSaved, store.savingSuspended());     // decided while the project was opened
        FlowPane varButtons = new FlowPane(6, 6, addVar, removeVar, save, exportJson);
        varButtons.setAlignment(Pos.CENTER_LEFT);
        status.setWrapText(true);
        Label hint = Ui.hint("Use {{key}} in Requester or Fuzzer, then pick the environment in that tab to substitute. "
                + "Secret values are masked here and kept out of the plain project file and exports.");
        VBox right = new VBox(6, notSaved, hint, table, varButtons, status);
        VBox.setVgrow(table, Priority.ALWAYS);
        right.setPadding(new Insets(6));

        SplitPane split = new SplitPane(left, right);
        split.setDividerPositions(0.25);
        setContent(new BorderPane(split));

        names.getSelectionModel().selectedItemProperty().addListener((o, old, name) -> {
            if (!syncing) {
                load(name);
            }
        });
        store.onChange(() -> javafx.application.Platform.runLater(this::reloadNames));
        reloadNames();
    }

    private void reloadNames() {
        String keep = editing;
        syncing = true;
        try {
            names.getItems().setAll(store.names());
            if (keep != null && names.getItems().contains(keep)) {
                names.getSelectionModel().select(keep);
            } else if (keep != null) {
                load(null);
            }
        } finally {
            syncing = false;
        }
    }

    private void load(String name) {
        editing = name;
        rows.clear();
        if (name == null) {
            return;
        }
        EnvironmentStore.Environment env = store.get(name);
        if (env == null) {
            editing = null;
            return;
        }
        for (EnvironmentStore.Variable v : env.variables()) {
            Row r = new Row();
            r.key.set(v.key());
            r.value.set(v.value());
            r.secret.set(v.secret());
            rows.add(r);
        }
        status.setText("");
    }

    private void saveCurrent() {
        if (editing == null) {
            status.setText("Select or create an environment first.");
            return;
        }
        List<EnvironmentStore.Variable> vars = new ArrayList<>();
        for (Row r : rows) {
            if (r.key.get().isBlank() && r.value.get().isEmpty()) {
                continue;   // an untouched blank row
            }
            vars.add(new EnvironmentStore.Variable(r.key.get().strip(), r.value.get(), r.secret.get()));
        }
        try {
            store.put(new EnvironmentStore.Environment(editing, vars));
            status.setText("Saved \"" + editing + "\" (" + vars.size() + " variables).");
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
        }
    }

    private void promptNew() {
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog());
        dialog.setTitle("New environment");
        dialog.setHeaderText(null);
        dialog.setContentText("Name:");
        dialog.showAndWait().ifPresent(entered -> {
            String name = EnvironmentStore.normalizeName(entered);
            if (name == null) {
                Ui.showAlert(Alert.AlertType.WARNING,
                        "Enter a name of 1 to " + EnvironmentStore.MAX_NAME_LENGTH + " characters.");
            } else if (store.get(name) != null) {
                Ui.showAlert(Alert.AlertType.WARNING, "An environment named \"" + name + "\" already exists.");
            } else {
                editing = name;
                store.put(new EnvironmentStore.Environment(name, List.of()));
                names.getSelectionModel().select(name);
            }
        });
    }

    private void promptRename() {
        String current = names.getSelectionModel().getSelectedItem();
        if (current == null) {
            return;
        }
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog(current));
        dialog.setTitle("Rename environment");
        dialog.setHeaderText(null);
        dialog.setContentText("New name:");
        dialog.showAndWait().ifPresent(entered -> {
            editing = null;
            String target = EnvironmentStore.normalizeName(entered);
            if (!store.rename(current, entered)) {
                Ui.showAlert(Alert.AlertType.WARNING, "Could not rename: the name is invalid or already used.");
                editing = current;
            } else {
                editing = target;
                names.getSelectionModel().select(target);
            }
        });
    }

    private void promptDelete() {
        String current = names.getSelectionModel().getSelectedItem();
        if (current == null) {
            return;
        }
        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                "Delete the environment \"" + current + "\" and its variables?", ButtonType.OK, ButtonType.CANCEL);
        confirm.setHeaderText(null);
        if (confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) {
            BackupActions.run(getContent(), backup, () -> {
                editing = null; store.delete(current); rows.clear();
            });
        }
    }

    /** Value cell: plain text is edited in place; a secret shows the mask and is changed in a password prompt. */
    private final class ValueCell extends TableCell<Row, String> {
        private Row rowOrNull() {
            return getTableRow() == null ? null : getTableRow().getItem();
        }

        @Override
        public void startEdit() {
            Row row = rowOrNull();
            if (row != null && row.secret.get()) {
                Platform.runLater(() -> {
                    table.edit(-1, null);       // nothing is edited in place, and the next double-click counts again
                    promptSecret(row);
                });
                return;
            }
            super.startEdit();
            if (!isEditing()) {
                return;
            }
            setText(null);
            javafx.scene.control.TextField field = new javafx.scene.control.TextField(getItem());
            field.setOnAction(e -> commitEdit(field.getText()));
            field.focusedProperty().addListener((o, was, is) -> {
                if (!is && isEditing()) {
                    commitEdit(field.getText());
                }
            });
            setGraphic(field);
            field.requestFocus();
            field.selectAll();
        }

        @Override
        public void commitEdit(String newValue) {
            super.commitEdit(newValue);
            Row row = rowOrNull();
            if (row != null) {
                row.value.set(newValue);
            }
            setGraphic(null);
            updateItem(newValue, false);
        }

        @Override
        public void cancelEdit() {
            super.cancelEdit();
            setGraphic(null);
            updateItem(getItem(), false);
        }

        @Override
        protected void updateItem(String item, boolean empty) {
            super.updateItem(item, empty);
            Row row = rowOrNull();
            if (empty || row == null) {
                setText(null);
                setGraphic(null);
            } else if (!isEditing()) {
                setText(row.secret.get() ? EnvironmentStore.MASK : item);
                setGraphic(null);
            }
        }
    }

    private void promptSecret(Row row) {
        Dialog<String> dialog = Ui.styleDialog(new Dialog<>());
        dialog.setTitle("Secret value");
        dialog.setHeaderText("Enter the secret value for \"" + row.key.get() + "\" (it stays masked).");
        PasswordField field = new PasswordField();
        field.setPromptText("new value");
        dialog.getDialogPane().setContent(field);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(b -> b == ButtonType.OK ? field.getText() : null);
        dialog.showAndWait().ifPresent(v -> {
            row.value.set(v);
            table.refresh();
        });
    }
}
