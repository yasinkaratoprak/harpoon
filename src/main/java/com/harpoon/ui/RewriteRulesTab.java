package com.harpoon.ui;

import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRules;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.CheckBoxTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.function.Function;

/**
 * Proxy'den geçen istek/yanıt metnine regex ile otomatik düzenleme uygulayan kuralları yönetir. 
 */
final class RewriteRulesTab extends Tab {

    private final RewriteRules rules;
    private final ObservableList<RewriteRule> items = FXCollections.observableArrayList();
    private final TableView<RewriteRule> table = new TableView<>(items);

    RewriteRulesTab(RewriteRules rules) {
        super("Rewrite Rules");
        this.rules = rules;
        setClosable(false);
        items.setAll(rules.rules());

        TableColumn<RewriteRule, Boolean> enabledCol = new TableColumn<>("Enabled");
        enabledCol.setPrefWidth(72);
        enabledCol.setCellValueFactory(cd -> {
            RewriteRule r = cd.getValue();
            SimpleBooleanProperty p = new SimpleBooleanProperty(r.isEnabled());
            p.addListener((o, old, v) -> r.setEnabled(v));
            return p;
        });
        enabledCol.setCellFactory(CheckBoxTableCell.forTableColumn(enabledCol));
        table.getColumns().add(enabledCol);
        table.getColumns().add(column("Target", 80, r -> r.target().label()));
        table.getColumns().add(column("Match", 300, RewriteRule::matchRegex));
        table.getColumns().add(column("Replace", 300, RewriteRule::replacement));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No rewrite rules defined yet. Add a regex rule above."));

        CheckBox active = new CheckBox("Enabled");
        active.setSelected(true);
        ComboBox<RewriteRule.Target> target =
                new ComboBox<>(FXCollections.observableArrayList(RewriteRule.Target.values()));
        target.setCellFactory(cb -> targetCell());
        target.setButtonCell(targetCell());
        target.getSelectionModel().selectFirst();
        TextField regex = new TextField();
        regex.setPromptText("Match (regex), e.g. User-Agent: .*");
        TextField replacement = new TextField();
        replacement.setPromptText("Replacement, e.g. User-Agent: Harpoon ($1 group reference)");
        HBox.setHgrow(regex, Priority.ALWAYS);
        HBox.setHgrow(replacement, Priority.ALWAYS);

        Button add = new Button("Add");
        Runnable doAdd = () -> {
            if (regex.getText().isEmpty()) {
                return;
            }
            rules.add(new RewriteRule(active.isSelected(), target.getValue(),
                    regex.getText(), replacement.getText()));
            reload();
            regex.clear();
            replacement.clear();
        };
        add.setOnAction(a -> doAdd.run());
        regex.setOnAction(a -> doAdd.run());
        replacement.setOnAction(a -> doAdd.run());

        Button remove = new Button("Remove selected");
        remove.setOnAction(a -> {
            RewriteRule sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) {
                rules.remove(sel);
                reload();
            }
        });

        HBox addBar = new HBox(8, active, target, regex, replacement, add, remove);
        addBar.setPadding(new Insets(8));
        addBar.setAlignment(Pos.CENTER_LEFT);

        Label hint = Ui.hint("The regex uses Java syntax and runs over the full message text (headers + body). "
                + "Rules are applied in order; an invalid regex is silently skipped.");
        VBox top = new VBox(4, addBar, hint);

        BorderPane root = new BorderPane(table);
        root.setTop(top);
        BorderPane.setMargin(table, new Insets(0, 8, 8, 8));
        VBox.setMargin(hint, new Insets(0, 8, 4, 8));
        setContent(root);
    }

    private void reload() {
        items.setAll(rules.rules());
    }

    private static ListCell<RewriteRule.Target> targetCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(RewriteRule.Target item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static TableColumn<RewriteRule, String> column(String title, double width, Function<RewriteRule, String> f) {
        TableColumn<RewriteRule, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
