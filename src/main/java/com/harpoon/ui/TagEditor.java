package com.harpoon.ui;

import com.harpoon.core.TagStore;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Window;

import java.util.List;

/**
 * Tag chip editor and bookmark star for one item, shared by History, Site Map and Notebook. Changes go straight
 * into the {@link TagStore}; a new tag can be typed and is created on the fly. Tags are shown as outlined chips so
 * they read differently from the Logger's colour highlight and note.
 */
final class TagEditor {

    private TagEditor() {
    }

    static void show(Window owner, TagStore store, TagStore.Key key, String what) {
        Dialog<Void> d = create(store, key, what);
        if (owner != null) {
            d.initOwner(owner);
        }
        d.showAndWait();
    }

    static Dialog<Void> create(TagStore store, TagStore.Key key, String what) {
        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Tags");
        dialog.setHeaderText("Tags for " + what);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        FlowPane chips = new FlowPane(6, 6);
        chips.setPrefWrapLength(420);
        Label error = new Label();
        error.setWrapText(true);
        ComboBox<String> input = new ComboBox<>();
        input.setEditable(true);
        input.setPromptText("tag name");
        input.setPrefWidth(200);
        Button add = new Button("Add tag");
        add.setMinWidth(Region.USE_PREF_SIZE);
        CheckBox star = new CheckBox("★ Bookmarked");
        star.setSelected(store.isBookmarked(key));
        star.setOnAction(a -> store.setBookmarked(key, star.isSelected()));

        Runnable[] refresh = new Runnable[1];
        refresh[0] = () -> {
            chips.getChildren().clear();
            for (String t : store.tagsOf(key)) {
                chips.getChildren().add(chip(t, store.colour(t), () -> {
                    store.removeTag(key, t);
                    refresh[0].run();
                }));
            }
            if (chips.getChildren().isEmpty()) {
                chips.getChildren().add(Ui.hint("No tags yet."));
            }
            input.getItems().setAll(store.tags().stream().map(TagStore.TagDef::name)
                    .filter(n -> !store.tagsOf(key).contains(n)).toList());
        };
        Runnable addTyped = () -> {
            String typed = input.getEditor().getText();
            if (typed == null || typed.isBlank()) {
                typed = input.getValue();
            }
            try {
                store.addTag(key, typed);
                error.setText("");
                input.getEditor().clear();
                input.setValue(null);
                refresh[0].run();
            } catch (IllegalArgumentException e) {
                error.setText(e.getMessage());
            }
        };
        add.setOnAction(a -> addTyped.run());
        input.getEditor().setOnAction(a -> addTyped.run());
        refresh[0].run();

        HBox addRow = new HBox(6, input, add);
        addRow.setAlignment(Pos.CENTER_LEFT);
        VBox content = new VBox(8, chips, addRow, error, star);
        content.setPadding(new Insets(4));
        dialog.getDialogPane().setContent(content);
        Ui.styleDialog(dialog);
        dialog.setResultConverter(b -> null);
        return dialog;
    }

    /** An outlined chip: tag name and a remove button. */
    static Node chip(String name, String colour, Runnable onRemove) {
        Label text = new Label(name);
        text.setMinWidth(Region.USE_PREF_SIZE);
        HBox box = new HBox(4, text);
        if (onRemove != null) {
            Button x = new Button("×");
            x.setMinWidth(Region.USE_PREF_SIZE);
            x.setOnAction(a -> onRemove.run());
            box.getChildren().add(x);
        }
        box.setAlignment(Pos.CENTER_LEFT);
        box.setPadding(new Insets(1, 6, 1, 8));
        box.setStyle("-fx-border-color: " + colour + "; -fx-border-radius: 10; -fx-background-radius: 10;");
        return box;
    }

    /** "Tags…" and "Toggle bookmark" items for a context menu over the item {@code key} returns. */
    static List<MenuItem> menuItems(TagStore store, java.util.function.Supplier<TagStore.Key> key,
                                    java.util.function.Supplier<String> what, Node anchor) {
        MenuItem tags = new MenuItem("Tags…");
        tags.setOnAction(a -> {
            TagStore.Key k = key.get();
            if (k != null) {
                show(anchor.getScene() == null ? null : anchor.getScene().getWindow(), store, k, what.get());
            }
        });
        MenuItem bookmark = new MenuItem("Toggle bookmark ★");
        bookmark.setOnAction(a -> {
            TagStore.Key k = key.get();
            if (k != null) {
                store.toggleBookmark(k);
            }
        });
        return List.of(tags, bookmark);
    }
}
