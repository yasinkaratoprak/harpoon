package com.harpoon.ui;

import com.harpoon.core.TagStore;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/**
 * "★ Bookmarks only" plus a tag dropdown; combines with whatever other filter a list already has. The dropdown
 * follows the {@link TagStore}, so a tag created anywhere is offered here at once.
 */
final class TagFilterBar extends FlowPane {

    static final String ANY = "Any tag";

    private final TagStore store;
    private final CheckBox bookmarksOnly = new CheckBox("★ Bookmarks only");
    private final ComboBox<String> tag = new ComboBox<>();
    private final Label notSaved = new Label("⚠ Tags are not being saved");
    private Runnable onChange = () -> { };

    TagFilterBar(TagStore store) {
        super(8, 4);
        this.store = store;
        bookmarksOnly.setMinWidth(Region.USE_PREF_SIZE);
        tag.setMinWidth(Region.USE_PREF_SIZE);
        refreshTags();
        tag.setValue(ANY);
        bookmarksOnly.setOnAction(a -> onChange.run());
        tag.valueProperty().addListener((o, was, now) -> onChange.run());
        setAlignment(Pos.CENTER_LEFT);
        notSaved.setMinWidth(Region.USE_PREF_SIZE);
        notSaved.getStyleClass().add("status-warn");
        notSaved.setTooltip(new Tooltip("tags.db could not be read. The file was left as it is; tags and bookmarks changed "
                + "now are lost when Harpoon closes. Open the project again once the file is readable."));
        getChildren().addAll(bookmarksOnly, Ui.labeled("Tag:", tag), notSaved);
        WeakReference<TagFilterBar> self = new WeakReference<>(this);
        store.onChange(() -> Platform.runLater(() -> {
            TagFilterBar bar = self.get();
            if (bar != null) {
                bar.refreshTags();
                bar.onChange.run();
            }
        }));
    }

    void setOnChange(Runnable r) {
        onChange = r == null ? () -> { } : r;
    }

    CheckBox bookmarksOnly() {
        return bookmarksOnly;
    }

    ComboBox<String> tag() {
        return tag;
    }

    /** True when the item passes the bookmark and tag conditions (both off: everything passes). */
    boolean test(TagStore.Key key) {
        if (bookmarksOnly.isSelected() && !store.isBookmarked(key)) {
            return false;
        }
        String t = tag.getValue();
        return t == null || ANY.equals(t) || store.hasTag(key, t);
    }

    Predicate<TagStore.Key> predicate() {
        return this::test;
    }

    private void refreshTags() {
        Ui.showNotSaved(notSaved, store.savingSuspended());
        String keep = tag.getValue();
        List<String> items = new ArrayList<>();
        items.add(ANY);
        store.tags().forEach(d -> items.add(d.name()));
        tag.getItems().setAll(items);
        tag.setValue(keep != null && items.contains(keep) ? keep : ANY);
    }
}
