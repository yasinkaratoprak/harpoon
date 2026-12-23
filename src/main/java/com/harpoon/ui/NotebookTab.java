package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Notebook;
import com.harpoon.core.RawHttp;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;

import java.util.function.Consumer;

/** Notebook'a kaydedilen istek/yanıtlar: solda başlıklar, sağda not ve ayrıntılar. */
final class NotebookTab extends Tab {

    private final Notebook notebook;
    private final Consumer<Entry> sendToRequester;
    private final ListView<Notebook.Saved> list = new ListView<>();
    private final TextField title = new TextField();
    private final TextArea note = new TextArea();
    private final BodyPane request = new BodyPane(false);
    private final BodyPane response = new BodyPane(false);
    private final com.harpoon.core.TagStore tags;
    private final TagFilterBar tagFilter;
    private final Ui.DraftText titleDraft = new Ui.DraftText(title);
    private final Ui.DraftText noteDraft = new Ui.DraftText(note);
    /** The item the detail pane shows (0 = none), and whether the list is being refilled right now. */
    private long shownId;
    private boolean refreshing;
    private final javafx.scene.layout.FlowPane chips = new javafx.scene.layout.FlowPane(6, 4);

    NotebookTab(Notebook notebook, Consumer<Entry> sendToRequester) {
        this(notebook, sendToRequester, com.harpoon.core.TagStore.inMemory());
    }

    /** @param tags History ve Site Map ile paylaşılan etiket/yer imi deposu */
    NotebookTab(Notebook notebook, Consumer<Entry> sendToRequester, com.harpoon.core.TagStore tags) {
        super("Notebook");
        this.tags = tags;
        this.tagFilter = new TagFilterBar(tags);
        setClosable(false);
        this.notebook = notebook;
        this.sendToRequester = sendToRequester;

        list.setCellFactory(lv -> savedCell(tags));
        list.setPlaceholder(Ui.placeholder("No saved items in Notebook yet. Right-click any request and choose 'Save to Notebook'."));
        list.getSelectionModel().selectedItemProperty().addListener((o, old, s) -> {
            if (!refreshing) {
                show(s);
            }
        });

        title.setEditable(true);
        title.setPromptText("Custom title for this saved request…");
        note.setWrapText(true);
        note.setPrefRowCount(4);

        Button saveNote = new Button("Save title & note");
        saveNote.getStyleClass().add("button-primary");
        saveNote.setOnAction(a -> {
            Notebook.Saved s = list.getSelectionModel().getSelectedItem();
            if (s != null) {
                notebook.updateTitleAndNote(s.id(), title.getText(), note.getText());
            }
        });
        title.setOnAction(a -> saveNote.fire());
        Button toRequester = new Button("Send to Requester");
        toRequester.setOnAction(a -> {
            Notebook.Saved s = list.getSelectionModel().getSelectedItem();
            if (s != null) {
                sendToRequester.accept(s.entry());
            }
        });
        Button delete = new Button("Delete");
        delete.getStyleClass().add("button-danger");
        delete.setOnAction(a -> {
            Notebook.Saved s = list.getSelectionModel().getSelectedItem();
            if (s != null) {
                notebook.remove(s.id());
            }
        });

        Button editTags = new Button("Tags…");
        editTags.setOnAction(a -> {
            Notebook.Saved s = list.getSelectionModel().getSelectedItem();
            if (s != null) {
                TagEditor.show(getTabPane() == null ? null : getTabPane().getScene().getWindow(), tags,
                        com.harpoon.core.TagStore.keyFor(s), s.title());
            }
        });
        Button star = new Button("★ Bookmark");
        star.setOnAction(a -> {
            Notebook.Saved s = list.getSelectionModel().getSelectedItem();
            if (s != null) {
                tags.toggleBookmark(com.harpoon.core.TagStore.keyFor(s));
            }
        });
        javafx.scene.layout.FlowPane actions = new javafx.scene.layout.FlowPane(8, 6, saveNote, toRequester, editTags, star, delete);
        VBox top = new VBox(4, new Label("Title (editable)"), title, new Label("Note"), note, chips, actions);
        top.setPadding(new Insets(6));

        BorderPane detail = new BorderPane(new SplitPane(Ui.titled("Request", request), Ui.titled("Response", response)));
        detail.setTop(top);

        tagFilter.setOnChange(this::refresh);
        VBox listBox = new VBox(4, tagFilter, list);
        VBox.setVgrow(list, javafx.scene.layout.Priority.ALWAYS);
        listBox.setPadding(new Insets(4));
        SplitPane main = new SplitPane(listBox, detail);
        main.setDividerPositions(0.3);
        setContent(main);

        // Ekleme, silme ya da not değişikliğinde listeyi tazele (kanca başka iş parçacığından da gelebilir).
        notebook.onChange(() -> Platform.runLater(this::refresh));
        tags.onChange(() -> Platform.runLater(() -> {
            list.refresh();
            showChips(list.getSelectionModel().getSelectedItem());
        }));
        refresh();
    }

    /** Listeyi Notebook'daki güncel kayıtlarla yeniler; seçili kayıt varsa seçili kalır. */
    void refresh() {
        Notebook.Saved cur = list.getSelectionModel().getSelectedItem();
        refreshing = true;      // refilling the list drops and restores the selection: do not redraw for that
        try {
            list.getSelectionModel().clearSelection();
            list.getItems().setAll(notebook.all().stream()
                    .filter(s -> tagFilter.test(com.harpoon.core.TagStore.keyFor(s))).toList());
            if (cur != null) {
                for (Notebook.Saved s : list.getItems()) {
                    if (s.id() == cur.id()) {
                        list.getSelectionModel().select(s);
                        break;
                    }
                }
            }
        } finally {
            refreshing = false;
        }
        show(list.getSelectionModel().getSelectedItem());
    }

    private void showChips(Notebook.Saved s) {
        chips.getChildren().clear();
        if (s == null) {
            return;
        }
        for (String t : tags.tagsOf(com.harpoon.core.TagStore.keyFor(s))) {
            chips.getChildren().add(TagEditor.chip(t, tags.colour(t), null));
        }
    }

    private void show(Notebook.Saved s) {
        showChips(s);
        boolean sameItem = s != null && s.id() == shownId;
        shownId = s == null ? 0 : s.id();
        if (s == null) {
            title.clear();
            note.clear();
            request.clear();
            response.clear();
            return;
        }
        Entry e = s.entry();
        titleDraft.show(s.title(), sameItem);
        noteDraft.show(s.note(), sameItem);
        if (sameItem) {
            return;     // the saved exchange itself never changes: keep the scroll position of the panes
        }
        if (e.request() != null) {
            var rv = RawHttp.toView(e.request(), false);
            request.showHeadAndBody(rv.text(), rv.bodyCharset());
        } else {
            request.clear();
        }
        if (e.response() == null) {
            response.showPlain("(no response received)");
        } else {
            var resV = RawHttp.toView(e.response(), true);
            response.showView(resV);
        }
    }

    private static ListCell<Notebook.Saved> savedCell(com.harpoon.core.TagStore tags) {
        return new ListCell<>() {
            @Override
            protected void updateItem(Notebook.Saved item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    return;
                }
                com.harpoon.core.TagStore.Key key = com.harpoon.core.TagStore.keyFor(item);
                java.util.Set<String> t = tags.tagsOf(key);
                setText((tags.isBookmarked(key) ? "★ " : "") + "#" + item.id() + "  " + item.title()
                        + (t.isEmpty() ? "" : "   [" + String.join(", ", t) + "]"));
            }
        };
    }
}
