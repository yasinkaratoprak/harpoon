package com.harpoon.ui;

import com.harpoon.core.CollectionRunner;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.RequesterCollections;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Spinner;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Saved Requester collections: create, rename, reorder and delete collections and the requests in them, open a
 * request in a new Requester tab, and run a whole collection one request at a time or with a bounded number in
 * flight. The data and the run logic live in {@link RequesterCollections} and {@link CollectionRunner}. A run only
 * sends to hosts that are in scope and can be cancelled.
 */
final class CollectionsTab extends Tab {

    /** Tree node: a collection ({@code tab == -1}) or one request in it. */
    record Ref(int collection, int tab, String label) {
        @Override
        public String toString() {
            return label;
        }
    }

    private final Engine engine;
    private final RequesterCollections store;
    private final java.util.function.BiConsumer<Entry, RequesterCollections.Tab> openInRequester;
    private final TreeView<Ref> tree = new TreeView<>();
    private final ComboBox<CollectionRunner.Mode> mode = new ComboBox<>();
    private final Spinner<Integer> concurrency = new Spinner<>(1, CollectionRunner.MAX_CONCURRENCY, 3);
    private final Button run = new Button("Run collection");
    private final Button cancel = new Button("Cancel");
    private final Label status = new Label();
    private final Label notSaved = Ui.notSavedNotice("Changes to collections", "requester.db");
    private final ObservableList<String[]> results = FXCollections.observableArrayList();
    private final TableView<String[]> resultTable = new TableView<>();
    /** The collections in the tree, in its order. */
    private List<String> shownNames = List.of();
    private CollectionRunner.Handle running;

    CollectionsTab(Engine engine, Consumer<Entry> openInRequester) {
        this(engine, (Entry e, RequesterCollections.Tab saved) -> openInRequester.accept(e));
    }

    /** @param openInRequester gets the request and the saved tab, so the new Requester tab can restore its toggles */
    CollectionsTab(Engine engine, java.util.function.BiConsumer<Entry, RequesterCollections.Tab> openInRequester) {
        super("Collections");
        this.engine = engine;
        this.store = engine.requesterCollections;
        this.openInRequester = openInRequester;
        setClosable(false);

        tree.setShowRoot(false);
        tree.setRoot(new TreeItem<>(new Ref(-1, -1, "")));
        tree.setCellFactory(t -> new javafx.scene.control.TreeCell<>() {
            @Override
            protected void updateItem(Ref item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        });
        tree.setOnMouseClicked(e -> {
            if (e.getClickCount() == 2) {
                openSelected();
            }
        });

        Button newCollection = new Button("New collection");
        Button rename = new Button("Rename");
        Button delete = new Button("Delete");
        Button up = new Button("Move up");
        Button down = new Button("Move down");
        Button duplicate = new Button("Duplicate tab");
        Button open = new Button("Open in Requester");
        newCollection.setOnAction(a -> {
            prompt("New collection", "Name:", "").ifPresent(name -> selectLater(store.addCollection(name), -1));
        });
        rename.setOnAction(a -> renameSelected());
        delete.setOnAction(a -> deleteSelected());
        up.setOnAction(a -> moveSelected(-1));
        down.setOnAction(a -> moveSelected(1));
        duplicate.setOnAction(a -> {
            Ref r = selected();
            if (r != null && r.tab() >= 0) {
                selectLater(r.collection(), store.duplicateTab(r.collection(), r.tab()));
            }
        });
        open.setOnAction(a -> openSelected());
        FlowPane manage = new FlowPane(6, 6, newCollection, rename, delete, up, down, duplicate, open);
        manage.setAlignment(Pos.CENTER_LEFT);

        mode.getItems().addAll(CollectionRunner.Mode.values());
        mode.setValue(CollectionRunner.Mode.SEQUENTIAL);
        mode.setMinWidth(Region.USE_PREF_SIZE);
        concurrency.setPrefWidth(80);
        concurrency.setMinWidth(Region.USE_PREF_SIZE);
        concurrency.getValueFactory().setValue(3);
        concurrency.disableProperty().bind(mode.valueProperty().isEqualTo(CollectionRunner.Mode.SEQUENTIAL));
        run.getStyleClass().add("button-primary");
        run.setOnAction(a -> runSelected());
        cancel.setDisable(true);
        cancel.setOnAction(a -> {
            if (running != null) {
                running.cancel();
            }
        });
        status.setWrapText(true);
        FlowPane runBar = new FlowPane(8, 6, Ui.labeled("Mode:", mode), Ui.labeled("Max in flight:", concurrency),
                run, cancel, status);
        runBar.setAlignment(Pos.CENTER_LEFT);
        runBar.setRowValignment(VPos.CENTER);

        resultTable.setPlaceholder(Ui.placeholder("Run a collection to see per-request results and timing."));
        Ui.sortable(resultTable, results);
        resultTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        String[] titles = {"Request", "Result", "Status", "Size", "ms", "Note"};
        int[] widths = {200, 90, 70, 80, 70, 320};
        for (int i = 0; i < titles.length; i++) {
            int col = i;
            TableColumn<String[], String> c = new TableColumn<>(titles[i]);
            c.setPrefWidth(widths[i]);
            c.setMinWidth(Region.USE_PREF_SIZE);
            c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(cd.getValue()[col]));
            if (i >= 2 && i <= 4) {     // Status, Size, ms
                Ui.numeric(c);
            }
            resultTable.getColumns().add(c);
        }

        Label hint = Ui.hint("Save a request here from a Requester tab (Collection menu). Double-click a request to open it. "
                + "Runs only send to hosts in scope; saved requests are sent exactly as stored.");
        StackPane saved = Ui.withPlaceholder(tree, "No collections yet. Click New collection, or save a request from Requester.");
        VBox left = new VBox(6, notSaved, hint, saved, manage);
        VBox.setVgrow(saved, Priority.ALWAYS);
        left.setPadding(new Insets(6));
        VBox right = new VBox(6, runBar, resultTable);
        VBox.setVgrow(resultTable, Priority.ALWAYS);
        right.setPadding(new Insets(6));
        SplitPane split = new SplitPane(left, right);
        split.setDividerPositions(0.4);
        setContent(new BorderPane(split));

        store.onChange(() -> Platform.runLater(this::refresh));
        refresh();
    }

    private static Optional<String> prompt(String title, String label, String initial) {
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog(initial));
        dialog.setTitle(title);
        dialog.setHeaderText(null);
        dialog.setContentText(label);
        return dialog.showAndWait();
    }

    private Ref selected() {
        TreeItem<Ref> ti = tree.getSelectionModel().getSelectedItem();
        return ti == null ? null : ti.getValue();
    }

    private void refresh() {
        Ui.showNotSaved(notSaved, store.savingSuspended());
        Ref keep = selected();
        java.util.Set<String> collapsed = new java.util.HashSet<>();
        for (int i = 0; i < shownNames.size(); i++) {
            if (!tree.getRoot().getChildren().get(i).isExpanded()) {
                collapsed.add(shownNames.get(i));
            }
        }
        TreeItem<Ref> root = new TreeItem<>(new Ref(-1, -1, ""));
        List<RequesterCollections.Collection> all = store.collections();
        for (int c = 0; c < all.size(); c++) {
            RequesterCollections.Collection col = all.get(c);
            TreeItem<Ref> item = new TreeItem<>(new Ref(c, -1, col.name() + "  (" + col.tabs().size() + ")"));
            item.setExpanded(!collapsed.contains(col.name()));
            for (int t = 0; t < col.tabs().size(); t++) {
                RequesterCollections.Tab tab = col.tabs().get(t);
                item.getChildren().add(new TreeItem<>(new Ref(c, t, (t + 1) + ". " + tab.name() + "  —  "
                        + RawHttpLine.of(tab.request()))));
            }
            root.getChildren().add(item);
        }
        tree.setRoot(root);
        shownNames = all.stream().map(RequesterCollections.Collection::name).toList();
        if (keep != null) {
            select(keep.collection(), keep.tab());
        }
    }

    private void select(int collection, int tab) {
        TreeItem<Ref> root = tree.getRoot();
        if (collection < 0 || collection >= root.getChildren().size()) {
            return;
        }
        TreeItem<Ref> c = root.getChildren().get(collection);
        TreeItem<Ref> target = tab >= 0 && tab < c.getChildren().size() ? c.getChildren().get(tab) : c;
        tree.getSelectionModel().select(target);
    }

    /** The store notifies on its own change hook (which refreshes); select once that has happened. */
    private void selectLater(int collection, int tab) {
        Platform.runLater(() -> Platform.runLater(() -> select(collection, tab)));
    }

    private void renameSelected() {
        Ref r = selected();
        if (r == null) {
            return;
        }
        if (r.tab() < 0) {
            prompt("Rename collection", "Name:", store.collections().get(r.collection()).name())
                    .ifPresent(name -> store.renameCollection(r.collection(), name));
        } else {
            prompt("Rename request", "Name:", store.collections().get(r.collection()).tabs().get(r.tab()).name())
                    .ifPresent(name -> store.renameTab(r.collection(), r.tab(), name));
        }
    }

    private void deleteSelected() {
        Ref r = selected();
        if (r == null) {
            return;
        }
        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                r.tab() < 0 ? "Delete this collection and all its requests?" : "Delete this saved request?",
                ButtonType.OK, ButtonType.CANCEL);
        confirm.setHeaderText(null);
        if (confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) {
            BackupActions.run(getContent(), engine::backupBeforeDestructive, () -> {
                if (r.tab() < 0) store.deleteCollection(r.collection());
                else store.deleteTab(r.collection(), r.tab());
            });
        }
    }

    private void moveSelected(int delta) {
        Ref r = selected();
        if (r == null) {
            return;
        }
        if (r.tab() < 0) {
            selectLater(store.moveCollection(r.collection(), delta), -1);
        } else {
            selectLater(r.collection(), store.moveTab(r.collection(), r.tab(), delta));
        }
    }

    private void openSelected() {
        Ref r = selected();
        if (r == null || r.tab() < 0) {
            return;
        }
        RequesterCollections.Tab t = store.collections().get(r.collection()).tabs().get(r.tab());
        String[] first = RawHttpLine.of(t.request()).split(" ", 3);
        openInRequester.accept(new Entry(0, System.currentTimeMillis(), t.tls(), t.host(), t.port(),
                first.length > 0 ? first[0] : "GET", first.length > 1 ? first[1] : "/", 0, t.request(), null, 0), t);
    }

    private void runSelected() {
        Ref r = selected();
        if (r == null) {
            status.setText("Select a collection first.");
            return;
        }
        List<RequesterCollections.Tab> tabs = store.collections().get(r.collection()).tabs();
        results.clear();
        for (RequesterCollections.Tab t : tabs) {
            results.add(new String[] {t.name(), "waiting", "", "", "", ""});
        }
        run.setDisable(true);
        cancel.setDisable(false);
        status.setText("Running " + tabs.size() + " request(s)…");
        boolean parallel = mode.getValue() == CollectionRunner.Mode.PARALLEL;
        int cap = concurrency.getValue();
        running = CollectionRunner.run(tabs, mode.getValue(), cap,
                // a tab saved with a pipeline stage on is replayed through the pipeline, like its Requester tab sent it
                t -> t.usesPipeline() ? engine.pipeline.asSender(com.harpoon.core.RequestPipeline.Source.REQUESTER, t.options())
                        : t.applySessionRules() ? engine.senderFor(com.harpoon.core.ScopeGuard.Source.REQUESTER)
                        : engine.upstreamFor(com.harpoon.core.ScopeGuard.Source.REQUESTER),
                host -> !engine.scope.isEmpty() && engine.scope.contains(host),
                res -> Platform.runLater(() -> Ui.replaceRow(resultTable, results, res.index(), new String[] {res.name(), res.state().name(),
                        res.state() == CollectionRunner.State.OK ? Integer.toString(res.status()) : "",
                        res.state() == CollectionRunner.State.OK ? Integer.toString(res.length()) : "",
                        Long.toString(res.millis()), res.message() == null ? "" : res.message()})));
        running.done().thenRun(() -> Platform.runLater(() -> {
            run.setDisable(false);
            cancel.setDisable(true);
            status.setText(running.isCancelled() ? "Cancelled." : "Done" + (parallel ? " (up to " + cap + " at once)." : "."));
        }));
    }

    /** First line of a request, for display ("GET /x HTTP/1.1" cut to method and path). */
    private static final class RawHttpLine {
        static String of(byte[] request) {
            String line = com.harpoon.core.RawHttp.firstLine(request);
            String[] parts = line.split(" ", 3);
            return parts.length >= 2 ? parts[0] + " " + parts[1] : line;
        }
    }
}
