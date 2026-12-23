package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import com.harpoon.core.SavedFilters;
import com.harpoon.query.QueryContext;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.ListCell;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.Tooltip;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Predicate;

/** Proxy'den geçen tüm trafiğin tablosu; seçilen kaydın isteğini ve yanıtını gösterir. */
final class HistoryTab extends Tab {
    private final Engine backupEngine;

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final PseudoClass PSEUDO_DROPPED = PseudoClass.getPseudoClass("dropped");

    private final ObservableList<Entry> all = FXCollections.observableArrayList();
    private final FilteredList<Entry> shown = new FilteredList<>(all);
    private final TableView<Entry> table = new TableView<>();
    private final BodyPane request = new BodyPane(false);
    private final BodyPane response = new BodyPane(false);
    private final TextField filter = new TextField();
    private final javafx.scene.control.Label graphqlBadge=new javafx.scene.control.Label();
    private final CheckBox scopeOnly = new CheckBox("In-scope only");
    private final com.harpoon.core.Scope scope;
    private final QueryFilter queryFilter;
    private final TagFilterBar tagFilter;
    private final ComboBox<String> savedFilterCombo = new ComboBox<>();
    private final Button saveFilterButton = new Button("Save filter as…");
    private final Button deleteFilterButton = new Button("Delete filter");
    /** Proje dosyası yüklenene kadar bellekte boş bir küme; yüklenince {@link #attachSavedFilters} değiştirir. */
    private SavedFilters savedFilters = new SavedFilters();
    /** Combo programatik güncellenirken seçim dinleyicisinin filtreyi yeniden uygulamasını engeller. */
    private boolean syncingSavedFilter;
    /** Büyük projelerde History yalnızca en yeni bir pencereyi bellekte tutar; eskileri "Load older" getirir. */
    private final javafx.scene.control.Label windowInfo = new javafx.scene.control.Label();
    private final Button loadOlder = new Button("Load older");
    private final BrowserButton browserButton = new BrowserButton();
    private com.harpoon.core.HistoryStore store;
    /**
     * The window is contiguous: every stored entry with an id at or above {@code olderCursor} (and at or below
     * {@code snapshotMaxId}) is in {@code all}; nothing below the cursor is. "Load older" always continues from the
     * cursor without a database filter, so a filter typed in the box can never leave a hole in the loaded range.
     */
    private long olderCursor = Long.MAX_VALUE;
    /** Stored entries below {@code olderCursor}, i.e. what "Load older" can still bring in. */
    private long olderRemaining;
    /** Newest id the open-time load started from; newer entries arrive only through {@link #add}. 0 = none. */
    private long snapshotMaxId;
    private boolean loadingOlder;
    private int windowRows = com.harpoon.core.HistoryLoader.DEFAULT_WINDOW;
    private long windowBytes = com.harpoon.core.HistoryLoader.DEFAULT_WINDOW_BYTES;

    HistoryTab(Engine engine, Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<String> sendToDecoder, Consumer<String> sendToDiffA, Consumer<String> sendToDiffB,
               Consumer<Entry> sendToInspector, Consumer<Entry> onActiveScan, Consumer<Entry> sendToAccessControl,
               Consumer<Entry> sendToNotebook, Runnable onScopeChanged) {
        this(engine,sendToRequester,sendToFuzzer,sendToDecoder,sendToDiffA,sendToDiffB,
                sendToInspector,onActiveScan,sendToAccessControl,sendToNotebook,onScopeChanged,e -> { });
    }

    HistoryTab(Engine engine, Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<String> sendToDecoder, Consumer<String> sendToDiffA, Consumer<String> sendToDiffB,
               Consumer<Entry> sendToInspector, Consumer<Entry> onActiveScan, Consumer<Entry> sendToAccessControl,
               Consumer<Entry> sendToNotebook, Runnable onScopeChanged, Consumer<Entry> sendToGraphQl) {
        // Proje dosyasına bağlı olmayan, bellek içi bir küme: kayıtlı filtreler yalnızca bu oturumda yaşar.
        this(engine,sendToRequester,sendToFuzzer,sendToDecoder,sendToDiffA,sendToDiffB,
                sendToInspector,onActiveScan,sendToAccessControl,sendToNotebook,onScopeChanged,sendToGraphQl,
                CompletableFuture.completedFuture(new SavedFilters()));
    }

    /** @param loadingSavedFilters bu projenin kayıtlı filtreleri; arka planda okunurken ilgili denetimler pasif kalır */
    HistoryTab(Engine engine, Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<String> sendToDecoder, Consumer<String> sendToDiffA, Consumer<String> sendToDiffB,
               Consumer<Entry> sendToInspector, Consumer<Entry> onActiveScan, Consumer<Entry> sendToAccessControl,
               Consumer<Entry> sendToNotebook, Runnable onScopeChanged, Consumer<Entry> sendToGraphQl,
               CompletableFuture<SavedFilters> loadingSavedFilters) {
        this(engine,sendToRequester,sendToFuzzer,sendToDecoder,sendToDiffA,sendToDiffB,
                sendToInspector,onActiveScan,sendToAccessControl,sendToNotebook,onScopeChanged,sendToGraphQl,
                loadingSavedFilters,null);
    }

    /** @param annotations notlar/renkler (hasNote:, colour: sorguları için); {@code null} ise sorgularda hiç not yok sayılır */
    HistoryTab(Engine engine, Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<String> sendToDecoder, Consumer<String> sendToDiffA, Consumer<String> sendToDiffB,
               Consumer<Entry> sendToInspector, Consumer<Entry> onActiveScan, Consumer<Entry> sendToAccessControl,
               Consumer<Entry> sendToNotebook, Runnable onScopeChanged, Consumer<Entry> sendToGraphQl,
               CompletableFuture<SavedFilters> loadingSavedFilters, Annotations annotations) {
        super("HTTP History");
        this.backupEngine = engine;
        setClosable(false);
        this.scope = engine.scope;
        this.tagFilter = new TagFilterBar(engine.tags);
        this.queryFilter = new QueryFilter(shown, () -> all, QueryContext.of(annotations, engine.scope),
                e -> (!scopeOnly.isSelected() || engine.scope.contains(e.host()))
                        && tagFilter.test(com.harpoon.core.TagStore.history(e.id())));
        tagFilter.setOnChange(() -> {
            applyFilter();
            table.refresh();
        });
        if (annotations != null) {
            // Not/renk değişince "hasNote:"/"colour:" içeren sorgu yeniden uygulanır.
            annotations.onChange(() -> Platform.runLater(() -> {
                if (queryFilter.usesNotes()) {
                    applyFilter();
                }
            }));
        }

        table.getColumns().add(Ui.numeric(column("#", 60, e -> Long.toString(e.id()))));
        table.getColumns().add(column("Time", 80, e -> TIME.format(Instant.ofEpochMilli(e.timeMillis()))));
        table.getColumns().add(column("Method", 70, Entry::method));
        table.getColumns().add(column("Host", 180, e -> e.host() + (e.tls() ? " 🔒" : "")));
        table.getColumns().add(column("URL", 380, Entry::path));
        table.getColumns().add(Ui.numeric(column("Status", 70, e -> e.dropped() ? "DROPPED" : e.status() == 0 ? "-" : Integer.toString(e.status()))));
        table.getColumns().add(Ui.numeric(column("Size", 80, e -> e.response() == null ? "-" : Long.toString(e.responseSize()))));
        table.getColumns().add(Ui.numeric(column("ms", 60, e -> Long.toString(e.durationMillis()))));
        // Etiketler ve yer imi (Annotations'ın renk/notundan ayrı, ek bir katman).
        table.getColumns().add(column("★", 34, e -> engine.tags.isBookmarked(com.harpoon.core.TagStore.history(e.id())) ? "★" : ""));
        table.getColumns().add(column("Tags", 160, e -> String.join(", ", engine.tags.tagsOf(com.harpoon.core.TagStore.history(e.id())))));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.filteredPlaceholder(all, "No HTTP traffic recorded yet. Send your browser through the "
                + "proxy: its address is in Settings, or click Open browser above."));
        SortedList<Entry> sorted = new SortedList<>(shown);
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.setItems(sorted);
        table.setRowFactory(t -> new TableRow<>() {
            @Override
            protected void updateItem(Entry item, boolean empty) {
                super.updateItem(item, empty);
                boolean dropped = !empty && item != null && item.dropped();
                pseudoClassStateChanged(PSEUDO_DROPPED, dropped);
                getStyleClass().remove("row-dropped");
                if (dropped) {
                    getStyleClass().add("row-dropped");
                }
            }
        });

        // Menü öğeleri ve sırası SendToMenu'de tanımlı; yeni hedef eklemek için oraya bakın.
        table.setContextMenu(SendToMenu.forEntry(table, this::selectedEntry)
                .entry(SendToMenu.Destination.GRAPHQL, fullEntry(engine, sendToGraphQl))
                .entry(SendToMenu.Destination.REQUESTER, fullEntry(engine, sendToRequester))
                .entry(SendToMenu.Destination.FUZZER, fullEntry(engine, sendToFuzzer))
                .text(SendToMenu.Destination.DECODER, sendToDecoder)
                .entry(SendToMenu.Destination.INSPECTOR, fullEntry(engine, sendToInspector))
                .entry(SendToMenu.Destination.NOTEBOOK, fullEntry(engine, sendToNotebook))
                .separator()
                .copyUrl().copyAs()
                .separator()
                .text(SendToMenu.Destination.DIFF_A, sendToDiffA)
                .text(SendToMenu.Destination.DIFF_B, sendToDiffB)
                .separator()
                .entry(SendToMenu.Destination.ADD_TO_SCOPE, e -> {
                    engine.scope.add(e.host());
                    onScopeChanged.run();
                    applyFilter();
                })
                .entry(SendToMenu.Destination.ACTIVE_SCAN, "Active scan (selected)", fullEntry(engine, onActiveScan))
                .entry(SendToMenu.Destination.ACCESS_CONTROL, fullEntry(engine, sendToAccessControl))
                .separator()
                .custom(createFindingItem(engine))
                .custom(TagEditor.menuItems(engine.tags, () -> {
                    Entry e = selectedEntry();
                    return e == null ? null : com.harpoon.core.TagStore.history(e.id());
                }, () -> {
                    Entry e = selectedEntry();
                    return e == null ? "" : e.method() + " " + e.host() + e.path();
                }, table).get(0))
                .custom(TagEditor.menuItems(engine.tags, () -> {
                    Entry e = selectedEntry();
                    return e == null ? null : com.harpoon.core.TagStore.history(e.id());
                }, () -> "", table).get(1))
                .build());
        table.getContextMenu().getItems().addAll(
                HarDialogs.exportItem(table, "Export as HAR (selected)…", () -> {
                    Entry selected = selectedEntry();
                    return selected == null ? null : () -> List.of(FullEntries.fullNow(selected));
                }),
                // Tüm geçmiş sayfa sayfa okunup dosyaya akıtılır; hiçbir zaman tamamı belleğe alınmaz.
                HarDialogs.exportAllItem(table, "Export as HAR (all)…", () -> engine.history));
        javafx.scene.control.MenuItem replay = new javafx.scene.control.MenuItem("WebSocket Replay…");
        replay.setOnAction(e -> FullEntries.withFull(selectedEntry(), full -> WebSocketReplayTab.open(engine, this, full)));
        table.getContextMenu().getItems().add(replay);
        javafx.scene.control.MenuItem targetCertificate = new javafx.scene.control.MenuItem("Target certificate…");
        targetCertificate.setOnAction(a -> { Entry e = selectedEntry(); if (e != null && e.tls()) TlsProfilesTab.certificate(engine, this, e.host(), e.port()); });
        table.getContextMenu().getItems().add(targetCertificate);
        table.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (ev.isControlDown() || ev.isMetaDown()) {
                Entry sel = table.getSelectionModel().getSelectedItem();
                if (sel == null) {
                    return;
                }
                if (ev.getCode() == KeyCode.R) {
                    fullEntry(engine, sendToRequester).accept(sel);
                    ev.consume();
                } else if (ev.getCode() == KeyCode.I) {
                    fullEntry(engine, sendToFuzzer).accept(sel);
                    ev.consume();
                }
            }
        });
        table.getSelectionModel().selectedItemProperty().addListener((o, old, e) -> show(e));

        Ui.attachDecoderMenu(request.area(), sendToDecoder);
        Ui.attachDecoderMenu(response.area(), sendToDecoder);

        filter.setPromptText("Filter: host, path, or method — or a query like status>=400 method:POST…");
        QueryFilter.decorate(filter);
        filter.textProperty().addListener((o, old, text) -> {
            applyFilter();
            dropSavedSelectionIfFilterChanged();
        });
        setUpSavedFilters(loadingSavedFilters);
        scopeOnly.setOnAction(a -> applyFilter());
        Button clear = new Button("Clear history");
        clear.setOnAction(a -> {
            Alert confirmation = Ui.alert(Alert.AlertType.CONFIRMATION,
                    "Clear all history? A full project backup (including credentials) is saved locally first.", ButtonType.OK, ButtonType.CANCEL);
            if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
            clear.setDisable(true);
            engine.history.clearAsync().whenComplete((ignored, error) -> Platform.runLater(() -> {
                clear.setDisable(false);
                if (error == null) cleared();
                else Ui.showAlert(Alert.AlertType.ERROR, "Backup or clear failed. History was not cleared if its backup failed.");
            }));
        });
        HBox.setHgrow(filter, Priority.ALWAYS);
        this.store = engine.history;
        loadOlder.setTooltip(new Tooltip("Load the next older requests from the project (up to "
                + com.harpoon.core.HistoryLoader.DEFAULT_WINDOW + " rows or "
                + com.harpoon.core.HistoryLoader.DEFAULT_WINDOW_BYTES / (1024 * 1024)
                + " MiB of messages per step); the filter above then applies to them like to any other row"));
        loadOlder.setOnAction(a -> loadOlderPage());
        loadOlder.setVisible(false);
        loadOlder.setManaged(false);
        windowInfo.getStyleClass().add("hint-label");
        windowInfo.setVisible(false);
        windowInfo.setManaged(false);
        HBox bar = new HBox(8, browserButton, filter, savedFilterCombo, saveFilterButton, deleteFilterButton, scopeOnly, clear);
        graphqlBadge.setWrapText(true);
        bar.setPadding(new Insets(6));
        bar.setAlignment(javafx.geometry.Pos.CENTER_LEFT);

        VBox reqBox = Ui.titled("Request", request);
        VBox resBox = Ui.titled("Response", response);
        SplitPane detail = new SplitPane(reqBox, resBox);
        SplitPane main = new SplitPane(table, detail);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.5);

        BorderPane root = new BorderPane(main);
        tagFilter.setPadding(new Insets(0, 6, 0, 6));
        HBox windowBar = new HBox(8, windowInfo, loadOlder);
        windowBar.setAlignment(javafx.geometry.Pos.CENTER_LEFT);
        windowBar.setPadding(new Insets(0, 6, 0, 6));
        root.setTop(new VBox(4,bar,browserButton.status(),windowBar,tagFilter,queryFilter.hintLabel(),graphqlBadge));
        setContent(root);
    }

    private void applyFilter() {
        queryFilter.apply(filter.getText());
    }

    /** Kapsam dışarıdan değişince (ör. Kapsam sekmesi) filtreyi tazeler. */
    void refreshScopeFilter() {
        applyFilter();
    }

    // ---- Kayıtlı filtreler: proje başına ad -> filtre metni (yalnızca metin; kapsam kutusu dahil değil) ----

    private void setUpSavedFilters(CompletableFuture<SavedFilters> loading) {
        savedFilterCombo.setPromptText("Saved filters");
        // Seçim boşken de istem metni görünsün (setValue(null) sonrası dahil).
        savedFilterCombo.setButtonCell(new ListCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? "Saved filters" : item);
            }
        });
        savedFilterCombo.setPrefWidth(190);
        savedFilterCombo.setMinWidth(Region.USE_PREF_SIZE);
        savedFilterCombo.setTooltip(new Tooltip("Pick a saved filter to apply it"));
        saveFilterButton.setMinWidth(Region.USE_PREF_SIZE);
        saveFilterButton.setTooltip(new Tooltip("Save the current filter text under a name"));
        deleteFilterButton.setMinWidth(Region.USE_PREF_SIZE);
        deleteFilterButton.setTooltip(new Tooltip("Delete the selected saved filter"));
        // Proje dosyası arka planda okunurken denetimler pasif kalır; yarım yüklenmiş liste üzerine yazılmaz.
        savedFilterCombo.setDisable(true);
        saveFilterButton.setDisable(true);
        deleteFilterButton.setDisable(true);

        savedFilterCombo.valueProperty().addListener((o, old, name) -> {
            deleteFilterButton.setDisable(name == null);
            if (syncingSavedFilter || name == null) {
                return;
            }
            String text = savedFilters.get(name);
            if (text != null) {
                // Elle yazmakla aynı yol: metin alanı değişir, applyFilter dinleyicisi satırları süzer.
                filter.setText(text);
            }
        });
        saveFilterButton.setOnAction(a -> promptToSaveFilter());
        deleteFilterButton.setOnAction(a -> promptToDeleteFilter());

        if (loading.isDone() && !loading.isCompletedExceptionally()) {
            attachSavedFilters(loading.join());
        } else {
            loading.whenComplete((store, error) -> Platform.runLater(
                    () -> attachSavedFilters(store != null ? store : new SavedFilters())));
        }
    }

    private void attachSavedFilters(SavedFilters store) {
        savedFilters = store;
        savedFilterCombo.setDisable(false);
        saveFilterButton.setDisable(false);
        refreshSavedFilters(null);
    }

    /** Combo'yu kayıtlı adlarla yeniler; {@code select} verilirse (ve kayıtlıysa) onu seçili yapar. */
    private void refreshSavedFilters(String select) {
        syncingSavedFilter = true;
        try {
            savedFilterCombo.getItems().setAll(savedFilters.names());
            savedFilterCombo.setValue(select == null ? null : savedFilters.nameOf(select));
        } finally {
            syncingSavedFilter = false;
        }
        deleteFilterButton.setDisable(savedFilterCombo.getValue() == null);
    }

    private void promptToSaveFilter() {
        String text = filter.getText().trim();
        if (text.isEmpty()) {
            Ui.showAlert(Alert.AlertType.INFORMATION, "Type a filter first, then save it under a name.");
            return;
        }
        if (SavedFilters.normalizeText(text) == null) {
            Ui.showAlert(Alert.AlertType.WARNING,
                    "The filter is too long to save (limit: " + SavedFilters.MAX_TEXT_LENGTH + " characters).");
            return;
        }
        String selected = savedFilterCombo.getValue();
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog(selected == null ? "" : selected));
        dialog.setTitle("Save filter");
        dialog.setHeaderText(null);
        dialog.setContentText("Filter name:");
        dialog.showAndWait().ifPresent(entered -> {
            if (SavedFilters.normalizeName(entered) == null) {
                Ui.showAlert(Alert.AlertType.WARNING,
                        "Enter a name of 1 to " + SavedFilters.MAX_NAME_LENGTH + " characters.");
                return;
            }
            String existing = savedFilters.nameOf(SavedFilters.normalizeName(entered));
            if (existing == null) saveFilterAs(entered, name -> true);
            else if (confirmOverwrite(existing)) BackupActions.run(getContent(), backupEngine::backupBeforeDestructive,
                    () -> saveFilterAs(entered, name -> true));
        });
    }

    private boolean confirmOverwrite(String existingName) {
        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                "A saved filter named \"" + existingName + "\" already exists. Overwrite it?",
                ButtonType.OK, ButtonType.CANCEL);
        confirm.setTitle("Duplicate filter name");
        confirm.setHeaderText(null);
        return confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK;
    }

    /**
     * Metin alanındaki filtreyi verilen adla kaydeder ve combo'da seçer. Aynı adlı bir kayıt varsa yalnızca
     * {@code confirmOverwrite} (saklanan adı alır) onaylarsa üzerine yazar. Kaydedilmediyse {@code false} döner.
     */
    boolean saveFilterAs(String rawName, Predicate<String> confirmOverwrite) {
        String name = SavedFilters.normalizeName(rawName);
        String text = SavedFilters.normalizeText(filter.getText());
        if (name == null || text == null) {
            return false;
        }
        String existing = savedFilters.nameOf(name);
        if (existing != null && !confirmOverwrite.test(existing)) {
            return false;
        }
        if (!savedFilters.put(name, text)) {
            return false;
        }
        refreshSavedFilters(name);
        return true;
    }

    private void promptToDeleteFilter() {
        String name = savedFilterCombo.getValue();
        if (name == null) {
            return;
        }
        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION,
                "Delete the saved filter \"" + name + "\"?", ButtonType.OK, ButtonType.CANCEL);
        confirm.setTitle("Delete filter");
        confirm.setHeaderText(null);
        if (confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) {
            BackupActions.run(getContent(), backupEngine::backupBeforeDestructive, () -> deleteSavedFilter(name));
        }
    }

    /** Kayıtlı filtreyi siler; metin alanındaki filtre olduğu gibi kalır. */
    boolean deleteSavedFilter(String name) {
        if (!savedFilters.remove(name)) {
            return false;
        }
        refreshSavedFilters(savedFilterCombo.getValue());
        return true;
    }

    /** Metin alanı seçili kayıtlı filtreden ayrılınca (elle düzenlendi) combo seçimini bırakır. */
    private void dropSavedSelectionIfFilterChanged() {
        String name = savedFilterCombo.getValue();
        if (name == null || syncingSavedFilter) {
            return;
        }
        if (filter.getText().trim().equals(savedFilters.get(name))) {
            return;
        }
        syncingSavedFilter = true;
        try {
            savedFilterCombo.setValue(null);
        } finally {
            syncingSavedFilter = false;
        }
    }

    /** "Create finding from this exchange": a manual finding with the selected exchange as evidence. */
    private javafx.scene.control.MenuItem createFindingItem(Engine engine) {
        javafx.scene.control.MenuItem item = new javafx.scene.control.MenuItem("Create finding…");
        item.setOnAction(a -> {
            Entry e = selectedEntry();
            if (e == null) {
                return;
            }
            TextInputDialog dialog = Ui.styleDialog(new TextInputDialog(e.method() + " " + e.path()));
            dialog.setTitle("Create finding");
            dialog.setHeaderText("The selected exchange is kept as immutable evidence.");
            dialog.setContentText("Title:");
            // Kanıt tam mesajla saklanır (pencere satırı yalnızca önizlemedir).
            dialog.showAndWait().ifPresent(title -> FullEntries.withFull(e, full -> engine.findings.createFromExchange(full, title,
                    com.harpoon.core.Severity.MEDIUM, "")));
        });
        return item;
    }

    /** The project's rows were deleted; those a loader has read already must not come back. */
    void cleared() {
        all.clear();
        olderRemaining = 0;
        olderCursor = 0;        // every stored id is above it, so prependOlder skips the late rows
        updateWindowInfo();
    }

    /** True once the rows a stored window is loading were deleted. */
    boolean storedWindowCleared() {
        return olderCursor == 0;
    }

    /** "Open browser" in the toolbar. */
    BrowserButton browserButton() {
        return browserButton;
    }

    /** The row currently selected in the table, or {@code null}. */
    Entry selectedEntry() {
        return table.getSelectionModel().getSelectedItem();
    }

    void add(Entry e) {
        // Açılış yüklemesinin kapsadığı id aralığındaki bir kayıt depodan gelir (ya da "Load older" ile gelecek);
        // canlı yoldan da eklenirse satır iki kez görünürdü.
        if (snapshotMaxId > 0 && e.id() > 0 && e.id() <= snapshotMaxId) {
            return;
        }
        all.add(e);
        if (olderRemaining > 0) {
            updateWindowInfo();
        }
    }

    void addAll(List<Entry> entries) {
        all.addAll(entries);
    }

    /**
     * Older entries (oldest first) go in front of what is shown; the background loader and "Load older" use it.
     * The batch must continue the window: unfiltered and directly below what was loaded before. Entries at or above
     * the cursor are already loaded and are skipped.
     */
    void prependOlder(List<Entry> olderAscending) {
        List<Entry> fresh = olderAscending;
        if (olderCursor != Long.MAX_VALUE) {
            fresh = new java.util.ArrayList<>(olderAscending.size());
            for (Entry e : olderAscending) {
                if (e.id() < olderCursor) {
                    fresh.add(e);
                }
            }
        }
        if (!fresh.isEmpty()) {
            all.addAll(0, fresh);
            olderCursor = Math.min(olderCursor, fresh.get(0).id());
            olderRemaining = Math.max(0, olderRemaining - fresh.size());
        }
        updateWindowInfo();
    }

    /** Tells the tab how many entries the project holds, so it can say how many are shown and offer older ones. */
    void setStoredTotal(long total) {
        olderRemaining = Math.max(0, total - storedLoaded());
        updateWindowInfo();
    }

    /**
     * Start of the open-time background load: {@code total} entries are stored and the load pages down from
     * {@code maxId}. Entries with a higher id are live traffic and come through {@link #add} only. "Load older" stays
     * disabled until {@link #endStoredWindow}, so two loads never read the same range.
     */
    void beginStoredWindow(long total, long maxId) {
        snapshotMaxId = maxId;
        olderCursor = maxId + 1;
        // Anlık görüntüden önce canlı yoldan düşmüş bir kayıt yükleyiciden yeniden gelecek: tek kopya kalsın.
        all.removeIf(e -> e.id() > 0 && e.id() <= maxId);
        olderRemaining = total;
        loadingOlder = true;
        updateWindowInfo();
    }

    void endStoredWindow(com.harpoon.core.HistoryLoader.Handle h) {
        loadingOlder = false;
        if (h != null && h.exhausted()) {
            olderRemaining = 0;
        }
        updateWindowInfo();
        if (filter.getText() != null && !filter.getText().isBlank()) {
            applyFilter();      // yeni gelen önizleme satırları başlık/gövde sorgusunda tam mesajla yeniden aranır
        }
    }

    private long storedLoaded() {
        long n = 0;
        for (Entry e : all) {
            if (e.id() > 0 && (snapshotMaxId == 0 || e.id() <= snapshotMaxId)) {
                n++;
            }
        }
        return n;
    }

    int loadedCount() {
        return all.size();
    }

    /** Ids of the loaded rows in list order (oldest first); for tests. */
    List<Long> loadedIds() {
        List<Long> ids = new java.util.ArrayList<>(all.size());
        for (Entry e : all) {
            ids.add(e.id());
        }
        return ids;
    }

    /** Rows the table shows after the filter; for tests. */
    int shownCount() {
        return shown.size();
    }

    /** The "Showing the newest N of M" line, or an empty string when everything is loaded; for tests. */
    String windowInfoText() {
        return windowInfo.isVisible() ? windowInfo.getText() : "";
    }

    boolean loadingOlder() {
        return loadingOlder;
    }

    /** Rows and bytes one "Load older" step may bring in (tests use small values). */
    void setLoadOlderWindow(int rows, long bytes) {
        windowRows = Math.max(1, rows);
        windowBytes = Math.max(1, bytes);
    }

    void setFilterText(String text) {
        filter.setText(text);
    }

    private void updateWindowInfo() {
        boolean partial = olderRemaining > 0;
        windowInfo.setVisible(partial);
        windowInfo.setManaged(partial);
        loadOlder.setVisible(partial);
        loadOlder.setManaged(partial);
        if (partial) {
            windowInfo.setText("Showing the newest " + all.size() + " of " + (all.size() + olderRemaining)
                    + " requests; older ones stay in the project file.");
        }
        loadOlder.setDisable(loadingOlder);
    }

    /**
     * Pages in the next window of older entries off the FX thread. It always continues directly below the loaded
     * range and never filters in the database: rows a filter would skip there could not be reached again after the
     * filter is cleared. The filter box hides non-matching rows in memory instead.
     */
    void loadOlderPage() {
        if (store == null || loadingOlder || olderRemaining <= 0) {
            return;
        }
        loadingOlder = true;
        updateWindowInfo();
        com.harpoon.core.HistoryLoader.start(store, windowRows, windowBytes, com.harpoon.core.HistoryStore.Filter.ALL,
                olderCursor,
                batch -> {
                    List<Entry> asc = new java.util.ArrayList<>(com.harpoon.core.HistoryLoader.previews(batch));
                    java.util.Collections.reverse(asc);
                    Platform.runLater(() -> prependOlder(asc));
                },
                h -> Platform.runLater(() -> endStoredWindow(h)));
    }

    List<Long> selectedEntryIds() {
        Entry sel = table.getSelectionModel().getSelectedItem();
        return sel == null ? List.of() : List.of(sel.id());
    }

    void selectEntryById(long id) {
        for (Entry e : all) {
            if (e.id() == id) {
                table.getSelectionModel().select(e);
                table.scrollTo(e);
                // If an active filter hides the row from table items, still show its preview.
                if (table.getSelectionModel().getSelectedItem() != e) {
                    show(e);
                }
                return;
            }
        }
        if (store != null) {
            store.getPreview(id).thenAccept(found -> Platform.runLater(() -> {
                if (found != null) {
                    show(found);
                } else {
                    graphqlBadge.setText("History entry #" + id + " was not found in this project.");
                }
            }));
        }
    }

    private void show(Entry e) {
        graphqlBadge.setText("");
        if (e!=null) java.util.concurrent.CompletableFuture.supplyAsync(() -> com.harpoon.graphql.GraphQlDetector.possible(e))
                .thenAccept(possible -> javafx.application.Platform.runLater(() -> {
                    if (table.getSelectionModel().getSelectedItem()==e)
                        graphqlBadge.setText(possible ? "Possible GraphQL endpoint — open via context menu (no request sent)." : "");
                }));
        request.spooled(backupEngine.history.bodies, e == null ? null : e.requestBody());
        response.spooled(backupEngine.history.bodies, e == null ? null : e.responseBody());
        if (e == null) {
            request.clear();
            response.clear();
            return;
        }
        var rv = RawHttp.toView(e.request(), false);
        request.showHeadAndBody(rv.text(), rv.bodyCharset());
        if (e.dropped()) {
            response.showPlain("(dropped by Intercept — never reached the target/browser)");
        } else if (e.response() == null) {
            response.showPlain("(no response received)");
        } else {
            var v = RawHttp.toView(e.response(), true);
            response.showView(v);
        }
        // Pencere yalnızca önizleme tutar: seçilen satırın tam (satır içi) mesajı arka planda okunup gösterilir.
        FullEntries.showStored(e, () -> table.getSelectionModel().getSelectedItem() == e, this::showMessages);
    }

    private void showMessages(Entry e) {
        var rv = RawHttp.toView(e.request(), false);
        request.showHeadAndBody(rv.text(), rv.bodyCharset());
        if (!e.dropped() && e.response() != null) {
            response.showView(RawHttp.toView(e.response(), true));
        }
    }

    /** Shared by the context menu, the key handler and the command palette: loads the full message off the FX thread, then calls {@code target} on it. */
    static Consumer<Entry> fullEntry(Engine engine, Consumer<Entry> target) {
        return e -> {
            if (!e.partial()) { target.accept(e); return; }
            engine.history.getFull(e.id()).whenComplete((full, error) -> Platform.runLater(() -> {
                if (error != null) Ui.showAlert(javafx.scene.control.Alert.AlertType.ERROR, "Unable to load full message; use Save full message for very large bodies.");
                else if (full != null) target.accept(full);
            }));
        };
    }
    private static TableColumn<Entry, String> column(String title, double width, java.util.function.Function<Entry, String> f) {
        TableColumn<Entry, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
