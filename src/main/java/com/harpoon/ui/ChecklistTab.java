package com.harpoon.ui;

import com.harpoon.core.ChecklistItem;
import com.harpoon.core.ChecklistStatus;
import com.harpoon.core.WstgChecklist;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ChoiceDialog;
import javafx.scene.control.ComboBox;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.io.File;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.LongFunction;
import java.util.function.Supplier;

/**
 * OWASP WSTG v4.2 kontrol listesi sekmesi. Proje bazlı ilerlemeyi, durumları,
 * notları ve geçmiş bağlantılarını takip eder.
 */
final class ChecklistTab extends Tab {

    private final WstgChecklist checklist;
    private final Supplier<List<Long>> historySelectionSupplier;
    private final Consumer<Long> onOpenHistoryEntry;
    private final LongFunction<CompletableFuture<Boolean>> historyEntryExists;

    private final ObservableList<ChecklistItem> allItems = FXCollections.observableArrayList();
    private final FilteredList<ChecklistItem> filteredItems = new FilteredList<>(allItems);
    private final TableView<ChecklistItem> table = new TableView<>();

    private final ComboBox<String> categoryFilter = new ComboBox<>();
    private final TextField filterField = new TextField();
    private final ProgressBar progressBar = new ProgressBar(0.0);
    private final Label progressLabel = new Label("0 / 0 (0.0%)");

    // Ayrıntı paneli kontrolleri
    private final Label detailTitle = new Label("Select a test case to view details");
    private final Label detailCategory = new Label("");
    private final ComboBox<ChecklistStatus> statusCombo = new ComboBox<>();
    private final TextArea noteArea = new TextArea();
    private final Label linkedIdsLabel = new Label("Linked history entries: -");
    private final Button linkHistoryBtn = new Button("Link history");
    private final Button addIdBtn = new Button("Add ID…");
    private final Button clearIdsBtn = new Button("Clear linked");
    private final Button viewHistoryBtn = new Button("View in History");

    ChecklistTab(WstgChecklist checklist) {
        this(checklist, () -> List.of(), id -> { });
    }

    ChecklistTab(WstgChecklist checklist, Supplier<List<Long>> historySelectionSupplier) {
        this(checklist, historySelectionSupplier, id -> { });
    }

    ChecklistTab(WstgChecklist checklist, Supplier<List<Long>> historySelectionSupplier,
                 Consumer<Long> onOpenHistoryEntry) {
        this(checklist, historySelectionSupplier, onOpenHistoryEntry, null);
    }

    ChecklistTab(WstgChecklist checklist, Supplier<List<Long>> historySelectionSupplier,
                 Consumer<Long> onOpenHistoryEntry,
                 LongFunction<CompletableFuture<Boolean>> historyEntryExists) {
        super("Checklist");
        setClosable(false);
        this.checklist = checklist;
        this.historySelectionSupplier = historySelectionSupplier != null ? historySelectionSupplier : () -> List.of();
        this.onOpenHistoryEntry = onOpenHistoryEntry != null ? onOpenHistoryEntry : id -> { };
        this.historyEntryExists = historyEntryExists;

        allItems.setAll(checklist.items());

        // Tablo sütunları
        table.getColumns().add(column("ID", 110, ChecklistItem::getId));
        table.getColumns().add(column("Title", 300, ChecklistItem::getTitle));
        table.getColumns().add(column("Category", 180, ChecklistItem::getCategory));
        table.getColumns().add(column("Status", 110, it -> it.getStatus().label()));
        table.getColumns().add(column("Note", 200, ChecklistItem::getNote));
        table.getColumns().add(column("Linked IDs", 110, ChecklistItem::linkedHistoryIdsDisplay));

        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No matching WSTG checklist items."));

        SortedList<ChecklistItem> sorted = new SortedList<>(filteredItems);
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.setItems(sorted);

        // Bağlam menüsü
        MenuItem markDone = new MenuItem("Mark as Done");
        markDone.setOnAction(a -> updateSelectedStatus(ChecklistStatus.DONE));
        MenuItem markInProgress = new MenuItem("Mark as In progress");
        markInProgress.setOnAction(a -> updateSelectedStatus(ChecklistStatus.IN_PROGRESS));
        MenuItem markNotStarted = new MenuItem("Mark as Not started");
        markNotStarted.setOnAction(a -> updateSelectedStatus(ChecklistStatus.NOT_STARTED));
        MenuItem markNa = new MenuItem("Mark as N/A");
        markNa.setOnAction(a -> updateSelectedStatus(ChecklistStatus.NA));

        MenuItem ctxLinkHistory = new MenuItem("Link selected History entry");
        ctxLinkHistory.setOnAction(a -> linkSelectedHistory());
        MenuItem ctxClearLinks = new MenuItem("Clear linked history IDs");
        ctxClearLinks.setOnAction(a -> clearSelectedLinks());

        table.setContextMenu(new ContextMenu(
                markDone, markInProgress, markNotStarted, markNa,
                new SeparatorMenuItem(),
                ctxLinkHistory, ctxClearLinks
        ));

        // Tablo seçim dinleyicisi
        table.getSelectionModel().selectedItemProperty().addListener((o, old, it) -> showDetail(it));

        // Üst araç çubuğu
        categoryFilter.getItems().add("All Categories");
        categoryFilter.getItems().addAll(checklist.categories());
        categoryFilter.getSelectionModel().selectFirst();
        categoryFilter.valueProperty().addListener((o, old, val) -> applyFilter());

        filterField.setPromptText("Filter: ID, title, note…");
        filterField.setPrefWidth(180);
        filterField.textProperty().addListener((o, old, text) -> applyFilter());

        progressBar.setPrefWidth(120);

        Button toolbarLink = new Button("Link history");
        toolbarLink.setOnAction(a -> linkSelectedHistory());

        Button exportBtn = new Button("Export Markdown");
        exportBtn.setOnAction(a -> exportMarkdown());

        FlowPane topBar = new FlowPane(10, 6,
                Ui.labeled("Category:", categoryFilter),
                Ui.labeled("Filter:", filterField),
                Ui.labeled("Progress:", progressBar),
                progressLabel,
                toolbarLink,
                exportBtn);
        topBar.setPadding(new Insets(6));
        topBar.setAlignment(Pos.CENTER_LEFT);

        // Alt ayrıntı paneli
        detailTitle.setStyle("-fx-font-weight: bold; -fx-font-size: 13px;");
        detailTitle.setWrapText(true);
        detailCategory.setStyle("-fx-text-fill: -fx-text-base-color; -fx-opacity: 0.8;");

        statusCombo.getItems().setAll(ChecklistStatus.values());
        statusCombo.setOnAction(a -> {
            ChecklistItem it = table.getSelectionModel().getSelectedItem();
            if (it != null && statusCombo.getValue() != null && it.getStatus() != statusCombo.getValue()) {
                it.setStatus(statusCombo.getValue());
                table.refresh();
                updateProgress();
                checklist.notifyChanged();
            }
        });

        noteArea.setPromptText("Assessment notes, findings, or testing steps for this test case…");
        noteArea.setWrapText(true);
        noteArea.setPrefRowCount(3);

        Button saveNoteBtn = new Button("Save note");
        saveNoteBtn.getStyleClass().add("button-primary");
        saveNoteBtn.setOnAction(a -> {
            ChecklistItem it = table.getSelectionModel().getSelectedItem();
            if (it != null) {
                it.setNote(noteArea.getText());
                table.refresh();
                checklist.notifyChanged();
            }
        });

        linkHistoryBtn.setOnAction(a -> linkSelectedHistory());
        addIdBtn.setOnAction(a -> promptAddHistoryId());
        clearIdsBtn.setOnAction(a -> clearSelectedLinks());
        viewHistoryBtn.setOnAction(a -> {
            ChecklistItem it = table.getSelectionModel().getSelectedItem();
            if (it == null || it.getLinkedHistoryIds().isEmpty()) {
                return;
            }
            List<Long> ids = it.getLinkedHistoryIds();
            if (ids.size() == 1) {
                this.onOpenHistoryEntry.accept(ids.get(0));
                return;
            }
            ChoiceDialog<Long> dlg = Ui.styleDialog(new ChoiceDialog<>(ids.get(0), ids));
            dlg.setTitle("View Linked History Entry");
            dlg.setHeaderText("Choose a linked history entry for " + it.getId());
            dlg.setContentText("History ID (#):");
            dlg.showAndWait().ifPresent(this.onOpenHistoryEntry::accept);
        });

        FlowPane linkActions = new FlowPane(8, 6, linkHistoryBtn, addIdBtn, clearIdsBtn, viewHistoryBtn);
        VBox detailBox = new VBox(6,
                detailTitle,
                detailCategory,
                Ui.labeled("Status:", statusCombo),
                new Label("Notes:"),
                noteArea,
                new HBox(8, saveNoteBtn),
                linkedIdsLabel,
                linkActions);
        detailBox.setPadding(new Insets(8));

        SplitPane split = new SplitPane(table, detailBox);
        split.setOrientation(Orientation.VERTICAL);
        split.setDividerPositions(0.65);

        BorderPane root = new BorderPane(split);
        root.setTop(topBar);
        setContent(root);

        // Başlangıç güncellemesi
        updateProgress();
        checklist.onChange(() -> Platform.runLater(() -> {
            table.refresh();
            updateProgress();
        }));
    }

    private void applyFilter() {
        String cat = categoryFilter.getValue();
        String q = filterField.getText().trim().toLowerCase(Locale.ROOT);
        boolean allCats = cat == null || "All Categories".equals(cat);
        filteredItems.setPredicate(it -> {
            if (!allCats && !Objects.equals(it.getCategory(), cat)) {
                return false;
            }
            if (q.isEmpty()) {
                return true;
            }
            return it.getId().toLowerCase(Locale.ROOT).contains(q)
                    || it.getTitle().toLowerCase(Locale.ROOT).contains(q)
                    || it.getCategory().toLowerCase(Locale.ROOT).contains(q)
                    || it.getNote().toLowerCase(Locale.ROOT).contains(q)
                    || it.linkedHistoryIdsDisplay().toLowerCase(Locale.ROOT).contains(q);
        });
        updateProgress();
    }

    private void updateProgress() {
        WstgChecklist.Progress p = checklist.progress();
        progressBar.setProgress(p.ratio());
        progressLabel.setText(String.format("%s (Done: %d | In progress: %d | N/A: %d)",
                p.display(), p.done(), p.inProgress(), p.na()));
    }

    private void showDetail(ChecklistItem it) {
        if (it == null) {
            detailTitle.setText("Select a test case to view details");
            detailCategory.setText("");
            statusCombo.setValue(null);
            statusCombo.setDisable(true);
            noteArea.clear();
            noteArea.setDisable(true);
            linkedIdsLabel.setText("Linked history entries: -");
            linkHistoryBtn.setDisable(true);
            addIdBtn.setDisable(true);
            clearIdsBtn.setDisable(true);
            viewHistoryBtn.setDisable(true);
            return;
        }
        statusCombo.setDisable(false);
        noteArea.setDisable(false);
        linkHistoryBtn.setDisable(false);
        addIdBtn.setDisable(false);

        detailTitle.setText(it.getId() + ": " + it.getTitle());
        detailCategory.setText("Category: " + it.getCategory());
        statusCombo.setValue(it.getStatus());
        noteArea.setText(it.getNote());
        showLinks(it);
    }

    /** Only the links: the note may hold text that is not saved yet. */
    private void showLinks(ChecklistItem it) {
        linkedIdsLabel.setText("Linked history entries: " + it.linkedHistoryIdsDisplay());
        clearIdsBtn.setDisable(it.getLinkedHistoryIds().isEmpty());
        viewHistoryBtn.setDisable(it.getLinkedHistoryIds().isEmpty());
    }

    private void updateSelectedStatus(ChecklistStatus status) {
        ChecklistItem it = table.getSelectionModel().getSelectedItem();
        if (it != null && status != null) {
            it.setStatus(status);
            table.refresh();
            statusCombo.setValue(status);
            updateProgress();
            checklist.notifyChanged();
        }
    }

    private void linkSelectedHistory() {
        ChecklistItem it = table.getSelectionModel().getSelectedItem();
        if (it == null) {
            Ui.showAlert(Alert.AlertType.INFORMATION, "Please select a WSTG checklist item first.");
            return;
        }
        List<Long> selectedIds = historySelectionSupplier.get();
        if (selectedIds.isEmpty()) {
            Ui.showAlert(Alert.AlertType.INFORMATION,
                    "No entry is currently selected in HTTP History.\n"
                            + "Select an entry in the History tab first, then link it here.");
            return;
        }
        boolean modified = false;
        for (long id : selectedIds) {
            if (it.addLinkedHistoryId(id)) {
                modified = true;
            }
        }
        if (modified) {
            table.refresh();
            showLinks(it);
            checklist.notifyChanged();
        }
    }

    private void promptAddHistoryId() {
        ChecklistItem it = table.getSelectionModel().getSelectedItem();
        if (it == null) {
            return;
        }
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog());
        dialog.setTitle("Link History Entry");
        dialog.setHeaderText("Add History Entry ID for " + it.getId());
        dialog.setContentText("History ID (#):");
        Optional<String> result = dialog.showAndWait();
        result.ifPresent(s -> {
            try {
                String cleaned = s.replace("#", "").trim();
                long id = Long.parseLong(cleaned);
                if (id <= 0) {
                    Ui.showAlert(Alert.AlertType.WARNING, "History ID must be positive: " + s);
                    return;
                }
                linkHistoryId(it, id, true);
            } catch (NumberFormatException ex) {
                Ui.showAlert(Alert.AlertType.WARNING, "Invalid history ID: " + s);
            }
        });
    }

    CompletableFuture<Boolean> linkHistoryId(ChecklistItem it, long id) {
        return linkHistoryId(it, id, false);
    }

    private CompletableFuture<Boolean> linkHistoryId(ChecklistItem it, long id, boolean showAlertOnMissing) {
        if (it == null || id <= 0) {
            return CompletableFuture.completedFuture(false);
        }
        if (historyEntryExists == null) {
            return CompletableFuture.completedFuture(addVerifiedHistoryId(it, id));
        }
        return historyEntryExists.apply(id).thenApply(exists -> {
            boolean found = Boolean.TRUE.equals(exists);
            Platform.runLater(() -> {
                if (found) {
                    addVerifiedHistoryId(it, id);
                } else {
                    String msg = "History entry #" + id + " was not found in this project.";
                    if (table.getSelectionModel().getSelectedItem() == it) {
                        linkedIdsLabel.setText(msg + " (Linked: " + it.linkedHistoryIdsDisplay() + ")");
                    }
                    if (showAlertOnMissing) {
                        Ui.showAlert(Alert.AlertType.WARNING, msg);
                    }
                }
            });
            return found;
        });
    }

    private boolean addVerifiedHistoryId(ChecklistItem it, long id) {
        if (it.addLinkedHistoryId(id)) {
            table.refresh();
            if (table.getSelectionModel().getSelectedItem() == it) {
                showLinks(it);
            }
            checklist.notifyChanged();
            return true;
        }
        return false;
    }

    private void clearSelectedLinks() {
        ChecklistItem it = table.getSelectionModel().getSelectedItem();
        if (it != null && !it.getLinkedHistoryIds().isEmpty()) {
            it.setLinkedHistoryIds(List.of());
            table.refresh();
            showLinks(it);
            checklist.notifyChanged();
        }
    }

    private void exportMarkdown() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export WSTG Checklist as Markdown");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Markdown file (*.md)", "*.md"));
        chooser.setInitialFileName("wstg-checklist.md");
        if (getContent() != null && getContent().getScene() != null && getContent().getScene().getWindow() != null) {
            Stage stage = (Stage) getContent().getScene().getWindow();
            File file = chooser.showSaveDialog(stage);
            if (file != null) {
                try {
                    checklist.exportMarkdown(file.toPath());
                    Ui.showAlert(Alert.AlertType.INFORMATION, "Checklist successfully exported to:\n" + file.getAbsolutePath());
                } catch (Exception ex) {
                    Ui.showAlert(Alert.AlertType.ERROR, "Failed to export checklist: " + Ui.message(ex));
                }
            }
        }
    }

    private static TableColumn<ChecklistItem, String> column(String title, double width,
                                                             java.util.function.Function<ChecklistItem, String> f) {
        TableColumn<ChecklistItem, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
