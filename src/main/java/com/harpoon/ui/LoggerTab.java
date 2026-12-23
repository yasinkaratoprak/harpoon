package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Scope;
import com.harpoon.query.QueryContext;
import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.scene.control.Button;
import javafx.scene.control.Menu;
import javafx.scene.control.MenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Tüm araçlardan (Requester, Fuzzer vb.) geçen trafiğin tek, aranabilir listesi.
 * Kayıtlar {@link #add(Entry)} ile dışarıdan beslenir; vurgu ve notlar {@link Annotations} içinde tutulur.
 */
final class LoggerTab extends Tab {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Annotations annotations;
    private final Consumer<Entry> sendToRequester;
    private final Consumer<Entry> sendToNotebook;
    /** Bellekte tutulan en fazla kayıt (istek+yanıt baytlarıyla birlikte); aşılınca en eskiler atılır. */
    static final int MAX_ENTRIES = 2_000;

    private final ObservableList<Entry> all = FXCollections.observableArrayList();
    private final FilteredList<Entry> shown = new FilteredList<>(all);
    private final TableView<Entry> table = new TableView<>();
    private final BodyPane request = new BodyPane(false);
    private final BodyPane response = new BodyPane(false);
    private final TextField filter = new TextField();
    private final QueryFilter queryFilter;

    LoggerTab(Annotations annotations, Consumer<Entry> sendToRequester, Consumer<Entry> sendToNotebook) {
        this(annotations, sendToRequester, sendToNotebook, null);
    }

    /** @param scope {@code inscope:} sorguları için; {@code null} ise hiçbir host kapsamda sayılmaz */
    LoggerTab(Annotations annotations, Consumer<Entry> sendToRequester, Consumer<Entry> sendToNotebook,
              Scope scope) {
        super("Logger");
        setClosable(false);
        this.annotations = annotations;
        this.sendToRequester = sendToRequester;
        this.sendToNotebook = sendToNotebook;
        this.queryFilter = new QueryFilter(shown, () -> all, QueryContext.of(annotations, scope), e -> true);

        table.getColumns().add(Ui.numeric(column("#", 60, e -> Long.toString(e.id()))));
        table.getColumns().add(column("Time", 80, e -> TIME.format(Instant.ofEpochMilli(e.timeMillis()))));
        table.getColumns().add(column("Method", 70, Entry::method));
        table.getColumns().add(column("Host", 180, Entry::host));
        table.getColumns().add(column("Path", 380, Entry::path));
        table.getColumns().add(Ui.numeric(column("Status", 70, e -> e.dropped() ? "DROPPED" : e.status() == 0 ? "-" : Integer.toString(e.status()))));
        table.getColumns().add(Ui.numeric(column("Size", 80, e -> e.response() == null ? "-" : Long.toString(e.responseSize()))));
        table.getColumns().add(highlightColumn());
        table.getColumns().add(noteColumn());
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.filteredPlaceholder(all, "No traffic logged yet. Requests sent through the proxy appear here."));

        // Sıralama için filtrelenmiş listeyi SortedList ile sarmalıyoruz (JavaFX'in önerdiği yol).
        SortedList<Entry> sorted = new SortedList<>(shown);
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.setItems(sorted);

        Menu highlight = new Menu("Highlight");
        highlight.getItems().addAll(
                colorItem("Red", "red"),
                colorItem("Yellow", "yellow"),
                colorItem("Green", "green"),
                colorItem("Blue", "blue"),
                colorItem("Clear", ""));
        MenuItem noteItem = new MenuItem("Add/edit note");
        noteItem.setOnAction(a -> onSelected(this::editNote));
        table.setContextMenu(SendToMenu.forEntry(table, () -> table.getSelectionModel().getSelectedItem())
                .entry(SendToMenu.Destination.REQUESTER, sendToRequester)
                .entry(SendToMenu.Destination.NOTEBOOK, sendToNotebook)
                .separator()
                .copyUrl().copyAs()
                .separator()
                .custom(highlight).custom(noteItem)
                .build());
        table.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if ((ev.isControlDown() || ev.isMetaDown()) && ev.getCode() == KeyCode.R) {
                onSelected(sendToRequester);
                ev.consume();
            }
        });
        table.getSelectionModel().selectedItemProperty().addListener((o, old, e) -> show(e));

        // Vurgu ya da not değişince satırlar yeniden boyanır.
        annotations.onChange(() -> Platform.runLater(() -> {
            table.refresh();
            if (queryFilter.usesNotes()) {
                applyFilter();
            }
        }));

        filter.setPromptText("Search: host, method, or path — or a query like status>=400 method:POST…");
        QueryFilter.decorate(filter);
        filter.textProperty().addListener((o, old, text) -> applyFilter());
        HBox.setHgrow(filter, Priority.ALWAYS);
        Button clearLog = new Button("Clear log");
        clearLog.setOnAction(a -> {
            table.getSelectionModel().clearSelection();
            all.clear();
        });
        HBox bar = new HBox(8, filter, clearLog);
        bar.setPadding(new Insets(6));

        SplitPane detail = new SplitPane(Ui.titled("Request", request), Ui.titled("Response", response));
        SplitPane main = new SplitPane(table, detail);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.5);

        BorderPane root = new BorderPane(main);
        root.setTop(new VBox(2, bar, queryFilter.hintLabel()));
        setContent(root);
    }

    /** Bir isteği listeye ekler; hangi iş parçacığından çağrılırsa çağrılsın güvenlidir. */
    public void add(Entry e) {
        Platform.runLater(() -> {
            all.add(e);
            trim();
        });
    }

    private void trim() {
        int excess = all.size() - MAX_ENTRIES;
        if (excess > 0) {
            all.remove(0, excess);
        }
    }

    /** Açılışta kayıtlı geçmişi tek seferde yükler. */
    public void addAll(java.util.List<Entry> entries) {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        Runnable load = () -> {
            all.addAll(entries);
            trim();
        };
        if (Platform.isFxApplicationThread()) {
            load.run();
        } else {
            Platform.runLater(load);
        }
    }

    private void applyFilter() {
        queryFilter.apply(filter.getText());
    }

    private void show(Entry e) {
        if (e == null) {
            request.clear();
            response.clear();
            return;
        }
        if (e.request() == null) {
            request.clear();
        } else {
            RawHttp.View rv = RawHttp.toView(e.request(), false);
            request.showHeadAndBody(rv.text(), rv.bodyCharset());
        }
        if (e.dropped()) {
            response.showPlain("(dropped by Intercept — never reached the target/browser)");
        } else if (e.response() == null) {
            response.showPlain("(no response received)");
        } else {
            RawHttp.View v = RawHttp.toView(e.response(), true);
            response.showView(v);
        }
        FullEntries.showStored(e, () -> table.getSelectionModel().getSelectedItem() == e, full -> {
            if (full.request() != null) {
                RawHttp.View fullReq = RawHttp.toView(full.request(), false);
                request.showHeadAndBody(fullReq.text(), fullReq.bodyCharset());
            }
            if (!full.dropped() && full.response() != null) {
                response.showView(RawHttp.toView(full.response(), true));
            }
        });
    }

    /** Seçili satıra bir işlem uygular; seçim yoksa hiçbir şey yapmaz. */
    private void onSelected(Consumer<Entry> action) {
        Entry e = table.getSelectionModel().getSelectedItem();
        if (e != null) {
            action.accept(e);
        }
    }

    private MenuItem colorItem(String label, String color) {
        MenuItem item = new MenuItem(label);
        item.setOnAction(a -> onSelected(e -> annotations.set(e.id(), color, annotations.get(e.id()).text())));
        return item;
    }

    private void editNote(Entry e) {
        TextInputDialog dialog = Ui.styleDialog(new TextInputDialog(annotations.get(e.id()).text()));
        dialog.setTitle("Add/edit note");
        dialog.setHeaderText(null);
        dialog.setContentText("Note:");
        dialog.showAndWait().ifPresent(text -> annotations.set(e.id(), annotations.get(e.id()).color(), text));
    }

    private TableColumn<Entry, Entry> highlightColumn() {
        TableColumn<Entry, Entry> c = new TableColumn<>("Highlight");
        c.setPrefWidth(90);
        c.setCellValueFactory(cd -> new ReadOnlyObjectWrapper<>(cd.getValue()));
        c.setCellFactory(col -> highlightCell());
        return c;
    }

    private TableColumn<Entry, Entry> noteColumn() {
        TableColumn<Entry, Entry> c = new TableColumn<>("Note");
        c.setPrefWidth(220);
        c.setCellValueFactory(cd -> new ReadOnlyObjectWrapper<>(cd.getValue()));
        c.setCellFactory(col -> noteCell());
        return c;
    }

    /** Hücre arka planı, Annotations'taki renge göre CSS sınıfıyla boyanır. */
    private TableCell<Entry, Entry> highlightCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(Entry e, boolean empty) {
                super.updateItem(e, empty);
                getStyleClass().removeAll(
                        "cell-highlight-red", "cell-highlight-yellow",
                        "cell-highlight-green", "cell-highlight-blue");
                String color = empty || e == null ? "" : annotations.get(e.id()).color();
                setText(colorName(color));
                String cls = colorClass(color);
                if (!cls.isEmpty()) {
                    getStyleClass().add(cls);
                }
            }
        };
    }

    private TableCell<Entry, Entry> noteCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(Entry e, boolean empty) {
                super.updateItem(e, empty);
                setText(empty || e == null ? null : annotations.get(e.id()).text());
            }
        };
    }

    private static String colorName(String color) {
        return switch (color) {
            case "red", "kirmizi" -> "Red";
            case "yellow", "sari" -> "Yellow";
            case "green", "yesil" -> "Green";
            case "blue", "mavi" -> "Blue";
            default -> "";
        };
    }

    private static String colorClass(String color) {
        return switch (color) {
            case "red", "kirmizi" -> "cell-highlight-red";
            case "yellow", "sari" -> "cell-highlight-yellow";
            case "green", "yesil" -> "cell-highlight-green";
            case "blue", "mavi" -> "cell-highlight-blue";
            default -> "";
        };
    }

    private static TableColumn<Entry, String> column(String title, double width, Function<Entry, String> f) {
        TableColumn<Entry, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
