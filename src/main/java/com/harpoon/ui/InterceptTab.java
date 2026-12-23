package com.harpoon.ui;

import com.harpoon.core.EditedText;
import com.harpoon.core.Engine;
import com.harpoon.core.InterceptManager;
import com.harpoon.core.InterceptManager.Held;
import com.harpoon.core.RawHttp;
import com.harpoon.query.HttpQuery;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.Tooltip;
import javafx.scene.control.cell.CheckBoxTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Tutulan istek ve yanıtları sırayla bir kuyrukta gösterir; seçileni düzenleyip iletmeye, düşürmeye ya da
 * hepsini bırakmaya izin verir. "Breakpoints" bölümü hangi mesajların tutulacağını History filtre diliyle seçer;
 * kural yoksa davranış eskisidir (intercept açıkken her istek tutulur, yanıt tutulmaz). Seçili bir istek için
 * "Hold its response" o isteğin yanıtını da tutar. Kuyruk ve zaman aşımı {@link InterceptManager}'dadır.
 */
final class InterceptTab extends Tab {

    private final InterceptManager intercept;
    private final ObservableList<Held> rows = FXCollections.observableArrayList();
    private final TableView<Held> queue = new TableView<>(rows);
    private final ToggleButton toggle = new ToggleButton("Intercept off");
    private final Label info = new Label("No pending requests");
    private final TextArea editor = Ui.mono(true);
    private final Button forward = new Button("Forward");
    private final Button drop = new Button("Drop");
    private final Button forwardAll = new Button("Forward all");
    private final CheckBox holdResponse = new CheckBox("Hold its response");
    private final Button keepHolding = new Button("Stop countdown");
    /** Unsaved edits per held message, so switching rows does not lose them. */
    private final Map<Long, String> drafts = new HashMap<>();
    private Held current;
    private Charset charset;
    /** The text of the current message as received, and with its edits: both keep what the editor drops (CR, control characters). */
    private String received = "";
    private String edited = "";
    private boolean loadingText;

    InterceptTab(Engine engine, Consumer<String> sendToDecoder) {
        super("Intercept");
        this.intercept = engine.intercept;
        setClosable(false);
        Ui.attachDecoderMenu(editor, sendToDecoder);
        editor.textProperty().addListener((obs, oldVal, newVal) -> {
            if (!loadingText && current != null) {
                if (EditedText.restore(received, newVal).equals(received)) {
                    edited = received;
                    drafts.remove(current.id);  // the edit was undone: the message goes out as it was received
                } else {
                    edited = EditedText.restore(edited, newVal);
                    drafts.put(current.id, edited);
                }
            }
        });

        forward.getStyleClass().add("button-primary");
        drop.getStyleClass().add("button-danger");

        toggle.setOnAction(a -> {
            boolean on = toggle.isSelected();
            intercept.setEnabled(on);
            toggle.setText(on ? "Intercept on" : "Intercept off");
            if (!on) {
                forwardAll();
            }
            updateInfo();
        });
        forward.setOnAction(a -> {
            Held h = current;
            if (h != null) {
                String draft = drafts.get(h.id);
                byte[] out = draft != null ? RawHttp.fromView(draft, charset) : h.wire;
                h.forward(out);
                removeRow(h);
            }
        });
        drop.setOnAction(a -> {
            Held h = current;
            if (h != null) {
                h.drop();
                removeRow(h);
            }
        });
        forwardAll.setOnAction(a -> forwardAll());
        holdResponse.setTooltip(new Tooltip("Intercept the response to this request as well"));
        holdResponse.selectedProperty().addListener((o, was, is) -> {
            if (current != null && current.direction == InterceptManager.Direction.REQUEST) {
                current.holdResponse(is);
            }
        });
        keepHolding.setTooltip(new Tooltip("Keep holding this message: it is no longer forwarded automatically"));
        keepHolding.setOnAction(a -> {
            if (current != null) {
                intercept.setTimeout(current, 0);
                queue.refresh();
            }
        });

        queue.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        queue.setPlaceholder(Ui.placeholder("Nothing is held. Turn Intercept on; breakpoints below choose what is held."));
        queue.getColumns().add(col("#", 50, h -> Long.toString(h.id)));
        queue.getColumns().add(col("Direction", 90, h -> h.direction == InterceptManager.Direction.REQUEST ? "Request" : "Response"));
        queue.getColumns().add(col("Method / status", 110, h -> h.direction == InterceptManager.Direction.REQUEST
                ? h.method : h.status + " (" + h.method + ")"));
        queue.getColumns().add(col("Host", 200, h -> (h.tls ? "https://" : "http://") + h.host + ":" + h.port));
        queue.getColumns().add(col("Path", 260, h -> h.path));
        queue.getColumns().add(col("Auto-forward", 110, InterceptTab::countdown));
        queue.getSelectionModel().selectedItemProperty().addListener((o, was, is) -> show(is));
        queue.setPrefHeight(150);

        // Geri sayım görünür olsun diye tablo saniyede bir yenilenir (yalnızca süreli bir mesaj varsa).
        Timeline tick = new Timeline(new KeyFrame(Duration.seconds(1), e -> {
            if (rows.stream().anyMatch(h -> h.deadlineMillis() > 0)) {
                queue.refresh();
            }
        }));
        tick.setCycleCount(Timeline.INDEFINITE);
        tick.play();

        FlowPane bar = new FlowPane(8, 6, browserButton, toggle, forward, drop, forwardAll, holdResponse, keepHolding, info);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(6));

        SplitPane split = new SplitPane(queue, editor);
        split.setOrientation(Orientation.VERTICAL);
        split.setDividerPositions(0.3);

        TitledPane breakpoints = new TitledPane("Breakpoints", buildBreakpoints());
        breakpoints.setExpanded(false);

        BorderPane pane = new BorderPane(split);
        pane.setTop(new VBox(4, bar, browserButton.status()));
        pane.setBottom(breakpoints);
        setContent(pane);
        show(null);

        intercept.setListener(h -> Platform.runLater(() -> offer(h)));
        intercept.setResolvedListener(h -> Platform.runLater(() -> removeRow(h)));
    }

    // ---- queue ----

    /** Forwards everything that is held, with the edits made here, in the order it arrived. */
    private void forwardAll() {
        List<Held> shown = new ArrayList<>(rows);
        for (Held h : shown) {
            String draft = drafts.get(h.id);
            h.forward(draft == null ? h.wire : RawHttp.fromView(draft, RawHttp.toView(h.wire, false).bodyCharset()));
        }
        intercept.releaseAll();     // and what has not reached the list yet
        shown.forEach(this::removeRow);
    }

    private void offer(Held h) {
        if (h.isDecided() || rows.contains(h)) {
            return;
        }
        rows.add(h);
        if (current == null) {
            queue.getSelectionModel().select(h);
        }
        updateInfo();
    }

    private void removeRow(Held h) {
        drafts.remove(h.id);
        int idx = rows.indexOf(h);
        if (idx >= 0) {
            rows.remove(idx);
        }
        if (current == h || current == null) {
            if (rows.isEmpty()) {
                queue.getSelectionModel().clearSelection();
                show(null);
            } else {
                queue.getSelectionModel().select(Math.min(Math.max(idx, 0), rows.size() - 1));
            }
        }
        updateInfo();
    }

    private void show(Held h) {
        current = h;
        boolean has = h != null;
        forward.setDisable(!has);
        drop.setDisable(!has);
        forwardAll.setDisable(rows.isEmpty());
        holdResponse.setDisable(!has || h.direction != InterceptManager.Direction.REQUEST);
        holdResponse.setSelected(has && h.holdsResponse());
        keepHolding.setDisable(!has);
        editor.setEditable(has);
        loadingText = true;
        try {
            if (has) {
                var view = RawHttp.toView(h.wire, false);
                charset = view.bodyCharset();
                received = view.text();
                edited = drafts.getOrDefault(h.id, received);
                editor.setText(edited);
            } else {
                editor.clear();
            }
        } finally {
            loadingText = false;
        }
        updateInfo();
    }

    private void updateInfo() {
        boolean on = toggle.isSelected();
        forwardAll.setDisable(rows.isEmpty());
        if (rows.isEmpty()) {
            info.setText("No pending requests");
            setText(on ? "Intercept [ON]" : "Intercept");
            setGraphic(on ? Ui.dot("#d6a622") : null);
            updateGroupBadge(0);
            return;
        }
        int pendingCount = rows.size();
        Held h = current != null ? current : rows.get(0);
        String target = (h.tls ? "https://" : "http://") + h.host + ":" + h.port;
        info.setText(target + "   (" + pendingCount + " pending)");
        setText("Intercept (" + pendingCount + ")");
        setGraphic(Ui.dot("#f85149"));
        updateGroupBadge(pendingCount);
    }

    private void updateGroupBadge(int pendingCount) {
        if (getTabPane() == null) {
            return;
        }
        Object group = getTabPane().getProperties().get("group");
        if (group instanceof Tab g) {
            g.setText(pendingCount > 0 ? "Traffic (" + pendingCount + ")" : "Traffic");
        }
    }

    private static String countdown(Held h) {
        long d = h.deadlineMillis();
        if (d <= 0) {
            return "—";
        }
        long left = Math.max(0, (d - System.currentTimeMillis() + 999) / 1000);
        return "in " + left + " s";
    }

    // ---- breakpoints ----

    private final ObservableList<InterceptManager.Rule> ruleRows = FXCollections.observableArrayList();

    private final TextField timeout = new TextField();
    private final BrowserButton browserButton = new BrowserButton();

    /** "Open browser" in the toolbar. */
    BrowserButton browserButton() {
        return browserButton;
    }

    private VBox buildBreakpoints() {
        CheckBox holdAll = new CheckBox("Hold all requests (untick: only requests that match a breakpoint)");
        holdAll.setSelected(intercept.holdAllRequests());
        holdAll.selectedProperty().addListener((o, was, is) -> intercept.setHoldAllRequests(is));

        timeout.setText(Long.toString(intercept.timeoutSeconds()));
        timeout.setPrefColumnCount(5);
        timeout.setTooltip(new Tooltip("Held messages are forwarded unchanged after this many seconds; 0 = never. Press Enter to apply"));
        // Taken on Enter or when the field is left: "30" on its way to "120" must not forward held messages after 1 s.
        Runnable commit = () -> {
            try {
                intercept.setTimeoutSeconds(Long.parseLong(timeout.getText().strip()));
            } catch (IllegalArgumentException invalid) {
                // the setting in force stays and is shown again
            }
            timeout.setText(Long.toString(intercept.timeoutSeconds()));
        };
        timeout.setOnAction(e -> commit.run());
        timeout.focusedProperty().addListener((o, was, is) -> {
            if (!is) {
                commit.run();
            }
        });

        TableView<InterceptManager.Rule> table = new TableView<>(ruleRows);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setPlaceholder(Ui.placeholder("No breakpoints: every request is held while Intercept is on, responses are not."));
        table.setEditable(true);
        TableColumn<InterceptManager.Rule, Boolean> enabled = new TableColumn<>("On");
        enabled.setPrefWidth(48);
        enabled.setCellValueFactory(cd -> {
            InterceptManager.Rule r = cd.getValue();
            SimpleBooleanProperty p = new SimpleBooleanProperty(r.enabled());
            p.addListener((o, was, is) -> replaceRule(r, new InterceptManager.Rule(is, r.direction(), r.query())));
            return p;
        });
        enabled.setCellFactory(CheckBoxTableCell.forTableColumn(enabled));
        table.getColumns().add(enabled);
        table.getColumns().add(ruleCol("Direction", 100, r -> r.direction().name()));
        table.getColumns().add(ruleCol("Match (History filter syntax)", 420, InterceptManager.Rule::query));
        table.setPrefHeight(110);

        ComboBox<InterceptManager.RuleDirection> direction =
                new ComboBox<>(FXCollections.observableArrayList(InterceptManager.RuleDirection.values()));
        direction.getSelectionModel().select(InterceptManager.RuleDirection.RESPONSE);
        TextField query = new TextField();
        query.setPromptText("e.g. host:api.example.com status>=400   or   res.header:\"Content-Type: application/json\"");
        query.setTooltip(new Tooltip(HttpQuery.TOOLTIP));
        HBox.setHgrow(query, Priority.ALWAYS);
        Label parseNote = new Label();
        parseNote.getStyleClass().add("hint-label");
        query.textProperty().addListener((o, was, is) -> {
            HttpQuery.Result r = HttpQuery.parse(is, com.harpoon.query.QueryContext.of(null, null));
            parseNote.setText(r.kind() == HttpQuery.Kind.FALLBACK ? "Read as plain text: " + r.message() : "");
        });
        Button add = new Button("Add breakpoint");
        add.setOnAction(a -> {
            if (query.getText().isBlank()) {
                return;
            }
            List<InterceptManager.Rule> next = new ArrayList<>(intercept.rules());
            next.add(new InterceptManager.Rule(true, direction.getValue(), query.getText()));
            intercept.setRules(next);
            ruleRows.setAll(intercept.rules());
            query.clear();
        });
        Button remove = new Button("Remove");
        remove.setOnAction(a -> {
            InterceptManager.Rule sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) {
                List<InterceptManager.Rule> next = new ArrayList<>(intercept.rules());
                next.remove(sel);
                intercept.setRules(next);
                ruleRows.setAll(intercept.rules());
            }
        });
        ruleRows.setAll(intercept.rules());

        FlowPane settings = new FlowPane(8, 6, holdAll, new Label("Auto-forward after (s, 0 = off):"), timeout);
        settings.setAlignment(Pos.CENTER_LEFT);
        HBox addRow = new HBox(8, direction, query, add, remove);
        addRow.setAlignment(Pos.CENTER_LEFT);
        VBox box = new VBox(6, settings, table, addRow, parseNote);
        box.setPadding(new Insets(6));
        return box;
    }

    private void replaceRule(InterceptManager.Rule old, InterceptManager.Rule updated) {
        List<InterceptManager.Rule> next = new ArrayList<>(intercept.rules());
        int i = next.indexOf(old);
        if (i >= 0) {
            next.set(i, updated);
            intercept.setRules(next);
            Platform.runLater(() -> ruleRows.setAll(intercept.rules()));
        }
    }

    private static TableColumn<Held, String> col(String title, double width, Function<Held, String> f) {
        TableColumn<Held, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    private static TableColumn<InterceptManager.Rule, String> ruleCol(String title, double width,
                                                                      Function<InterceptManager.Rule, String> f) {
        TableColumn<InterceptManager.Rule, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
