package com.harpoon.ui;

import com.harpoon.core.EditedText;
import com.harpoon.core.WebSocketTunnel;
import com.harpoon.core.WebSocketInterceptManager.Held;
import com.harpoon.core.WsFrame;
import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.HexFormat;
import java.util.function.Function;

/**
 * Köprülenen WebSocket bağlantılarından geçen çerçevelerin tablosu; seçilen çerçevenin yükünü gösterir
 * ve açık bir bağlantıya elle metin çerçevesi göndermeyi sağlar. {@link #addFrame(WsFrame)} ile
 * {@code WebSocketTunnel.bridge(...)}'in {@code onFrame} callback'ine bağlanacak şekilde tasarlanmıştır.
 */
final class WebSocketTab extends Tab {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    /** Bellekte tutulan en fazla çerçeve sayısı; aşılınca en eskiler (FIFO) atılır. */
    private static final int MAX_FRAMES = 5_000;

    private static final String UTF8 = "UTF-8 payload";
    private static final String HEX = "Hex payload (not UTF-8)";

    private final ObservableList<WsFrame> frames = FXCollections.observableArrayList();
    /** Ağ thread'lerinden gelen çerçeveler burada birikir; FX thread'ine tek bir runLater ile toplu aktarılır. */
    private final java.util.concurrent.ConcurrentLinkedQueue<WsFrame> pendingFrames = new java.util.concurrent.ConcurrentLinkedQueue<>();
    private final java.util.concurrent.atomic.AtomicBoolean drainScheduled = new java.util.concurrent.atomic.AtomicBoolean();
    private final TableView<WsFrame> table = new TableView<>();
    private final TextArea detail = Ui.mono(false);
    private final TextField connId = new TextField();
    private final ComboBox<String> direction = new ComboBox<>(FXCollections.observableArrayList("C2S", "S2C"));
    private final TextArea sendArea = Ui.mono(true);
    private final Button send = new Button("Send");
    private final ToggleButton interceptToggle = new ToggleButton("Frame intercept off");
    private final Label interceptInfo = new Label("No pending frames");
    private final TextArea interceptEditor = Ui.mono(true);
    private final Label payloadFormat = new Label(UTF8);
    private final Button forward = new Button("Forward");
    private final Button drop = new Button("Drop");
    private final Button forwardAll = new Button("Forward all");
    private final ArrayDeque<Held> heldFrames = new ArrayDeque<>();
    private Held currentHeld;
    private boolean suppressHeldListener;
    private boolean heldEdited;
    /** What the editor showed before any edit. */
    private String heldShown = "";
    /** The held text as edited so far, with the characters the editor cannot show; null when the editor has hex. */
    private String heldText;
    private final Engine engine;

    WebSocketTab(Engine engine) {
        super("WebSocket");
        setClosable(false);
        this.engine = engine;

        table.getColumns().add(Ui.numeric(column("#", 60, f -> Long.toString(f.id()))));
        table.getColumns().add(Ui.numeric(column("Connection", 80, f -> Long.toString(f.connectionId()))));
        table.getColumns().add(column("Direction", 80, WsFrame::direction));
        table.getColumns().add(column("Type", 70, WsFrame::opcode));
        table.getColumns().add(column("Time", 80, f -> TIME.format(Instant.ofEpochMilli(f.timeMillis()))));
        table.getColumns().add(Ui.numeric(column("Size", 80, f -> Integer.toString(f.size()))));
        Ui.sortable(table, frames);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No WebSocket frames captured yet. Open a page that uses WebSockets through the proxy, or click New replay workspace."));
        table.getSelectionModel().selectedItemProperty().addListener((o, old, f) -> show(f));

        connId.setPromptText("Connection ID");
        connId.setPrefColumnCount(8);
        direction.setValue("C2S");
        sendArea.setPrefRowCount(2);
        sendArea.setPromptText("Text to send…");
        send.setDefaultButton(false);
        send.setOnAction(a -> onSend());

        forward.getStyleClass().add("button-primary");
        drop.getStyleClass().add("button-danger");

        VBox detailBox = titled("Selected payload", detail);
        VBox heldEditorBox = titled("Intercepted frame (edit then Forward)", interceptEditor);
        VBox.setVgrow(heldEditorBox, Priority.ALWAYS);

        SplitPane main = new SplitPane(table, detailBox);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.6);

        interceptToggle.setOnAction(a -> {
            boolean enabled = interceptToggle.isSelected();
            if (!enabled && currentHeld != null) {
                currentHeld.forward(editedPayload());   // switching off releases what is still held, unedited
            }
            engine.wsIntercept.setEnabled(enabled);
            interceptToggle.setText(enabled ? "Frame intercept on" : "Frame intercept off");
            if (enabled) {
                if (!main.getItems().contains(heldEditorBox)) {
                    main.getItems().add(heldEditorBox);
                    main.setDividerPositions(0.45, 0.72);
                }
            } else {
                main.getItems().remove(heldEditorBox);
                main.setDividerPositions(0.6);
                releaseAll();
            }
            updateInterceptInfo();
        });
        interceptEditor.textProperty().addListener((obs, old, now) -> {
            if (!suppressHeldListener && currentHeld != null) {
                heldTextChanged(now);
            }
        });
        forward.setOnAction(a -> {
            if (currentHeld != null) {
                currentHeld.forward(editedPayload());
                nextHeld();
            }
        });
        drop.setOnAction(a -> {
            if (currentHeld != null) {
                currentHeld.drop();
                nextHeld();
            }
        });
        forwardAll.setOnAction(a -> releaseAll());

        Button clearBtn = new Button("Clear");
        clearBtn.setOnAction(a -> {
            pendingFrames.clear();
            frames.clear();
            detail.clear();
        });

        HBox.setHgrow(sendArea, Priority.ALWAYS);
        Button replay = new Button("New replay workspace");
        replay.setOnAction(e -> WebSocketReplayTab.open(engine, this, new com.harpoon.core.Entry(0,0,false,"localhost",80,"GET","/",0,
                "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),null,0)));
        javafx.scene.layout.FlowPane bar = new javafx.scene.layout.FlowPane(8, 6, replay, new Label("Connection ID:"), connId, new Label("Direction:"), direction, sendArea, send, clearBtn);
        bar.setPadding(new Insets(6));
        bar.setAlignment(Pos.CENTER_LEFT);

        HBox interceptBar = new HBox(8, interceptToggle, forward, drop, forwardAll, payloadFormat, interceptInfo);
        interceptBar.setPadding(new Insets(0, 6, 6, 6));
        interceptBar.setAlignment(Pos.CENTER_LEFT);

        VBox topBox = new VBox(2, bar, interceptBar);
        BorderPane root = new BorderPane(main);
        root.setTop(topBox);
        setContent(root);

        engine.wsIntercept.setListener(h -> Platform.runLater(() -> offer(h)));
        nextHeld();
    }

    /** Yeni bir çerçeveyi listeye ekler; hangi iş parçacığından çağrılırsa çağrılsın güvenlidir. */
    public void addFrame(WsFrame frame) {
        pendingFrames.add(frame);
        if (drainScheduled.compareAndSet(false, true)) {
            Platform.runLater(this::drainPending);
        }
    }

    private void drainPending() {
        drainScheduled.set(false);
        java.util.List<WsFrame> batch = new java.util.ArrayList<>();
        WsFrame f;
        while ((f = pendingFrames.poll()) != null) {
            batch.add(f);
        }
        if (batch.isEmpty()) {
            return;
        }
        // Tek seferde MAX_FRAMES'ten fazlası geldiyse yalnızca en yenileri eklenir.
        if (batch.size() > MAX_FRAMES) {
            batch = batch.subList(batch.size() - MAX_FRAMES, batch.size());
        }
        frames.addAll(batch);
        int excess = frames.size() - MAX_FRAMES;
        if (excess > 0) {
            frames.remove(0, excess);
        }
        // Kuyruk drain edilirken yeni çerçeve gelmişse (flag temizlenmişti ama schedule edilmemiş olabilir) yeniden planla.
        if (!pendingFrames.isEmpty() && drainScheduled.compareAndSet(false, true)) {
            Platform.runLater(this::drainPending);
        }
    }

    private void onSend() {
        long connectionId;
        try {
            connectionId = Long.parseLong(connId.getText().trim());
        } catch (NumberFormatException e) {
            Ui.showAlert(Alert.AlertType.ERROR, "Invalid connection ID: " + connId.getText());
            return;
        }
        WebSocketTunnel.sendText(connectionId, direction.getValue(), sendArea.getText());
    }

    private void show(WsFrame f) {
        if (f == null) {
            detail.clear();
            return;
        }
        connId.setText(Long.toString(f.connectionId()));
        detail.setText(Ui.clip(f.asText()));
    }

    private void offer(Held held) {
        if (!engine.wsIntercept.isEnabled() || held.isDone()) {
            held.forward(held.payload);
            return;
        }
        heldFrames.add(held);
        if (currentHeld == null) nextHeld(); else updateInterceptInfo();
    }

    private void releaseAll() {
        if (currentHeld != null) {
            currentHeld.forward(editedPayload());
            currentHeld = null;
        }
        Held held;
        while ((held = heldFrames.poll()) != null) held.forward(held.payload);
        nextHeld();
    }

    /** The bytes to forward for the frame in the editor. */
    private byte[] editedPayload() {
        // Kullanıcı editörde hiçbir değişiklik yapmadıysa orijinal baytları birebir koru
        // (kesilmiş gösterilen >400K yükler dahil).
        if (!heldEdited) {
            return currentHeld.payload;
        }
        if (heldText != null) {
            return heldText.getBytes(StandardCharsets.UTF_8);
        }
        byte[] typed = parseHex(interceptEditor.getText());
        return typed == null ? currentHeld.payload : typed;   // only when intercept is switched off on incomplete hex
    }

    private void heldTextChanged(String now) {
        heldEdited = !now.equals(heldShown);
        if (heldText != null) {
            // After every change, not once on Forward: restore() takes everything between two edits as edited.
            heldText = heldEdited ? EditedText.restore(heldText, now) : utf8(currentHeld.payload);
            return;
        }
        boolean valid = parseHex(now) != null;
        forward.setDisable(!valid);
        forwardAll.setDisable(!valid);
        payloadFormat.setText(valid ? HEX : "Invalid hex");
    }

    /** The payload as text, or null when it is not UTF-8. */
    private static String utf8(byte[] payload) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(payload)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** 32 bytes a line: the editor is slow with one very long line. */
    private static String hex(byte[] payload) {
        return HexFormat.ofDelimiter(" ").formatHex(payload).replaceAll("(.{95}) ", "$1\n");
    }

    private static byte[] parseHex(String text) {
        try {
            return HexFormat.of().parseHex(text.replaceAll("\\s+", ""));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private void nextHeld() {
        while ((currentHeld = heldFrames.poll()) != null && currentHeld.isDone()) {
            // Arada intercept kapatılıp açıldıysa zaten tamamlanmış olanları atla.
        }
        boolean has = currentHeld != null;
        forward.setDisable(!has);
        drop.setDisable(!has);
        forwardAll.setDisable(!has);
        suppressHeldListener = true;
        heldEdited = false;
        heldText = has ? utf8(currentHeld.payload) : "";
        String payload = heldText != null ? heldText : hex(currentHeld.payload);
        String shown = Ui.clip(payload);
        boolean whole = shown.equals(payload);
        interceptEditor.setText(shown);
        heldShown = interceptEditor.getText();
        interceptEditor.setEditable(has && whole);  // an edit of a cut text would forward the cut
        payloadFormat.setText(!whole ? "Read-only: too long to edit" : heldText == null ? HEX
                : heldText.chars().anyMatch(c -> c < 0x20 && "\t\n\r".indexOf(c) < 0 || c == 0x7f)
                        ? UTF8 + ", hidden control characters are kept" : UTF8);
        suppressHeldListener = false;
        updateInterceptInfo();
    }

    private void updateInterceptInfo() {
        if (currentHeld == null) {
            interceptInfo.setText("No pending frames");
            setText(interceptToggle.isSelected() ? "WebSocket [ON]" : "WebSocket");
            setGraphic(interceptToggle.isSelected() ? Ui.dot("#d6a622") : null);
        } else {
            int pendingCount = heldFrames.size() + 1;
            interceptInfo.setText(currentHeld.direction + " " + currentHeld.opcode + " on #"
                    + currentHeld.connectionId + " (" + pendingCount + " pending)");
            setText("WebSocket (" + pendingCount + ")");
            setGraphic(Ui.dot("#f85149"));
        }
    }

    private static TableColumn<WsFrame, String> column(String title, double width, Function<WsFrame, String> f) {
        TableColumn<WsFrame, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    private static VBox titled(String title, TextArea area) {
        VBox.setVgrow(area, Priority.ALWAYS);
        VBox box = new VBox(2, new Label(title), area);
        box.setPadding(new Insets(4));
        return box;
    }
}
