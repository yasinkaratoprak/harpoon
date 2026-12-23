package com.harpoon.ui;

import com.harpoon.core.HexDump;
import com.harpoon.core.RawH1Sender;
import com.harpoon.core.RawH1Split;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.WireText;
import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextField;
import javafx.scene.control.TextFormatter;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * Requester's "Raw" view: the request is edited as wire bytes with visible CR / LF markers ({@link WireText}) and sent
 * byte for byte by {@link RawH1Sender} on a dedicated HTTP/1.1 connection, in one flush or in user-defined writes.
 * The response is shown as raw bytes, as hex, and split into messages on a best-effort basis ({@link RawH1Split}).
 * The connection is closed after the response, or kept open so the next request goes out on the same socket.
 * Only the buttons send; the scope guard applies to every send.
 */
final class RawH1Pane extends BorderPane {

    static final String CLOSE_AFTER = "Close after response";
    static final String KEEP_OPEN = "Keep open";
    /** Most bytes the raw and hex views render (the whole response is kept for Parsed and saving). */
    static final int MAX_VIEW_BYTES = 1024 * 1024;
    static final int MAX_HEX_BYTES = 64 * 1024;

    private final RawH1Sender sender;
    private final Supplier<RawH1Sender.Target> target;
    /** The History entry the owning Requester tab was opened from (0 = none), for the scope guard audit. */
    long sourceEntryId;
    private final BodyPane request = new BodyPane(true);
    private final BodyPane requestHex = new BodyPane(false);
    private final BodyPane responseRaw = new BodyPane(false);
    private final BodyPane responseHex = new BodyPane(false);
    private final BodyPane parsed = new BodyPane(false);
    private final ComboBox<String> messagePicker = new ComboBox<>();
    private final Label requestInfo = new Label();
    private final Label responseInfo = new Label();
    private final Label connectionInfo = new Label("No open connection");
    private final Label status = new Label();
    private final Button send = new Button("Send (raw)");
    private final Button sendAgain = new Button("Send again on same connection");
    private final Button cancel = new Button("Cancel");
    private final Button closeConnection = new Button("Close connection");
    private final Button insertSplit = new Button("Insert write split");
    private final ChoiceBox<String> connectionMode = new ChoiceBox<>();
    private final TextField chunkSize = new TextField("0");
    private final TextField chunkDelay = new TextField("0");
    private final TextField idleTimeout = new TextField(Long.toString(RawH1Sender.DEFAULT_IDLE_TIMEOUT_MS));
    private final TextField maxResponseKib = new TextField(Integer.toString(RawH1Sender.DEFAULT_MAX_RESPONSE / 1024));
    private final PauseTransition recount = new PauseTransition(Duration.millis(150));
    private final TabPane requestTabs;
    private final Tab hexTab = tab("Hex", Ui.titled("Bytes that will be sent", requestHex));
    private final TabPane responseTabs;
    private boolean loading;
    private String lastLoaded;
    private RawH1Sender.Connection connection;
    private RawH1Sender.Exchange inFlight;
    private List<RawH1Split.Message> messages = List.of();
    private byte[] lastEarly = new byte[0];

    RawH1Pane(RawH1Sender sender, Supplier<RawH1Sender.Target> target) {
        this.sender = sender;
        this.target = target;

        Label banner = new Label("Raw mode - byte-exact: the bytes on the left go out exactly as shown on a dedicated "
                + "HTTP/1.1 connection (" + WireText.CR_MARK + " CR, " + WireText.LF_MARK + " LF, " + WireText.TAB_MARK
                + " TAB, \\xHH any byte, " + WireText.SPLIT_MARK + " write split). No Content-Length fix, session rules, "
                + "Rewrite Rules or extensions.");
        banner.setWrapText(true);
        banner.getStyleClass().add("status-warn");
        banner.setPadding(new Insets(4, 8, 4, 8));

        send.getStyleClass().add("button-primary");
        send.setTooltip(new Tooltip("Open a new connection and send the bytes (closes a connection kept open before)"));
        send.setOnAction(a -> sendNow(false, null));
        sendAgain.setTooltip(new Tooltip("Write the bytes on the connection kept open by the last send"));
        sendAgain.setOnAction(a -> sendNow(true, null));
        cancel.setTooltip(new Tooltip("Stop this send and close its connection"));
        cancel.setOnAction(a -> {
            if (inFlight != null) {
                inFlight.cancel();
            }
        });
        closeConnection.setOnAction(a -> closeConnection());
        insertSplit.setTooltip(new Tooltip("Mark a write boundary at the caret: the bytes before and after go out in "
                + "separate writes (the marker is not sent)"));
        insertSplit.setOnAction(a -> {
            request.area().insertText(request.area().getCaretPosition(), String.valueOf(WireText.SPLIT_MARK));
            request.area().requestFocus();
        });
        connectionMode.getItems().addAll(CLOSE_AFTER, KEEP_OPEN);
        connectionMode.setValue(CLOSE_AFTER);
        connectionMode.setTooltip(new Tooltip("Keep open: the connection stays up after the response for "
                + "\"Send again on same connection\""));
        chunkSize.setPrefColumnCount(5);
        chunkSize.setTooltip(new Tooltip("Cut every write into pieces of at most this many bytes (0 = no cut)"));
        chunkDelay.setPrefColumnCount(5);
        chunkDelay.setTooltip(new Tooltip("Pause between two writes, in ms (at most " + RawH1Sender.MAX_CHUNK_DELAY_MS + ")"));
        idleTimeout.setPrefColumnCount(5);
        idleTimeout.setTooltip(new Tooltip("The response is over when nothing arrives for this many ms"));
        maxResponseKib.setPrefColumnCount(6);
        maxResponseKib.setTooltip(new Tooltip("Stop reading (and close) after this many KiB"));
        FlowPane bar = new FlowPane(8, 6, send, sendAgain, cancel, closeConnection, Ui.labeled("Connection:", connectionMode),
                insertSplit, Ui.labeled("Chunk bytes:", chunkSize), Ui.labeled("Delay ms:", chunkDelay),
                Ui.labeled("Idle ms:", idleTimeout), Ui.labeled("Max KiB:", maxResponseKib), connectionInfo, status);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(6));
        for (Region r : new Region[] {send, sendAgain, cancel, closeConnection, insertSplit}) {
            r.setMinWidth(Region.USE_PREF_SIZE);
        }

        request.hideViewModes();
        requestHex.hideViewModes();
        responseRaw.hideViewModes();
        responseHex.hideViewModes();
        request.area().setTextFormatter(new TextFormatter<>(this::markLineBreaks));
        request.area().textProperty().addListener((o, a, b) -> {
            if (!loading) {
                recount.playFromStart();
            }
        });
        recount.setOnFinished(e -> refreshRequestInfo());
        requestInfo.getStyleClass().add("hint-label");
        responseInfo.getStyleClass().add("hint-label");
        responseInfo.setWrapText(true);
        requestTabs = new TabPane(tab("Request bytes", Ui.titled("Request", request)), hexTab);
        requestTabs.getSelectionModel().selectedItemProperty().addListener((o, a, now) -> {
            if (now == hexTab) {
                refreshHex();
            }
        });
        VBox left = new VBox(4, requestTabs, requestInfo);
        VBox.setVgrow(requestTabs, Priority.ALWAYS);
        left.setPadding(new Insets(4));

        messagePicker.setMaxWidth(Double.MAX_VALUE);
        messagePicker.setPromptText("Send to see the response split into messages");
        messagePicker.setOnAction(a -> showMessage(messagePicker.getSelectionModel().getSelectedIndex()));
        VBox parsedBox = new VBox(4, messagePicker, Ui.titled("Message", parsed));
        VBox.setVgrow(parsedBox.getChildren().get(1), Priority.ALWAYS);
        responseTabs = new TabPane(tab("Raw bytes", Ui.titled("Response", responseRaw)),
                tab("Hex", Ui.titled("Response bytes", responseHex)), tab("Parsed", parsedBox));
        VBox right = new VBox(4, responseTabs, responseInfo);
        VBox.setVgrow(responseTabs, Priority.ALWAYS);
        right.setPadding(new Insets(4));

        SplitPane split = new SplitPane(left, right);
        split.setOrientation(Orientation.HORIZONTAL);
        setTop(new VBox(banner, bar));
        setCenter(split);
        updateButtons();
    }

    /** Loads wire bytes into the editor (the Requester request when the view is opened). */
    void load(byte[] wire) {
        loading = true;
        try {
            request.showPlain(WireText.encode(wire));
        } finally {
            loading = false;
        }
        refreshRequestInfo();
        if (hexTab.isSelected()) {
            refreshHex();
        }
    }

    /**
     * Loads {@code wire} unless the editor already holds raw edits made from the same Requester text
     * ({@code sourceText}), so switching views back and forth keeps them.
     */
    void loadIfChanged(String sourceText, byte[] wire) {
        if (lastLoaded != null && lastLoaded.equals(sourceText)) {
            return;
        }
        lastLoaded = sourceText;
        load(wire);
    }

    /**
     * Loads the request of another exchange and drops the raw edits. A connection kept open to another target is closed,
     * as when the view is left: "Send again" would write this request to that host.
     */
    void follow(String sourceText, byte[] wire) {
        if (connection != null && !connection.target().equals(target.get())) {
            closeConnection();
        }
        lastLoaded = sourceText;
        load(wire);
    }

    /** What would be sent now: the bytes and the write splits typed in the editor. */
    WireText.Decoded decoded() {
        return WireText.decode(request.area().getText());
    }

    /** Closes a kept-open connection (the Requester tab was closed or the view left). */
    void closeConnection() {
        RawH1Sender.Connection c = connection;
        connection = null;
        if (c != null) {
            c.close();
        }
        updateButtons();
    }

    private TextFormatter.Change markLineBreaks(TextFormatter.Change change) {
        if (loading) {
            return change;
        }
        String ins = change.getText();
        String ctl = change.getControlText();
        int start = change.getRangeStart();
        if (!ins.isEmpty()) {
            WireText.Insertion a = WireText.adaptInsertion(ins, start > 0 ? ctl.charAt(start - 1) : -1);
            if (a != null) {
                change.setText(a.text());
                int caret = start + a.caret();
                change.selectRange(caret, caret);
            }
        } else if (change.isDeleted()) {
            int end = change.getRangeEnd();
            // ␊ silinince ardındaki düzen satır sonu da gider: görünen satır kırılması gönderilen LF'yi gösterir.
            if (end > start && ctl.charAt(end - 1) == WireText.LF_MARK && end < ctl.length() && ctl.charAt(end) == '\n') {
                change.setRange(start, end + 1);
                change.selectRange(start, start);
            }
        }
        return change;
    }

    private void refreshHex() {
        requestHex.showPlain(hexPreview(decoded().bytes()));
    }

    private void refreshRequestInfo() {
        WireText.Decoded d = decoded();
        int writes = WireText.pieceCount(d.bytes().length, d.splits(), parseInt(chunkSize.getText(), 0));
        requestInfo.setText(d.bytes().length + " bytes, " + writes + (writes == 1 ? " write" : " writes"));
    }

    private RawH1Sender.Options options() {
        WireText.Decoded d = decoded();
        int max = parseInt(maxResponseKib.getText(), RawH1Sender.DEFAULT_MAX_RESPONSE / 1024);
        return RawH1Sender.Options.defaults()
                .withWrites(d.splits(), parseInt(chunkSize.getText(), -1), parseLong(chunkDelay.getText(), -1))
                .withTimeouts(RawH1Sender.DEFAULT_RESPONSE_TIMEOUT_MS, parseLong(idleTimeout.getText(), -1))
                .withMaxResponseBytes((int) Math.min((long) max * 1024, Integer.MAX_VALUE))
                .withKeepOpen(KEEP_OPEN.equals(connectionMode.getValue()));
    }

    private void sendNow(boolean again, String override) {
        byte[] bytes = decoded().bytes();
        RawH1Sender.Options o = options();
        RawH1Sender.Exchange x;
        if (again) {
            RawH1Sender.Connection c = connection;
            if (c == null || !c.isOpen()) {
                status.setText("No open connection: use Send.");
                updateButtons();
                return;
            }
            x = ScopeGuard.withEntry(sourceEntryId, () -> override == null ? c.sendAgain(bytes, o)
                    : ScopeGuard.withOverride(override, () -> c.sendAgain(bytes, o)));
        } else {
            RawH1Sender.Target t = target.get();
            if (t == null) {
                status.setText("Invalid port");
                return;
            }
            closeConnection();
            x = ScopeGuard.withEntry(sourceEntryId, () -> override == null ? sender.send(t, bytes, o)
                    : ScopeGuard.withOverride(override, () -> sender.send(t, bytes, o)));
            connection = x.connection();
            watch(x.connection());
        }
        inFlight = x;
        status.setText(again ? "Sending on the open connection…" : "Sending on a new connection…");
        updateButtons();
        RawH1Sender.Exchange sent = x;
        // Görünüm metinleri (kodlama, hex, bölme) Netty olay döngüsünde değil, arka plan havuzunda hazırlanır.
        x.result().whenCompleteAsync((r, err) -> {
            View v = null;
            if (err == null) {
                try {
                    v = View.of(r, bytes);
                } catch (RuntimeException e) {
                    // Bölme/görünüm hazırlanamasa da baytlar gösterilir ve düğmeler geri gelir (bölme yalnızca gösterimdir).
                    v = View.rawOnly(r);
                }
            }
            View view = v;
            Platform.runLater(() -> finished(sent, again, r, view, err));
        });
    }

    private void finished(RawH1Sender.Exchange x, boolean again, RawH1Sender.Result r, View v, Throwable err) {
        if (inFlight == x) {
            inFlight = null;
        }
        ScopeGuard.BlockedException blocked = ScopeOverrideDialog.blocked(err);
        if (blocked != null) {
            status.setText("Blocked (out of scope)");
            responseRaw.showPlain(blocked.getMessage());
            updateButtons();
            String reason = ScopeOverrideDialog.ask(blocked.decision());
            if (reason != null) {
                sendNow(again, reason);
            }
            return;
        }
        if (err != null) {
            status.setText("Failed: " + Ui.message(err));
            updateButtons();
            return;
        }
        show(r, v);
        updateButtons();
    }

    /** Shows a result (also a test hook). */
    void show(RawH1Sender.Result r) {
        show(r, View.of(r, r.request()));
    }

    private void show(RawH1Sender.Result r, View v) {
        responseRaw.showPlain(v.raw());
        responseHex.showPlain(v.hex());
        messages = v.messages();
        lastEarly = r.early();
        List<String> items = new ArrayList<>();
        for (int i = 0; i < messages.size(); i++) {
            items.add((i + 1) + ". " + messages.get(i).summary());
        }
        if (r.early().length > 0) {
            items.add("Early bytes: " + r.early().length + " byte(s) that arrived before this request was written");
        }
        messagePicker.getItems().setAll(items);
        if (!items.isEmpty()) {
            messagePicker.getSelectionModel().select(0);
            showMessage(0);
        } else {
            parsed.showPlain(r.response().length == 0 ? "(no response bytes)" : "(the response could not be split into messages)");
        }
        // Yazma planı yarıda kaldıysa (sunucu kapattı, sınır, iptal) gönderilmeyen kısım görünür olsun.
        long sentBytes = r.writeSizes().stream().mapToLong(Integer::longValue).sum();
        boolean cut = sentBytes < r.request().length && r.end() != RawH1Sender.End.FAILED;
        StringBuilder sb = new StringBuilder();
        sb.append(r.response().length).append(" bytes, ended: ").append(r.end().text());
        sb.append(" | ").append(r.writeSizes().size()).append(r.writeSizes().size() == 1 ? " write" : " writes");
        if (r.writeSizes().size() > 1 && r.writeSizes().size() <= 12) {
            sb.append(" ").append(r.writeSizes());
        }
        if (cut) {
            sb.append(" | only ").append(sentBytes).append(" of ").append(r.request().length).append(" bytes sent");
        }
        sb.append(" | ").append(r.timings().describe());
        if (r.alpn() != null) {
            sb.append(" | ALPN ").append(r.alpn());
        }
        sb.append(" | request #").append(r.number()).append(r.reused() ? " on a reused connection" : " on a new connection");
        if (messages.size() > 1) {
            sb.append(" | ").append(messages.size()).append(" messages on the wire");
        }
        responseInfo.setText(sb.toString());
        status.setText(cut && r.end() == RawH1Sender.End.CLOSED
                ? "Server closed after " + sentBytes + " of " + r.request().length + " bytes sent"
                : r.ok() ? (r.connectionOpen() ? "Done - connection kept open" : "Done - connection closed") : r.error());
    }

    private void showMessage(int index) {
        if (index < 0) {
            return;
        }
        if (index >= messages.size()) {
            parsed.showPlain(WireText.encode(lastEarly));
            return;
        }
        RawH1Split.Message m = messages.get(index);
        if (m.framing() == RawH1Split.Framing.UNPARSED) {
            parsed.showPlain(WireText.encode(m.body()));
        } else {
            parsed.showHeadAndBody(m.displayText(), m.bodyCharset());
        }
    }

    private void watch(RawH1Sender.Connection c) {
        c.closeFuture().thenRun(() -> Platform.runLater(this::updateButtons));
    }

    private void updateButtons() {
        boolean busy = inFlight != null;
        RawH1Sender.Connection c = connection;
        boolean open = c != null && c.isOpen();
        send.setDisable(busy);
        sendAgain.setDisable(busy || !open);
        cancel.setDisable(!busy);
        closeConnection.setDisable(busy || !open);
        if (open) {
            RawH1Sender.Target t = c.target();
            connectionInfo.setText("Open: " + t.host() + ":" + t.port() + (t.tls() ? " (TLS)" : "") + ", "
                    + c.exchanges() + (c.exchanges() == 1 ? " request" : " requests"));
        } else {
            connectionInfo.setText("No open connection");
        }
    }

    /** View texts prepared off the FX thread. */
    private record View(String raw, String hex, List<RawH1Split.Message> messages) {
        static View of(RawH1Sender.Result r, byte[] request) {
            return new View(raw(r), hexPreview(r.response()), RawH1Split.split(r.response(), method(request)));
        }

        /** Without the message split, for when it could not be made. */
        static View rawOnly(RawH1Sender.Result r) {
            return new View(raw(r), hexPreview(r.response()), List.of());
        }

        private static String raw(RawH1Sender.Result r) {
            byte[] res = r.response();
            byte[] shown = res.length > MAX_VIEW_BYTES ? Arrays.copyOf(res, MAX_VIEW_BYTES) : res;
            return res.length == 0 ? (r.ok() ? "(no response bytes)" : r.error()) : WireText.encode(shown)
                    + (shown.length < res.length ? "\n[... raw view shows " + shown.length + " of " + res.length + " bytes]" : "");
        }
    }

    private static String method(byte[] request) {
        int sp = 0;
        while (sp < request.length && sp < 16 && request[sp] != ' ') {
            sp++;
        }
        return new String(request, 0, sp, java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    static String hexPreview(byte[] b) {
        if (b.length <= MAX_HEX_BYTES) {
            return HexDump.hex(b);
        }
        return HexDump.hex(Arrays.copyOf(b, MAX_HEX_BYTES)) + "\n[... hex view shows " + MAX_HEX_BYTES + " of " + b.length + " bytes]";
    }

    private static int parseInt(String s, int fallback) {
        try {
            return Integer.parseInt(s.strip());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static long parseLong(String s, long fallback) {
        try {
            return Long.parseLong(s.strip());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static Tab tab(String title, javafx.scene.Node content) {
        Tab t = new Tab(title, content);
        t.setClosable(false);
        return t;
    }

    // test hooks
    BodyPane requestPane() {
        return request;
    }

    ComboBox<String> messagePicker() {
        return messagePicker;
    }
}
