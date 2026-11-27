package com.harpoon.ui;

import com.harpoon.core.Http2ExpertSender;
import com.harpoon.core.Http2ExpertSender.Header;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.Tooltip;
import javafx.scene.control.cell.TextFieldTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Requester's HTTP/2 "expert" view: the header block (pseudo-headers first, then the others, in order) is edited as a
 * table and sent as real HTTP/2 frames on a dedicated connection ({@link Http2ExpertSender}); the response, its
 * trailers, RST_STREAM / GOAWAY codes, the SETTINGS exchanged and a frame log are shown. Sends are only made by the
 * Send button; the scope guard applies.
 */
final class Http2ExpertPane extends BorderPane {

    /** Where to send: host, port and TLS come from the Requester tab's own fields. */
    record Target(String host, int port, boolean tls) {
    }

    /** Editable header row. */
    static final class Row {
        final SimpleStringProperty name;
        final SimpleStringProperty value;

        Row(String name, String value) {
            this.name = new SimpleStringProperty(name);
            this.value = new SimpleStringProperty(value);
        }
    }

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final Http2ExpertSender sender;
    private final Supplier<Target> target;
    /** The History entry the owning Requester tab was opened from (0 = none), for the scope guard audit. */
    long sourceEntryId;
    private final ObservableList<Row> rows = FXCollections.observableArrayList();
    private final TableView<Row> headers = new TableView<>(rows);
    private final BodyPane body = new BodyPane(true);
    private final BodyPane response = new BodyPane(false);
    private final ObservableList<Http2ExpertSender.Frame> frameRows = FXCollections.observableArrayList();
    private final TableView<Http2ExpertSender.Frame> frames = new TableView<>(frameRows);
    private final TextArea settings = Ui.mono(false);
    private final CheckBox priorKnowledge = new CheckBox("h2c (prior knowledge)");
    private final CheckBox validate = new CheckBox("Validate headers");
    private final Button send = new Button("Send (HTTP/2)");
    private final Button cancel = new Button("Cancel");
    private final Button reload = new Button("Reload from request");
    private final Label status = new Label();
    /** The send in flight (FX thread only); {@code null} when idle. */
    private CompletableFuture<Http2ExpertSender.Result> inFlight;
    /** Incremented for every send and every cancel, so a late result of an older send is ignored. */
    private long sendSeq;
    /** What the editor was last filled from: Requester request text + TLS flag ({@code null}: never loaded). */
    private String loadedKey;
    /** The body exactly as it is in the Requester request, the text it is shown as, and the charset of that text. */
    private byte[] originalBody = new byte[0];
    private String loadedBodyText = "";
    private Charset bodyCharset = StandardCharsets.UTF_8;
    private Runnable onReload;

    Http2ExpertPane(Http2ExpertSender sender, Supplier<Target> target) {
        this.sender = sender;
        this.target = target;

        Label banner = new Label("Expert mode - dedicated connection: the request goes out as HTTP/2 frames on a new "
                + "connection that is closed afterwards (not the proxy's pooled connection). A configured upstream "
                + "proxy is used for it too.");
        banner.setWrapText(true);
        banner.getStyleClass().add("status-warn");
        banner.setPadding(new Insets(4, 8, 4, 8));

        validate.setSelected(true);
        validate.setTooltip(new Tooltip("Netty header validation for the outgoing block and the decoder (lower-case names, "
                + "legal characters). Untick to send names exactly as typed."));
        priorKnowledge.setTooltip(new Tooltip("Without HTTPS: speak HTTP/2 in clear text right away (no upgrade)"));
        send.getStyleClass().add("button-primary");
        send.setOnAction(a -> sendNow());
        cancel.setDisable(true);
        cancel.setTooltip(new Tooltip("Stop the send in flight and close its connection"));
        cancel.setOnAction(a -> cancelNow());
        reload.setTooltip(new Tooltip("Replace the header block and body below with the current Requester request "
                + "(discards the edits made here)"));
        reload.setOnAction(a -> {
            if (onReload != null) {
                onReload.run();
            }
        });
        FlowPane bar = new FlowPane(8, 6, send, cancel, reload, priorKnowledge, validate, status);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(6));

        headers.setEditable(true);
        headers.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        headers.setPlaceholder(Ui.placeholder("No headers. Add :method, :scheme, :authority and :path first."));
        TableColumn<Row, String> name = new TableColumn<>("Name");
        name.setPrefWidth(160);
        name.setCellValueFactory(cd -> cd.getValue().name);
        name.setCellFactory(TextFieldTableCell.forTableColumn());
        name.setOnEditCommit(e -> e.getRowValue().name.set(e.getNewValue()));
        TableColumn<Row, String> value = new TableColumn<>("Value");
        value.setPrefWidth(260);
        value.setCellValueFactory(cd -> cd.getValue().value);
        value.setCellFactory(TextFieldTableCell.forTableColumn());
        value.setOnEditCommit(e -> e.getRowValue().value.set(e.getNewValue()));
        headers.getColumns().add(name);
        headers.getColumns().add(value);

        Button add = new Button("Add");
        add.setOnAction(a -> {
            rows.add(new Row("x-header", ""));
            headers.getSelectionModel().selectLast();
        });
        Button remove = new Button("Remove");
        remove.setOnAction(a -> {
            Row r = headers.getSelectionModel().getSelectedItem();
            if (r != null) {
                rows.remove(r);
            }
        });
        Button up = new Button("Up");
        up.setOnAction(a -> move(-1));
        Button down = new Button("Down");
        down.setOnAction(a -> move(1));
        FlowPane headerBar = new FlowPane(6, 6, add, remove, up, down);
        VBox left = new VBox(6, new Label("Header block (pseudo-headers are sent first by the codec)"), headers, headerBar,
                Ui.titled("Body", body));
        VBox.setVgrow(headers, Priority.ALWAYS);
        left.setPadding(new Insets(6));

        frames.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        frames.setPlaceholder(Ui.placeholder("Send to see the frames exchanged on the connection."));
        frames.getColumns().add(col("Time", 100, f -> TIME.format(Instant.ofEpochMilli(f.atMillis()))));
        frames.getColumns().add(col("Dir", 50, f -> f.direction() == Http2ExpertSender.Direction.OUT ? "→" : "←"));
        frames.getColumns().add(col("Type", 110, Http2ExpertSender.Frame::type));
        frames.getColumns().add(col("Stream", 60, f -> Integer.toString(f.streamId())));
        frames.getColumns().add(col("Flags", 170, Http2ExpertSender.Frame::flags));
        frames.getColumns().add(col("Length", 70, f -> f.length() < 0 ? "HPACK" : Integer.toString(f.length())));
        frames.getColumns().add(col("Detail", 280, Http2ExpertSender.Frame::detail));
        settings.setText(settingsText(Http2ExpertSender.localSettingsPreview(), Map.of()));

        TabPane right = new TabPane(tab("Response", Ui.titled("Response", response)), tab("Frames", frames),
                tab("Settings", settings));
        SplitPane split = new SplitPane(left, right);
        split.setOrientation(Orientation.HORIZONTAL);

        VBox top = new VBox(banner, bar);
        setTop(top);
        setCenter(split);
    }

    /** What "Reload from request" does: the owner calls {@link #load} with the current Requester request. */
    void setOnReload(Runnable action) {
        this.onReload = action;
    }

    /**
     * Fills the editor from the Requester request, replacing any edits made here.
     *
     * @param requestText  the HTTP/1-style request text
     * @param requestBytes the same request as bytes (its body is sent as is while the body is not edited here);
     *                     {@code null}: the body text encoded with {@code charset}
     * @param charset      the charset the body part of {@code requestText} was decoded with
     */
    void load(String requestText, byte[] requestBytes, Charset charset, boolean tls) {
        rows.clear();
        for (Header h : Http2ExpertSender.fromHttp1(requestText, tls)) {
            rows.add(new Row(h.name(), h.value()));
        }
        bodyCharset = charset == null ? StandardCharsets.UTF_8 : charset;
        loadedBodyText = Http2ExpertSender.bodyOf(requestText);
        originalBody = requestBytes == null ? loadedBodyText.getBytes(bodyCharset) : bodyOf(requestBytes);
        body.showPlain(loadedBodyText);
        loadedKey = key(requestText, tls);
    }

    /**
     * {@link #load} only when the Requester request (text or TLS flag) differs from what the editor was last filled
     * from, so leaving and reopening the view keeps the header and body edits made here.
     *
     * @return whether the editor was (re)filled
     */
    boolean loadIfChanged(String requestText, byte[] requestBytes, Charset charset, boolean tls) {
        if (key(requestText, tls).equals(loadedKey)) {
            return false;
        }
        load(requestText, requestBytes, charset, tls);
        return true;
    }

    private static String key(String requestText, boolean tls) {
        return (tls ? "https\n" : "http\n") + (requestText == null ? "" : requestText);
    }

    /** The bytes after the blank line of a wire request (empty when there is none). */
    static byte[] bodyOf(byte[] wire) {
        for (int i = 0; i + 3 < wire.length; i++) {
            if (wire[i] == '\r' && wire[i + 1] == '\n' && wire[i + 2] == '\r' && wire[i + 3] == '\n') {
                return java.util.Arrays.copyOfRange(wire, i + 4, wire.length);
            }
        }
        return new byte[0];
    }

    /**
     * The DATA payload: the original body bytes while the body text is as loaded, otherwise the edited text encoded
     * with the charset it was decoded with (ISO-8859-1 keeps arbitrary bytes, UTF-8 for a body that was valid UTF-8).
     */
    static byte[] payload(String currentText, String loadedText, byte[] original, Charset charset) {
        String now = currentText == null ? "" : currentText;
        return now.equals(loadedText) ? original.clone() : now.getBytes(charset);
    }

    /** The body bytes Send would put on the wire now. */
    byte[] payload() {
        return payload(body.rawText(), loadedBodyText, originalBody, bodyCharset);
    }

    BodyPane bodyPane() {
        return body;
    }

    ObservableList<Row> rows() {
        return rows;
    }

    List<Header> headerList() {
        List<Header> out = new ArrayList<>();
        for (Row r : rows) {
            String n = r.name.get() == null ? "" : r.name.get().strip();
            if (!n.isEmpty()) {
                out.add(new Header(n, r.value.get() == null ? "" : r.value.get()));
            }
        }
        return out;
    }

    private void move(int delta) {
        int i = headers.getSelectionModel().getSelectedIndex();
        int j = i + delta;
        if (i < 0 || j < 0 || j >= rows.size()) {
            return;
        }
        Row r = rows.remove(i);
        rows.add(j, r);
        headers.getSelectionModel().select(j);
    }

    private void sendNow() {
        Target t = target.get();
        if (t == null) {
            status.setText("Invalid port");
            return;
        }
        byte[] payload = payload();
        String proxy = sender.proxyLabel();
        long seq = ++sendSeq;
        send.setDisable(true);
        cancel.setDisable(false);
        status.setText("Sending on a dedicated connection" + via(proxy) + "…");
        Http2ExpertSender.Request h2Request = new Http2ExpertSender.Request(t.host(), t.port(), t.tls(),
                priorKnowledge.isSelected(), headerList(), payload, validate.isSelected());
        CompletableFuture<Http2ExpertSender.Result> f = com.harpoon.core.ScopeGuard.withEntry(sourceEntryId,
                () -> sender.send(h2Request, Http2ExpertSender.DEFAULT_TIMEOUT_MS));
        inFlight = f;
        f.whenComplete((r, err) -> Platform.runLater(() -> completed(seq, r, err)));
    }

    /** FX thread. A result of a send that was cancelled or replaced by a newer one is dropped. */
    void completed(long seq, Http2ExpertSender.Result r, Throwable err) {
        if (seq != sendSeq) {
            return;
        }
        inFlight = null;
        send.setDisable(false);
        cancel.setDisable(true);
        Throwable cause = err instanceof CompletionException && err.getCause() != null ? err.getCause() : err;
        if (cause instanceof CancellationException) {
            status.setText("Cancelled");
        } else if (cause != null) {
            status.setText("Failed: " + (cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage()));
        } else {
            show(r);
        }
    }

    /** Cancels the send in flight: its dedicated connection is closed and Send is available again. */
    void cancelNow() {
        CompletableFuture<Http2ExpertSender.Result> f = inFlight;
        if (f == null) {
            return;
        }
        inFlight = null;
        sendSeq++; // geç gelen sonuç yok sayılır
        f.cancel(true);
        send.setDisable(false);
        cancel.setDisable(true);
        status.setText("Cancelled");
    }

    /** Test hook: the current send sequence number. */
    long sendSeq() {
        return sendSeq;
    }

    String statusText() {
        return status.getText();
    }

    private static String via(String proxy) {
        return proxy == null ? "" : " via upstream proxy " + proxy;
    }

    void show(Http2ExpertSender.Result r) {
        frameRows.setAll(r.frames());
        settings.setText(settingsText(r.localSettings(), r.remoteSettings()));
        StringBuilder sb = new StringBuilder();
        if (r.status() > 0) {
            for (Header h : r.headers()) {
                sb.append(h.name()).append(": ").append(h.value()).append('\n');
            }
            sb.append('\n').append(new String(r.body(), StandardCharsets.UTF_8));
            if (r.truncated()) {
                sb.append("\n\n--- response body truncated at ").append(size(r.body().length)).append(" ---\n");
            }
            if (!r.trailers().isEmpty()) {
                sb.append("\n\n--- trailers ---\n");
                for (Header h : r.trailers()) {
                    sb.append(h.name()).append(": ").append(h.value()).append('\n');
                }
            }
        }
        if (r.goAway() != null) {
            sb.append("\n--- GOAWAY ").append(r.goAway().errorName()).append(" (").append(r.goAway().errorCode())
                    .append("), last stream ").append(r.goAway().lastStreamId())
                    .append(r.goAway().debug().isEmpty() ? "" : ": " + r.goAway().debug()).append('\n');
        }
        if (r.resetCode() != null) {
            sb.append("\n--- RST_STREAM ").append(r.resetName()).append(" (").append(r.resetCode()).append(")\n");
        }
        response.showPlain(sb.toString());
        String via = via(r.viaProxy());
        status.setText(r.ok() ? ":status " + r.status() + ", " + r.body().length + " bytes"
                + (r.truncated() ? " (truncated at " + size(r.body().length) + ")" : "") + ", " + r.durationMillis() + " ms, "
                + r.frames().size() + " frames" + (via.isEmpty() ? "" : "," + via)
                : r.error() + (via.isEmpty() ? "" : " (" + via.strip() + ")"));
    }

    String responseText() {
        return response.rawText();
    }

    private static String size(int bytes) {
        return bytes > 0 && bytes % (1024 * 1024) == 0 ? (bytes / (1024 * 1024)) + " MiB" : bytes + " bytes";
    }

    private static String settingsText(Map<String, Long> local, Map<String, Long> remote) {
        StringBuilder sb = new StringBuilder("SETTINGS sent by Harpoon:\n");
        local.forEach((k, v) -> sb.append("  ").append(k).append(" = ").append(v).append('\n'));
        sb.append("\nSETTINGS received from the server:\n");
        if (remote.isEmpty()) {
            sb.append("  (none yet)\n");
        }
        remote.forEach((k, v) -> sb.append("  ").append(k).append(" = ").append(v).append('\n'));
        return sb.toString();
    }

    private static Tab tab(String title, javafx.scene.Node content) {
        Tab t = new Tab(title, content);
        t.setClosable(false);
        return t;
    }

    private static TableColumn<Http2ExpertSender.Frame, String> col(String title, double width,
                                                                   Function<Http2ExpertSender.Frame, String> f) {
        TableColumn<Http2ExpertSender.Frame, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
