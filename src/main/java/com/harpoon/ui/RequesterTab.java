package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.EnvironmentStore;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequesterCollections;
import com.harpoon.core.RequestPipeline;
import com.harpoon.core.RequestSender;
import com.harpoon.core.ScopeGuard;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.VPos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.MenuButton;
import javafx.scene.control.MenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;

import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/** Bir isteği düzenleyip istediğin kadar tekrar göndermeni sağlar. */
final class RequesterTab extends Tab {

    private record HistoryItem(
            String host, String port, boolean tls,
            String rawRequest, byte[] responseBytes, String errorText, String statusText, byte[] sentRequest) {
    }

    private final TextField host = new TextField();
    private final TextField port = new TextField();
    private final CheckBox tls = new CheckBox("HTTPS");
    private final CheckBox applySessionRules = new CheckBox("Apply session rules");
    // Boru hattı anahtarları sekme başınadır; varsayılan KAPALI = Requester'ın bugünkü davranışı (istek yazıldığı gibi gider).
    private final CheckBox applyRewrite = new CheckBox("Apply Rewrite Rules");
    private final CheckBox applyExtensions = new CheckBox("Apply extensions");
    private final CheckBox refreshLength = new CheckBox("Refresh Content-Length");
    /** Opt-in, off by default: without it the jar never touches a Requester request. */
    private final CheckBox applyCookieJar = new CheckBox("Apply cookie jar");
    private final Label appliedInfo = new Label();
    private final BodyPane request = new BodyPane(true);
    private final BodyPane response = new BodyPane(false);
    private final Label status = new Label();
    private final Button send = new Button("Send");
    /** Switches the editor area to the HTTP/2 expert view (dedicated connection, frame log). */
    private final javafx.scene.control.ToggleButton h2Toggle = new javafx.scene.control.ToggleButton("HTTP/2 expert");
    private Http2ExpertPane h2Pane;
    /** Switches to the byte-exact HTTP/1.1 view (visible CR/LF, dedicated connection, write and connection control). */
    private final javafx.scene.control.ToggleButton rawToggle = new javafx.scene.control.ToggleButton("Raw (byte-exact)");
    private RawH1Pane rawPane;
    private final Button cancelSend = new Button("Cancel");
    /** The request sent from the normal editor that has no result yet. */
    private java.util.concurrent.CompletableFuture<byte[]> inFlight;
    private boolean closed;
    /** One-shot scope override reason for the next Send only (set by the override dialog, then cleared). */
    private String pendingOverride;
    /** The History entry this tab was opened from (0 = none): the scope guard audits it with every request sent here. */
    private final long sourceEntryId;
    private final Button prevBtn = new Button("◀");
    private final Button nextBtn = new Button("▶");
    private final Label historyInfo = new Label();
    private final List<HistoryItem> history = new ArrayList<>();
    private int historyIndex = -1;
    private final Charset charset;
    private final EnvironmentPicker environment;

    RequesterTab(Engine engine, String title, Entry source, Consumer<String> sendToDecoder) {
        this(engine,title,source,sendToDecoder,e -> { });
    }

    RequesterTab(Engine engine, String title, Entry source, Consumer<String> sendToDecoder, Consumer<Entry> toGraphQl) {
        super(title);
        sourceEntryId = source.id();
        setClosable(true);
        Ui.enableTabRename(this);
        environment = new EnvironmentPicker(engine.environments);
        appliedInfo.getStyleClass().add("hint-label");
        applyRewrite.setTooltip(new Tooltip("Run this tab's requests through Rewrite Rules, like proxy traffic"));
        applyExtensions.setTooltip(new Tooltip("Run this tab's requests and responses through the loaded extensions"));
        refreshLength.setTooltip(new Tooltip("Fix a Content-Length that matched the body before a rule changed it "
                + "(a deliberately wrong one is left alone)"));
        applyCookieJar.setTooltip(new Tooltip("Add matching cookies from Config → Cookie jar to the Cookie header; "
                + "a cookie name already in the request is kept as typed. Off by default."));
        var view = RawHttp.toView(source.request(), false);
        charset = view.bodyCharset();
        request.showHeadAndBody(view.text(), charset);
        host.setText(source.host());
        port.setText(Integer.toString(source.port()));
        tls.setSelected(source.tls());
        applySessionRules.setSelected(true);
        port.setPrefColumnCount(5);
        host.setPrefColumnCount(22);
        Ui.attachDecoderMenu(request.area(), sendToDecoder);
        Ui.attachDecoderMenu(response.area(), sendToDecoder);

        if (source.response() != null) {
            var resView = RawHttp.toView(source.response(), true);
            response.showView(resView);
            String st = source.response().length + " bytes, " + source.durationMillis() + " ms";
            status.setText(st);
            history.add(new HistoryItem(source.host(), Integer.toString(source.port()), source.tls(),
                    view.text(), source.response(), null, st, source.request()));
            historyIndex = 0;
        }
        updateHistoryButtons();

        prevBtn.setTooltip(new Tooltip("Previous sent request/response"));
        nextBtn.setTooltip(new Tooltip("Next sent request/response"));
        prevBtn.setOnAction(a -> navigateHistory(-1));
        nextBtn.setOnAction(a -> navigateHistory(1));

        send.setDefaultButton(false);
        send.getStyleClass().add("button-primary");
        send.setTooltip(new Tooltip("Send request (Ctrl+Enter / Cmd+Enter)"));
        send.setOnAction(a -> {
            int p;
            try {
                p = Ui.port(port.getText());
            } catch (NumberFormatException e) {
                status.setText("Invalid port");
                return;
            }
            String reqTextSnapshot = request.rawText();
            String hostSnapshot = host.getText().trim();
            String portSnapshot = port.getText().trim();
            boolean tlsSnapshot = tls.isSelected();
            status.setText("Sending…");
            long t0 = System.currentTimeMillis();
            byte[] wire = RawHttp.fromView(reqTextSnapshot, charset);
            // Explicit "apply environment" step: only when one is picked, and before the session-aware sender,
            // so a value a session rule injects on retry is never touched by it (no double substitution).
            String envName = environment.selected();
            if (envName != null) {
                EnvironmentStore.Applied applied = engine.environments.apply(wire, envName);
                wire = applied.wire();
                environment.show(applied);
            } else {
                environment.show(null);
            }
            String jarNote = "";
            if (applyCookieJar.isSelected()) {
                var applied = engine.cookies.apply(wire, hostSnapshot, tlsSnapshot, System.currentTimeMillis());
                wire = applied.wire();
                jarNote = applied.added().isEmpty() ? "Cookie jar: nothing matched · " : "Cookie jar: +" + String.join(", ", applied.added()) + " · ";
            }
            String jarPrefix = jarNote;
            RequestPipeline.Options options = RequestPipeline.Options.defaults(RequestPipeline.Source.REQUESTER)
                    .withSession(applySessionRules.isSelected())
                    .withRewrite(applyRewrite.isSelected())
                    .withExtensions(applyExtensions.isSelected())
                    .withRefreshContentLength(refreshLength.isSelected());
            byte[] sendWire = wire;
            // The bytes that actually left (after environment, cookie jar and pipeline stages): kept with the
            // history item so "Create finding" stores the exchange as it happened, not the editor text.
            java.util.concurrent.atomic.AtomicReference<byte[]> sentWire = new java.util.concurrent.atomic.AtomicReference<>(sendWire);
            java.util.function.Supplier<java.util.concurrent.CompletableFuture<byte[]>> go;
            if (options.applyRewrite() || options.applyExtensions() || options.refreshContentLength()) {
                go = () -> engine.pipeline.send(RequestPipeline.Source.REQUESTER, options, hostSnapshot, p, tlsSnapshot, sendWire, 0)
                        .thenApply(exchange -> {
                            if (exchange.request() != null) {
                                sentWire.set(exchange.request());
                            }
                            Platform.runLater(() -> appliedInfo.setText(jarPrefix + exchange.summary()));
                            return exchange.response();
                        });
            } else {
                // bugünkü yol, bayt bayt: doğrudan gönderici (yalnızca oturum kuralları seçimi)
                RequestSender sender = options.applySession()
                        ? engine.senderFor(ScopeGuard.Source.REQUESTER) : engine.upstreamFor(ScopeGuard.Source.REQUESTER);
                appliedInfo.setText(jarPrefix + (options.applySession() ? "Applied: session rules" : "Sent as typed"));
                go = () -> sender.send(hostSnapshot, p, tlsSnapshot, sendWire);
            }
            // Bir kerelik kapsam override'ı yalnızca bu gönderime uygulanır ve hemen tüketilir.
            String override = pendingOverride;
            pendingOverride = null;
            java.util.concurrent.CompletableFuture<byte[]> sent = ScopeGuard.withEntry(sourceEntryId,
                    () -> override == null ? go.get() : ScopeGuard.withOverride(override, go));
            inFlight = sent;
            updateSendState();
            int shownWhenSent = historyIndex;
            sent.whenComplete((res, sendError) -> {
                    // Decompressing and decoding a large body takes long enough to freeze the window: not on its thread.
                    RawHttp.View decoded = null;
                    Throwable failure = sendError;
                    if (failure == null) {
                        try {
                            decoded = RawHttp.toView(res, true);
                        } catch (RuntimeException e) {
                            failure = e;
                        }
                    }
                    RawHttp.View resView = decoded;
                    Throwable err = failure;
                    Platform.runLater(() -> {
                        inFlight = null;
                        updateSendState();
                        if (closed) {
                            return;
                        }
                        long ms = System.currentTimeMillis() - t0;
                        ScopeGuard.BlockedException blocked = ScopeOverrideDialog.blocked(err);
                        if (blocked != null) {
                            response.showPlain(blocked.getMessage());
                            status.setText("Blocked (out of scope)");
                            String reason = ScopeOverrideDialog.ask(blocked.decision());
                            if (reason != null) {
                                pendingOverride = reason;
                                send.fire();
                            }
                            return;
                        }
                        // The user went to another exchange while waiting: that one stays, the new one is behind "Next".
                        boolean show = historyIndex == shownWhenSent;
                        HistoryItem item;
                        if (err != null) {
                            boolean cancelled = sent.isCancelled();
                            String errMsg = cancelled ? "Cancelled. The target may already have received the request."
                                    : "Error: " + Ui.message(err);
                            String st = (cancelled ? "Cancelled (" : "Failed (") + ms + " ms)";
                            item = new HistoryItem(hostSnapshot, portSnapshot, tlsSnapshot, reqTextSnapshot, null, errMsg, st,
                                    sentWire.get());
                            if (show) {
                                response.showPlain(errMsg);
                            }
                        } else {
                            String st = res.length + " bytes, " + ms + " ms";
                            item = new HistoryItem(hostSnapshot, portSnapshot, tlsSnapshot, reqTextSnapshot, res, null, st,
                                    sentWire.get());
                            if (show) {
                                response.showView(resView);
                            }
                        }
                        pushHistory(item, show);
                        status.setText(show ? item.statusText() : "New response in the tab's history: ▶");
                    });
            });
        });
        cancelSend.setTooltip(new Tooltip("Stop waiting for the response"));
        cancelSend.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        cancelSend.setDisable(true);
        cancelSend.setOnAction(a -> cancelInFlight());

        Button graphql=new Button("GraphQL");
        graphql.setTooltip(new Tooltip("Open the current request in GraphQL workbench (does not send traffic)"));
        graphql.setOnAction(a -> {
            try {
                int p=Ui.port(port.getText());
                toGraphQl.accept(new Entry(0,System.currentTimeMillis(),tls.isSelected(),host.getText().strip(),p,"POST",
                        com.harpoon.core.HttpParts.parseRequest(RawHttp.fromView(request.rawText(),charset)).path(),0,
                        RawHttp.fromView(request.rawText(),charset),null,0));
            } catch (IllegalArgumentException error) { status.setText("Invalid GraphQL endpoint"); }
        });
        // Düzenleyicideki (henüz gönderilmemiş olabilen) isteği kopyalama; kayıt gerektirmez.
        MenuButton copyAs = new MenuButton("Copy as");
        copyAs.setTooltip(new Tooltip("Copy the current request as cURL, Python, JavaScript or PowerShell"));
        copyAs.getItems().addAll(Ui.copyAsItems(copyAs, () -> {
            try {
                int p = Ui.port(port.getText());
                byte[] wire = RawHttp.fromView(request.rawText(), charset);
                String path = com.harpoon.core.HttpParts.parseRequest(wire).path();
                return new Entry(0, System.currentTimeMillis(), tls.isSelected(), host.getText().trim(), p,
                        "", path, 0, wire, null, 0);
            } catch (NumberFormatException ex) {
                status.setText("Invalid port");
                return null;
            }
        }));
        // Saved collections: save this tab (request bytes, target, toggle, last responses) so it survives a restart.
        MenuButton collection = new MenuButton("Collection");
        collection.setTooltip(new Tooltip("Save this request into a persistent collection"));
        collection.setOnShowing(e -> {
            collection.getItems().clear();
            var all = engine.requesterCollections.collections();
            for (int i = 0; i < all.size(); i++) {
                int index = i;
                MenuItem item = new MenuItem("Save to \"" + all.get(i).name() + "\"");
                item.setOnAction(a -> saveToCollection(engine, index));
                collection.getItems().add(item);
            }
            MenuItem fresh = new MenuItem("Save to a new collection");
            fresh.setOnAction(a -> saveToCollection(engine, engine.requesterCollections.addCollection(Ui.tabTitle(this))));
            collection.getItems().add(fresh);
        });
        Button createFinding = new Button("Create finding");
        createFinding.setTooltip(new Tooltip("Save the request as it was sent and the response shown as evidence of a finding. "
                + "Edits made after sending are not part of it; before the first Send the editor text is saved without a response."));
        createFinding.setOnAction(a -> {
            // The exchange on screen is a history item: its request is the one that was really sent (the editor
            // may have been changed since, and the cookie jar / pipeline may have altered the bytes on the way).
            HistoryItem item = historyIndex >= 0 && historyIndex < history.size() ? history.get(historyIndex) : null;
            String hostText = item == null ? host.getText().trim() : item.host();
            boolean secure = item == null ? tls.isSelected() : item.tls();
            int p;
            try {
                p = Ui.port(item == null ? port.getText() : item.port());
            } catch (NumberFormatException ex) {
                status.setText("Invalid port");
                return;
            }
            byte[] wire = item == null ? RawHttp.fromView(request.rawText(), charset)
                    : item.sentRequest() != null ? item.sentRequest() : RawHttp.fromView(item.rawRequest(), charset);
            byte[] res = item == null ? null : item.responseBytes();
            String path = com.harpoon.core.HttpParts.parseRequest(wire).path();
            Entry exchange = new Entry(0, System.currentTimeMillis(), secure, hostText, p,
                    RawHttp.firstLine(wire).split(" ", 2)[0], path, res == null ? 0 : RawHttp.responseStatus(res), wire, res, 0);
            int before = engine.findings.all().size();
            engine.findings.createFromExchange(exchange, Ui.tabTitle(this) + ": " + exchange.method() + " " + path,
                    com.harpoon.core.Severity.MEDIUM, "");
            status.setText(engine.findings.all().size() > before ? "Finding created (see Issues)."
                    : "Exchange saved in the existing finding for this request (see Issues).");
        });
        Button matrix = new Button("Mutation matrix");
        matrix.setTooltip(new Tooltip("Open a snapshot in the mutation experiment tool; opening does not send traffic"));
        matrix.setOnAction(a -> {
            try {
                var target = new com.harpoon.mutation.MutationMatrix.Target(host.getText().strip(), Ui.port(port.getText()), tls.isSelected());
                byte[] snapshot = RawHttp.fromView(request.rawText(), charset, false);
                if (snapshot.length > com.harpoon.mutation.MutationMatrix.MAX_SNAPSHOT) throw new IllegalArgumentException("Matrix snapshot is limited to 256 KiB");
                if (getTabPane() != null) {
                    var child = new MutationMatrixTab(engine, target, snapshot, sourceEntryId);
                    getTabPane().getTabs().add(child); getTabPane().getSelectionModel().select(child);
                }
            } catch (IllegalArgumentException ex) { status.setText("Invalid matrix target or request (maximum 256 KiB)."); }
        });
        Button targetCertificate = new Button("Target certificate…");
        targetCertificate.setOnAction(e -> {
            try { TlsProfilesTab.certificate(engine, this, host.getText().strip(), Ui.port(port.getText())); }
            catch (NumberFormatException ex) { status.setText("Invalid target port."); }
        });
        FlowPane bar = new FlowPane(8, 6, targetCertificate, send, cancelSend, h2Toggle, rawToggle, matrix, graphql, copyAs, collection, createFinding, prevBtn, nextBtn, historyInfo,
                Ui.labeled("Host:", host), Ui.labeled("Port:", port), tls,
                applySessionRules, applyRewrite, applyExtensions, refreshLength, applyCookieJar, environment.control(),
                environment.indicator(), status, appliedInfo);
        bar.setPadding(new Insets(6));
        bar.setAlignment(javafx.geometry.Pos.CENTER_LEFT);
        bar.setRowValignment(VPos.CENTER);
        SplitPane panes = new SplitPane(Ui.titled("Request", request), Ui.titled("Response", response));
        panes.setOrientation(Orientation.HORIZONTAL);
        BorderPane root = new BorderPane(panes);
        root.setTop(bar);
        h2Toggle.setTooltip(new Tooltip("Edit pseudo-headers and see the frame log; sends on a dedicated HTTP/2 connection"));
        rawToggle.setTooltip(new Tooltip("Edit and send the exact bytes (visible CR/LF) on a dedicated HTTP/1.1 connection, "
                + "with write splits, delays and connection reuse"));
        // İki uzman görünümünden en fazla biri açık olur; ikisi de kapalıyken normal düzenleyici gösterilir.
        javafx.scene.control.ToggleGroup views = new javafx.scene.control.ToggleGroup();
        h2Toggle.setToggleGroup(views);
        rawToggle.setToggleGroup(views);
        Runnable updateView = () -> {
            // Ham görünümden çıkılınca orada açık tutulan bağlantı da kapanır.
            if (rawPane != null && !rawToggle.isSelected()) {
                rawPane.closeConnection();
            }
            if (h2Toggle.isSelected()) {
                if (h2Pane == null) {
                    h2Pane = new Http2ExpertPane(engine.h2Expert, () -> {
                        try {
                            return new Http2ExpertPane.Target(host.getText().trim(), Ui.port(port.getText()),
                                    tls.isSelected());
                        } catch (NumberFormatException ex) {
                            return null;
                        }
                    });
                    h2Pane.sourceEntryId = sourceEntryId;
                    // "Reload from request": kullanıcı isteyince buradaki düzenlemeler atılıp istekten yeniden doldurulur.
                    h2Pane.setOnReload(this::reloadH2Pane);
                }
                // Görünüm açılırken o anki HTTP/1 isteği HTTP/2 başlık bloğuna çevrilir; istek (metin + TLS) son
                // yüklemeden beri değişmediyse başlık bloğu ve gövdedeki düzenlemeler korunur.
                String h2Text = request.rawText();
                h2Pane.loadIfChanged(h2Text, RawHttp.fromView(h2Text, charset), charset, tls.isSelected());
                root.setCenter(h2Pane);
            } else if (rawToggle.isSelected()) {
                if (rawPane == null) {
                    rawPane = new RawH1Pane(engine.rawH1, () -> {
                        try {
                            return new com.harpoon.core.RawH1Sender.Target(host.getText().trim(),
                                    Ui.port(port.getText()), tls.isSelected());
                        } catch (NumberFormatException ex) {
                            return null;
                        }
                    });
                }
                // Ham görünüm, düzenleyicideki metnin baytlarıyla açılır (Content-Length düzeltilmez: yanlış bir
                // değer bilerek yazılmış olabilir); ham düzenlemeler, HTTP/1 düzenleyicisindeki metin değişmedikçe
                // korunur (normal düzenleyiciye geri yazılmaz).
                String text = request.rawText();
                rawPane.sourceEntryId = sourceEntryId;
                rawPane.loadIfChanged(text, RawHttp.fromView(text, charset, false));
                root.setCenter(rawPane);
            } else {
                root.setCenter(panes);
            }
            updateSendState();
        };
        h2Toggle.setOnAction(a -> updateView.run());
        rawToggle.setOnAction(a -> updateView.run());
        // Sekme kapanınca açık tutulan ham bağlantı da kapanır.
        Ui.onTabClosed(this, () -> {
            closed = true;
            cancelInFlight();
            if (h2Pane != null) {
                h2Pane.cancelNow();
            }
            if (rawPane != null) {
                rawPane.closeConnection();
            }
        });
        root.addEventFilter(KeyEvent.KEY_PRESSED, e -> {
            if ((e.isControlDown() || e.isMetaDown()) && e.getCode() == KeyCode.ENTER) {
                if (!send.isDisabled()) {
                    send.fire();
                }
                e.consume();
            }
        });
        setContent(root);
    }

    /** Send works in the normal editor only (the expert views have their own), and one request at a time. */
    private void updateSendState() {
        send.setDisable(inFlight != null || h2Toggle.isSelected() || rawToggle.isSelected());
        cancelSend.setDisable(inFlight == null);
    }

    private void cancelInFlight() {
        if (inFlight != null) {
            inFlight.cancel(true);
        }
    }

    /** Opens the byte-exact raw view, as the "Raw (byte-exact)" button does. */
    void openRawView() {
        if (!rawToggle.isSelected()) {
            rawToggle.fire();
        }
    }

    /** Stores this tab's current request (exact bytes), target, session toggle and last responses. */
    private void saveToCollection(Engine engine, int collectionIndex) {
        int p;
        try {
            p = Ui.port(port.getText());
        } catch (NumberFormatException e) {
            status.setText("Invalid port");
            return;
        }
        List<byte[]> pinned = new ArrayList<>();
        for (int i = history.size() - 1; i >= 0 && pinned.size() < RequesterCollections.MAX_PINNED; i--) {
            if (history.get(i).responseBytes() != null) {
                pinned.add(0, history.get(i).responseBytes());
            }
        }
        engine.requesterCollections.addTab(collectionIndex, new RequesterCollections.Tab(Ui.tabTitle(this),
                host.getText().trim(), p, tls.isSelected(), applySessionRules.isSelected(),
                RawHttp.fromView(request.rawText(), charset), pinned, applyRewrite.isSelected(),
                applyExtensions.isSelected(), refreshLength.isSelected()));
        status.setText("Saved to collection.");
    }

    /** A tab reopened from a collection sends the way it did when it was saved. */
    void applySavedOptions(com.harpoon.core.RequesterCollections.Tab saved) {
        applySessionRules.setSelected(saved.applySessionRules());
        applyRewrite.setSelected(saved.applyRewrite());
        applyExtensions.setSelected(saved.applyExtensions());
        refreshLength.setSelected(saved.refreshContentLength());
    }

    /** Appends, also after going back: what was sent stays available. */
    private void pushHistory(HistoryItem item, boolean show) {
        history.add(item);
        if (show) {
            historyIndex = history.size() - 1;
        }
        updateHistoryButtons();
    }

    private void navigateHistory(int delta) {
        int nextIdx = historyIndex + delta;
        if (nextIdx < 0 || nextIdx >= history.size()) {
            return;
        }
        historyIndex = nextIdx;
        HistoryItem item = history.get(historyIndex);
        host.setText(item.host());
        port.setText(item.port());
        tls.setSelected(item.tls());
        request.showHeadAndBody(item.rawRequest(), charset);
        // The expert views send to the host and port set above, so they must hold this item's request. Unsent edits in
        // them are dropped like those in the normal editor, also in a view that is closed now: the request text alone
        // does not tell two hosts apart when the view is opened again.
        if (h2Pane != null) {
            reloadH2Pane();
        }
        if (rawPane != null) {
            String text = request.rawText();
            rawPane.follow(text, RawHttp.fromView(text, charset, false));
        }
        if (item.errorText() != null) {
            response.showPlain(item.errorText());
        } else if (item.responseBytes() != null) {
            var resView = RawHttp.toView(item.responseBytes(), true);
            response.showView(resView);
        } else {
            response.clear();
        }
        status.setText(item.statusText());
        updateHistoryButtons();
    }

    /** Fills the HTTP/2 view from the request in the normal editor; edits made there are lost. */
    private void reloadH2Pane() {
        String text = request.rawText();
        h2Pane.load(text, RawHttp.fromView(text, charset), charset, tls.isSelected());
    }

    private void updateHistoryButtons() {
        prevBtn.setDisable(historyIndex <= 0);
        nextBtn.setDisable(historyIndex < 0 || historyIndex >= history.size() - 1);
        historyInfo.setText(history.isEmpty() ? "" : (historyIndex + 1) + "/" + history.size());
    }
}
