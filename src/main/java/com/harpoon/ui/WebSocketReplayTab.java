package com.harpoon.ui;

import com.harpoon.core.*;
import javafx.application.Platform;
import javafx.animation.*;
import javafx.collections.FXCollections;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.Duration;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** User-operated replay; target data only enters a bounded receive log. */
final class WebSocketReplayTab extends Tab {
    private final BodyPane handshake = new BodyPane(true), composer = new BodyPane(true), received = new BodyPane(false);
    private final TextField host = new TextField(), port = new TextField(), name = new TextField("Untitled"), delay = new TextField("100");
    private final CheckBox tls = new CheckBox("TLS"), secrets = new CheckBox("Save credentials and text secrets");
    private final ComboBox<String> opcode = new ComboBox<>(FXCollections.observableArrayList("TEXT","BINARY","PING","PONG","CLOSE"));
    private final ComboBox<String> format = new ComboBox<>(FXCollections.observableArrayList("UTF-8","Hex bytes"));
    private final ComboBox<String> saved = new ComboBox<>();
    private final ListView<WsSession.Message> sequence = new ListView<>(FXCollections.observableArrayList());
    private final ListView<WsFrame> log = new ListView<>(FXCollections.observableArrayList());
    private final Label status = new Label("Disconnected; loading a template never sends traffic.");
    private final ArrayDeque<WsFrame> pending = new ArrayDeque<>();
    private long pendingBytes, logBytes;
    private final WebSocketClient client;
    private final WsSessionStore store;
    private final Timeline refresh;
    private volatile boolean disposed;
    WebSocketReplayTab(Engine engine, Entry source) {
        super("WebSocket Replay");
        client = engine.webSocketClient(this::offer); store = new WsSessionStore(engine.projectDir());
        host.setText(source.host()); port.setText(Integer.toString(source.port())); tls.setSelected(source.tls());
        host.setPrefColumnCount(14); port.setPrefColumnCount(5); name.setPrefColumnCount(10); delay.setPrefColumnCount(5);
        byte[] template = source.request() == null ? "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1) : source.request();
        var view = RawHttp.toView(template,false); handshake.showHeadAndBody(view.text(),view.bodyCharset());
        composer.hideViewModes(); composer.showPlain(""); opcode.setValue("TEXT"); format.setValue("UTF-8");
        Button connect = new Button("Connect / reconnect"), disconnect = new Button("Disconnect");
        connect.setOnAction(e -> {
            try {
                WsSession snapshot = snapshot(); status.setText("Connecting…");
                client.connect(snapshot).whenComplete((v,error)->Platform.runLater(()->status.setText(error == null
                        ? "Connected to " + snapshot.host() + ":" + snapshot.port() : safeError(error))));
            } catch (RuntimeException ex) { status.setText("Invalid target, handshake or sequence."); }
        });
        disconnect.setOnAction(e -> { client.disconnect(); status.setText("Disconnected"); });
        FlowPane targets = new FlowPane(8,6,Ui.labeled("Host:",host),Ui.labeled("Port:",port),tls,connect,disconnect);
        Button send = new Button("Send frame"), add = new Button("Add to sequence"), remove = new Button("Remove"), up = new Button("Up"), down = new Button("Down"), play = new Button("Send sequence"), stop = new Button("Cancel sequence");
        send.setOnAction(e -> { try { client.send(message()).whenComplete((v,error)->Platform.runLater(()->status.setText(error == null ? "Frame sent" : safeError(error)))); } catch(RuntimeException ex) {status.setText("Invalid payload, close code or delay (maximum 512 KiB per frame).");} });
        add.setOnAction(e -> { try { List<WsSession.Message> next = new ArrayList<>(sequence.getItems()); next.add(message()); new WsSession("validation",host.getText().strip(),Integer.parseInt(port.getText()),tls.isSelected(),template,next); sequence.getItems().setAll(next); } catch(RuntimeException ex) {status.setText("Invalid frame or sequence limit reached (1000 frames / 4 MiB).");} });
        remove.setOnAction(e -> {int index=sequence.getSelectionModel().getSelectedIndex();if(index>=0)sequence.getItems().remove(index);});
        up.setOnAction(e -> move(-1));down.setOnAction(e -> move(1));
        sequence.setPlaceholder(Ui.placeholder("No frames in the sequence. Compose one and click Add to sequence."));
        log.setPlaceholder(Ui.placeholder("Nothing received yet. Connect, then send a frame."));
        sequence.getSelectionModel().selectedItemProperty().addListener((o,old,value)-> {if(value!=null)compose(value.opcode(),value.payload(),value.delayMillis());});
        play.setOnAction(e -> client.sequence(List.copyOf(sequence.getItems())).whenComplete((v,error)->Platform.runLater(()->status.setText(error == null ? "Sequence complete" : safeError(error)))));
        stop.setOnAction(e -> {client.cancelSequence();status.setText("Sequence cancelled");});
        FlowPane composeBar = new FlowPane(8,6,opcode,format,Ui.labeled("Delay (ms):",delay),send,add,remove,up,down,play,stop);
        VBox composeBox = Ui.titled("Frame payload (hex for binary/control bytes; close starts with a two-byte code)",composer);
        SplitPane messages = new SplitPane(sequence,composeBox);messages.setDividerPositions(.3);
        BorderPane messageRoot = new BorderPane(messages);messageRoot.setTop(composeBar);
        log.setCellFactory(v -> new ListCell<>() {
            @Override protected void updateItem(WsFrame value,boolean empty) {super.updateItem(value,empty);setText(empty||value==null?null:WebSocketClient.isNotice(value)?value.direction()+" · "+value.asText():value.direction()+" · "+value.opcode()+" · "+value.size()+" bytes");}
        });
        log.getSelectionModel().selectedItemProperty().addListener((o,old,value)-> {
            if(value==null)return;
            byte[] payload=value.payload();
            // BodyPane provides the full raw/hex view; a 64 KiB preview keeps rendering bounded.
            byte[] preview=Arrays.copyOf(payload,Math.min(payload.length,65536));received.showBodyOnly(preview,StandardCharsets.UTF_8,"");
            if (value.opcode().equals("CLOSE") && payload.length >= 2) {
                int code=((payload[0]&255)<<8)|(payload[1]&255);
                status.setText("Close code " + code + " · " + new String(payload,2,payload.length-2,StandardCharsets.UTF_8));
            } else if (value.opcode().equals("CLOSE")) status.setText("Close frame with no status code (1005)");
        });
        Button copy = new Button("Copy selected to composer"), clear = new Button("Clear receive log");
        // Harpoon's notice rows are not frames: they never reach the composer, a sequence or a saved session.
        copy.setOnAction(e->{var value=log.getSelectionModel().getSelectedItem();if(value!=null&&!WebSocketClient.isNotice(value)&&!value.opcode().equals("CONTINUATION"))compose(value.opcode(),value.payload(),100);});
        clear.setOnAction(e->{synchronized(pending){pending.clear();pendingBytes=0;}log.getItems().clear();logBytes=0;received.clear();});
        SplitPane receivedSplit = new SplitPane(log,Ui.titled("Received payload (preview up to 64 KiB)",received));receivedSplit.setDividerPositions(.3);
        BorderPane receiveRoot = new BorderPane(receivedSplit);receiveRoot.setTop(new FlowPane(8,6,copy,clear));
        VBox handshakeBox = Ui.titled("Editable handshake (Origin, Cookie and custom headers)",handshake);
        Label managed = new Label("Harpoon manages Upgrade, Connection, Proxy-Connection, Sec-WebSocket-Key, Sec-WebSocket-Version and Sec-WebSocket-Extensions: "
                + "edits to them are ignored (a fresh key is generated; no extensions are offered). Only the first Sec-WebSocket-Protocol line is used, Content-Length is dropped "
                + "and Host is added if missing. Origin is sent exactly as written, and not at all if you delete it.");
        managed.setWrapText(true);handshakeBox.getChildren().add(1,managed);
        TabPane pages = new TabPane(new Tab("Handshake",handshakeBox),new Tab("Messages",messageRoot),new Tab("Receive log",receiveRoot));
        pages.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        Button save = new Button("Save session"), load = new Button("Load"), delete = new Button("Delete saved");
        save.setOnAction(e -> {try {WsSession value=snapshot();boolean include=secrets.isSelected();io(()->Map.entry(Objects.toString(store.save(value,include),""),store.read()),r->{names(r.getValue());status.setText((include?"Saved with credentials (owner-only project file).":"Saved. Only recognisable secrets were masked (secret-looking headers, JSON members and tokens in text frames); binary frames are stored as-is. Review "+WsSessionStore.FILE_NAME+" before sharing and re-enter masked values before connecting.")+(r.getKey().isEmpty()?"":" "+r.getKey()));});}catch(RuntimeException ex){status.setText("Invalid session settings.");}});
        load.setOnAction(e -> {String selected=saved.getValue();if(selected==null)return;io(store::read,r->{names(r);if(r.note()!=null)status.setText(r.note());r.sessions().stream().filter(s->s.name().equals(selected)).findFirst().ifPresent(value->{client.disconnect();host.setText(value.host());port.setText(Integer.toString(value.port()));tls.setSelected(value.tls());name.setText(value.name());var loaded=RawHttp.toView(value.handshake(),false);handshake.showHeadAndBody(loaded.text(),loaded.bodyCharset());sequence.getItems().setAll(value.messages());status.setText("Template loaded; disconnected. Connect explicitly."+(r.note()==null?"":" "+r.note()));});});});
        delete.setOnAction(e->{String selected=saved.getValue();if(selected==null)return;io(()->Map.entry(Objects.toString(store.remove(selected),""),store.read()),r->{names(r.getValue());if(!r.getKey().isEmpty())status.setText(r.getKey());});});
        secrets.setTooltip(new Tooltip("Unchecked: only recognisable secrets are masked (secret-looking headers, JSON members and tokens in text frames); binary frames are stored as-is. "
                + "Review "+WsSessionStore.FILE_NAME+" before sharing. Checked: everything is saved unmasked in the owner-only project file."));
        saved.setPromptText("Saved sessions");saved.setPrefWidth(150);
        FlowPane storage = new FlowPane(8,6,Ui.labeled("Session:",name),save,secrets,saved,load,delete);
        status.setWrapText(true);
        VBox top = new VBox(6,targets,storage,status);top.setPadding(new javafx.geometry.Insets(8));
        BorderPane root = new BorderPane(pages);root.setTop(top);setContent(root);
        refresh = new Timeline(new KeyFrame(Duration.millis(200),e->drain()));refresh.setCycleCount(Animation.INDEFINITE);
        selectedProperty().addListener((o,old,selected)->{if(selected)refresh.play();else refresh.stop();});
        setOnClosed(e->{disposed=true;refresh.stop();engine.releaseWebSocketClient(client);});
        io(store::read,r->{names(r);if(r.note()!=null)status.setText(r.note());});
    }
    private void names(WsSessionStore.Loaded loaded) { saved.getItems().setAll(loaded.sessions().stream().map(WsSession::name).toList()); }
    private WsSession snapshot() {
        return new WsSession(name.getText(),host.getText().strip(),Integer.parseInt(port.getText().strip()),tls.isSelected(),
                RawHttp.fromView(handshake.rawText(),StandardCharsets.ISO_8859_1,false),List.copyOf(sequence.getItems()));
    }
    private WsSession.Message message() {
        String text=composer.rawText();byte[] payload;
        if(format.getValue().equals("Hex bytes")) {
            String compact=text.replaceAll("\\s+","");if(compact.length()>2*WsSession.MAX_PAYLOAD)throw new IllegalArgumentException("Frame too large");payload=HexFormat.of().parseHex(compact);
        } else payload=text.getBytes(StandardCharsets.UTF_8);
        return new WsSession.Message(opcode.getValue(),payload,Long.parseLong(delay.getText().strip()));
    }
    private void compose(String type,byte[] payload,long wait) {
        opcode.setValue(type);format.setValue(type.equals("TEXT")?"UTF-8":"Hex bytes");delay.setText(Long.toString(wait));
        composer.showPlain(type.equals("TEXT")?new String(payload,StandardCharsets.UTF_8):HexFormat.of().formatHex(payload));
    }
    private void move(int delta) {int from=sequence.getSelectionModel().getSelectedIndex(),to=from+delta;if(from>=0&&to>=0&&to<sequence.getItems().size()){Collections.swap(sequence.getItems(),from,to);sequence.getSelectionModel().select(to);}}
    private void offer(WsFrame frame) {
        synchronized(pending) {
            if(disposed)return;
            pending.addLast(frame);pendingBytes+=frame.size();
            while(pendingBytes>8*1024*1024||pending.size()>1000){pendingBytes-=pending.removeFirst().size();}
        }
    }
    void drain() {
        if (!client.connected() && status.getText().startsWith("Connected to")) status.setText("Disconnected");
        List<WsFrame> batch;
        synchronized(pending){batch=new ArrayList<>(pending);pending.clear();pendingBytes=0;}
        log.getItems().addAll(batch);for(var frame:batch){logBytes+=frame.size();if(WebSocketClient.isNotice(frame))status.setText(frame.asText());}
        while(logBytes>8*1024*1024||log.getItems().size()>1000)logBytes-=log.getItems().removeFirst().size();
    }
    private <T> void io(Callable<T> action,java.util.function.Consumer<T> done) {
        Thread.ofVirtual().name("ws-session-file").start(()->{try{T value=action.call();Platform.runLater(()->{if(!disposed)done.accept(value);});}catch(Exception ex){Platform.runLater(()->{if(!disposed)status.setText("Unable to read or write saved sessions (invalid file or storage error).");});}});
    }
    private static String safeError(Throwable error) {
        while(error instanceof CompletionException&&error.getCause()!=null)error=error.getCause();
        return error instanceof ScopeGuard.BlockedException?error.getMessage():error instanceof CancellationException?"Cancelled":DiagnosticsRedactor.redact(error.getMessage()==null?"WebSocket operation failed":error.getMessage());
    }
    static void open(Engine engine,Tab owner,Entry source) {
        if(owner.getTabPane()==null||source==null)return;
        var tab=new WebSocketReplayTab(engine,source);owner.getTabPane().getTabs().add(tab);owner.getTabPane().getSelectionModel().select(tab);
    }
}
