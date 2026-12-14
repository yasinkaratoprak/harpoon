package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.WebSocketClient;
import com.harpoon.core.WsFrame;
import com.harpoon.core.WsSessionStore;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/** WebSocket Replay tab: notice rows, the 1005 label, honest save wording, the managed-header hint, and a corrupt sessions file. */
@Tag("ui")
class WsReplayWorkspaceUiTest {
    @TempDir Path tmp;
    private Engine engine;

    @BeforeAll static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try { Platform.startup(up::countDown); } catch (IllegalStateException alreadyStarted) { up.countDown(); }
        assertTrue(up.await(30, TimeUnit.SECONDS)); Platform.setImplicitExit(false);
    }
    @BeforeEach void engine() throws Exception { engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { }); }
    @AfterEach void close() throws Exception { engine.close(); }

    @Test void noticeRowsExplainTheEndAndCanNeverReachTheComposer() throws Exception {
        WebSocketReplayTab tab = fx(() -> new WebSocketReplayTab(engine, entry()));
        Label status = field(tab, "status"); ListView<WsFrame> log = field(tab, "log"); ComboBox<String> opcode = field(tab, "opcode"); BodyPane composer = field(tab, "composer");
        String text = "Protocol error from server: RSV != 0 and no extension negotiated, RSV:4; connection closed (1002)";
        offer(tab, new WsFrame(1, 0, 0, "INFO", WebSocketClient.NOTICE, text.getBytes(StandardCharsets.UTF_8)));
        fx(() -> { tab.drain(); return null; });
        assertEquals(text, fx(status::getText));
        assertEquals("INFO · " + text, fx(() -> rowText(log, 0)));
        fx(() -> { opcode.setValue("PING"); log.getSelectionModel().select(0); button(tab, "Copy selected to composer").fire(); return null; });
        assertEquals("PING", fx(opcode::getValue)); assertEquals("", fx(composer::rawText));
        offer(tab, new WsFrame(2, 0, 0, "S2C", "CLOSE", new byte[0]));
        fx(() -> { tab.drain(); log.getSelectionModel().select(1); return null; });
        assertEquals("Close frame with no status code (1005)", fx(status::getText));
        offer(tab, new WsFrame(3, 0, 0, "S2C", "CLOSE", new byte[]{3, (byte) 232, 'o', 'k'}));
        fx(() -> { tab.drain(); log.getSelectionModel().select(2); return null; });
        assertEquals("Close code 1000 · ok", fx(status::getText));
    }

    @Test void saveWordingIsHonestAndTheHandshakeEditorNamesManagedHeaders() throws Exception {
        WebSocketReplayTab tab = fx(() -> new WebSocketReplayTab(engine, entry()));
        CheckBox secrets = field(tab, "secrets");
        String tip = fx(() -> secrets.getTooltip().getText());
        assertTrue(tip.contains("only recognisable secrets are masked") && tip.contains("binary frames are stored as-is") && tip.contains("Review ws-sessions.json before sharing"), tip);
        String hint = fx(() -> {
            TabPane pages = (TabPane) ((BorderPane) tab.getContent()).getCenter();
            return ((Label) ((VBox) pages.getTabs().getFirst().getContent()).getChildren().get(1)).getText();
        });
        for (String part : List.of("Upgrade", "Connection", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "edits to them are ignored", "Origin is sent exactly as written"))
            assertTrue(hint.contains(part), part + " in " + hint);
        Label status = field(tab, "status");
        fx(() -> { button(tab, "Save session").fire(); return null; });
        String saved = await(() -> status.getText(), s -> s.startsWith("Saved."));
        assertTrue(saved.contains("Only recognisable secrets were masked") && saved.contains("binary frames are stored as-is") && saved.contains("before sharing"), saved);
    }

    @Test void corruptSessionsFileIsReportedAndASaveStillWorks() throws Exception {
        Path project = engine.projectDir(); Files.createDirectories(project);
        Files.writeString(project.resolve(WsSessionStore.FILE_NAME), "{corrupt");
        WebSocketReplayTab tab = fx(() -> new WebSocketReplayTab(engine, entry()));
        Label status = field(tab, "status");
        assertTrue(await(() -> status.getText(), s -> s.contains("cannot be read")).contains("ws-sessions.json.bad"));
        fx(() -> { button(tab, "Save session").fire(); return null; });
        String saved = await(() -> status.getText(), s -> s.startsWith("Saved."));
        assertTrue(saved.contains("The unreadable ws-sessions.json was kept as ws-sessions.json.bad"), saved);
        assertEquals("{corrupt", Files.readString(project.resolve("ws-sessions.json.bad")));
        ComboBox<String> savedNames = field(tab, "saved");
        assertEquals(List.of("Untitled"), fx(() -> List.copyOf(savedNames.getItems())));
    }

    private static Entry entry() {
        byte[] req = "GET /ws HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "example.com", 80, "GET", "/ws", 101, req, new byte[0], 1);
    }
    private static String rowText(ListView<WsFrame> log, int index) {
        ListCell<WsFrame> cell = log.getCellFactory().call(log); cell.updateListView(log); cell.updateIndex(index); return cell.getText();
    }
    private static void offer(WebSocketReplayTab tab, WsFrame frame) throws Exception {
        Method offer = WebSocketReplayTab.class.getDeclaredMethod("offer", WsFrame.class); offer.setAccessible(true); offer.invoke(tab, frame);
    }
    private static Button button(WebSocketReplayTab tab, String text) {
        List<Node> all = new ArrayList<>(); collect(tab.getContent(), all);
        return all.stream().filter(n -> n instanceof Button b && text.equals(b.getText())).map(n -> (Button) n).findFirst().orElseThrow(() -> new AssertionError("no button " + text));
    }
    private static void collect(Node node, List<Node> out) {
        out.add(node);
        if (node instanceof TabPane pages) pages.getTabs().forEach(t -> { if (t.getContent() != null) collect(t.getContent(), out); });
        if (node instanceof SplitPane split) split.getItems().forEach(n -> collect(n, out));
        if (node instanceof Parent parent) parent.getChildrenUnmodifiable().forEach(n -> collect(n, out));
    }
    private static String await(Callable<String> read, java.util.function.Predicate<String> done) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        String value = fx(read);
        while (!done.test(value) && System.nanoTime() < end) { Thread.sleep(25); value = fx(read); }
        assertTrue(done.test(value), value);
        return value;
    }
    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name); f.setAccessible(true); return (T) f.get(target);
    }
    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task); Platform.runLater(f); return f.get(20, TimeUnit.SECONDS);
    }
}
