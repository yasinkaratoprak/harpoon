package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.InterceptManager;
import javafx.scene.control.ButtonBase;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** The editor of held messages drops CR and other control characters; the forwarded bytes have to keep them. */
@Tag("ui")
class InterceptEditTest {

    private static final String MULTIPART = "--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nold\u0001\r\n--X--\r\n";

    @TempDir
    Path tmp;

    private Engine engine;
    private InterceptTab tab;
    private TableView<InterceptManager.Held> queue;
    private TextArea editor;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        tab = fx(() -> new InterceptTab(engine, s -> { }));
        queue = field(tab, "queue");
        editor = field(tab, "editor");
        press("toggle");
    }

    @AfterEach
    void close() throws Exception {
        engine.close();
    }

    @Test
    void forwardKeepsTheUntouchedCharacters() throws Exception {
        assertEditKeepsTheRest("forward");
    }

    @Test
    void forwardAllKeepsTheUntouchedCharacters() throws Exception {
        assertEditKeepsTheRest("forwardAll");
    }

    @Test
    void turningInterceptOffKeepsTheUntouchedCharacters() throws Exception {
        assertEditKeepsTheRest("toggle");
    }

    private void assertEditKeepsTheRest(String control) throws Exception {
        var held = hold(request("/a", MULTIPART));
        edit("/a", "/b");
        edit("old", "new");
        press(control);
        assertSent(request("/b", MULTIPART.replace("old", "new")), held);
    }

    @Test
    void aBinaryResponseBodySurvivesAnEditedHeader() throws Exception {
        StringBuilder every = new StringBuilder();
        for (int i = 0; i < 512; i++) {
            every.append((char) (i & 0xff));
        }
        String response = "HTTP/1.1 200 OK\r\nServer: a\r\nContent-Length: 512\r\n\r\n" + every;
        var held = engine.intercept.submitResponse("example.test", 80, false, bytes(request("/", "")), bytes(response), true);
        await("the response", () -> queue.getItems().size() == 1);
        edit("Server: a", "Server: b");
        press("forward");
        assertSent(response.replace("Server: a", "Server: b"), held);
    }

    @Test
    void switchingBetweenMessagesKeepsTheirEditsApart() throws Exception {
        var first = hold(request("/first", MULTIPART));
        var second = hold(request("/second", MULTIPART));
        edit("/first", "/1");
        select(1);
        edit("old", "two");
        select(0);
        edit("old", "one");
        select(1);
        edit("/second", "/2");
        press("forwardAll");
        assertSent(request("/1", MULTIPART.replace("old", "one")), first);
        assertSent(request("/2", MULTIPART.replace("old", "two")), second);
    }

    @Test
    void undoDoesNotBringBackAnotherMessage() throws Exception {
        var first = hold(request("/first", MULTIPART));
        var second = hold(request("/second", MULTIPART));
        edit("/first", "/1");
        select(1);
        fx(() -> {
            editor.undo();
            return null;
        });
        press("forwardAll");
        assertSent(request("/1", MULTIPART), first);
        assertSent(request("/second", MULTIPART), second);
    }

    @Test
    void anUneditedMessageGoesOutByteForByte() throws Exception {
        // A length that is wrong on purpose shows whether the message was rebuilt from the text.
        String wrongLength = "POST /a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 3\r\n\r\n" + MULTIPART;
        var viewed = hold(wrongLength);
        var undone = hold(wrongLength.replace("/a", "/b"));
        select(1);
        fx(() -> {
            editor.replaceText(0, editor.getLength(), "x");
            editor.undo();
            return null;
        });
        select(0);
        select(1);
        press("forwardAll");
        assertSent(wrongLength, viewed);
        assertSent(wrongLength.replace("/a", "/b"), undone);
    }

    private CompletableFuture<byte[]> hold(String wire) throws Exception {
        int before = fx(() -> queue.getItems().size());
        var held = engine.intercept.submit("example.test", 80, false, bytes(wire));
        await("the message", () -> queue.getItems().size() == before + 1);
        return held;
    }

    private void select(int row) throws Exception {
        fx(() -> {
            queue.getSelectionModel().select(row);
            return null;
        });
    }

    private void edit(String from, String to) throws Exception {
        fx(() -> {
            int at = editor.getText().indexOf(from);
            editor.replaceText(at, at + from.length(), to);
            return null;
        });
    }

    private void press(String button) throws Exception {
        ButtonBase b = field(tab, button);
        fx(() -> {
            b.fire();
            return null;
        });
    }

    private static String request(String path, String body) {
        return "POST " + path + " HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
    }

    private static byte[] bytes(String wire) {
        return wire.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static void assertSent(String expected, CompletableFuture<byte[]> held) throws Exception {
        assertEquals(visible(expected), visible(new String(held.get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1)));
    }

    /** Control characters by name, so a failure shows what is missing. */
    private static String visible(String s) {
        StringBuilder out = new StringBuilder();
        s.chars().forEach(c -> out.append(c < 0x20 || c == 0x7f ? "<" + Integer.toHexString(c) + ">" : (char) c + ""));
        return out.toString();
    }
}
