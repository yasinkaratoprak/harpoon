package com.harpoon.ui;

import com.harpoon.core.Engine;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** An edit of a held WebSocket frame changes the edited bytes and no others. */
@Tag("ui")
class WebSocketFrameEditUiTest {

    @TempDir
    Path tmp;

    private Engine engine;
    private WebSocketTab tab;
    private TextArea editor;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        tab = fx(() -> new WebSocketTab(engine));
        editor = field(tab, "interceptEditor");
        fire("interceptToggle");
    }

    @AfterEach
    void close() throws Exception {
        engine.close();
    }

    @Test
    void theNulThatEndsAStompFrameSurvivesAnEdit() throws Exception {
        var sent = hold("TEXT", utf8("SEND\r\nid:1\r\n\r\nold ü\0"));
        replace("old", "new");
        assertSent(utf8("SEND\r\nid:1\r\n\r\nnew ü\0"), sent);
    }

    @Test
    void separatorsBetweenTwoEditsSurvive() throws Exception {
        var sent = hold("TEXT", utf8("{\"a\":1}\u001e{\"b\":2}\u001e{\"c\":3}\u001e"));
        replace("1", "10");
        replace("3", "30");
        assertSent(utf8("{\"a\":10}\u001e{\"b\":2}\u001e{\"c\":30}\u001e"), sent);
    }

    @Test
    void anEditThatIsTakenBackSendsTheOriginal() throws Exception {
        byte[] payload = utf8("a\0b\r\nc\0");
        var sent = hold("TEXT", payload);
        replace("ab", "");
        replace("\nc", "ab\nc");
        assertSent(payload, sent);
    }

    @Test
    void anUneditedFrameIsSentByteForByte() throws Exception {
        byte[] all = new byte[256];
        for (int i = 0; i < all.length; i++) {
            all[i] = (byte) i;
        }
        assertSent(all, hold("BINARY", all));
        byte[] text = utf8("a\0\r\n\u001e\u007f·␀");
        assertSent(text, hold("TEXT", text));
    }

    @Test
    void aPayloadThatIsNotUtf8IsEditedAsHex() throws Exception {
        var sent = hold("CLOSE", new byte[] {0x03, (byte) 0xe8, 'b', 'y', 'e'});
        assertEquals("03 e8 62 79 65", fx(editor::getText));
        replace("e8", "e9");
        assertSent(new byte[] {0x03, (byte) 0xe9, 'b', 'y', 'e'}, sent);

        byte[] large = new byte[100];
        Arrays.fill(large, (byte) 0xff);
        sent = hold("BINARY", large);
        assertEquals(4, fx(() -> editor.getText().lines().count()), "a long payload is not one long line");
        fx(() -> {
            editor.appendText(" 00");
            return null;
        });
        assertSent(Arrays.copyOf(large, 101), sent);
    }

    @Test
    void hexThatIsNotCompleteCannotBeForwarded() throws Exception {
        byte[] payload = {(byte) 0xff, 0x00};
        var sent = hold("BINARY", payload);
        replace("00", "0");
        Button forward = field(tab, "forward");
        Button forwardAll = field(tab, "forwardAll");
        Label format = field(tab, "payloadFormat");
        assertTrue(fx(() -> forward.isDisable() && forwardAll.isDisable()));
        assertTrue(fx(format::getText).startsWith("Invalid hex"), fx(format::getText));
        assertFalse(sent.isDone());
        replace("ff 0", "ff 01");
        assertFalse(fx(() -> forward.isDisable() || forwardAll.isDisable()));
        assertSent(new byte[] {(byte) 0xff, 0x01}, sent);

        sent = hold("BINARY", payload);
        replace("00", "0");
        fire("interceptToggle");    // the frame must go out now
        assertEquals("ff00", HexFormat.of().formatHex(sent.get(10, TimeUnit.SECONDS)));
    }

    private CompletableFuture<byte[]> hold(String opcode, byte[] payload) throws Exception {
        var sent = engine.wsIntercept.submit(1, "C2S", opcode, payload);
        await("the held frame", () -> tab.getText().equals("WebSocket (1)"));
        return sent;
    }

    /** Replaces the first {@code old} in the editor as a selection that is typed over. */
    private void replace(String old, String now) throws Exception {
        fx(() -> {
            int at = editor.getText().indexOf(old);
            assertTrue(at >= 0, "not shown: " + old);
            editor.replaceText(at, at + old.length(), now);
            return null;
        });
    }

    private void assertSent(byte[] expected, CompletableFuture<byte[]> sent) throws Exception {
        fire("forward");
        assertEquals(HexFormat.of().formatHex(expected), HexFormat.of().formatHex(sent.get(10, TimeUnit.SECONDS)));
    }

    private void fire(String control) throws Exception {
        fx(() -> {
            ((javafx.scene.control.ButtonBase) field(tab, control)).fire();
            return null;
        });
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
