package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HexDump;
import com.harpoon.core.Http2ExpertSender.Header;
import com.sun.net.httpserver.HttpServer;
import javafx.scene.control.Button;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Back / forward in a Requester tab while an expert view is used: the first exchange went to "first.test" (it comes
 * with the entry, nothing is sent there), the later ones to a loopback server.
 */
@Tag("ui")
class RequesterHistoryExpertViewTest {

    private static final String FIRST = "GET /first HTTP/1.1\nHost: first.test\nCookie: sid=first\n\n";
    private static final String SECOND = "GET /second HTTP/1.1\nHost: second.test\nCookie: sid=second\n\n";

    @TempDir
    Path tmp;

    private Engine engine;
    private HttpServer server;
    private RequesterTab tab;
    private TextField host;
    private BodyPane request;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = ("answer to " + exchange.getRequestURI()).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        Entry source = new Entry(1, 0, false, "first.test", 80, "GET", "/first", 200,
                wire(FIRST).getBytes(StandardCharsets.ISO_8859_1),
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 1);
        tab = fx(() -> new RequesterTab(engine, "history", source, s -> { }));
        fx(() -> new TabPane(tab));
        host = field(tab, "host");
        request = field(tab, "request");
    }

    @AfterEach
    void close() throws Exception {
        server.stop(0);
        engine.close();
    }

    @Test
    void theRawViewFollowsTheChosenExchange() throws Exception {
        sendToServer(SECOND);
        fire("rawToggle");
        RawH1Pane raw = field(tab, "rawPane");
        assertEquals(wire(SECOND), bytes(raw));
        fx(() -> {
            raw.requestPane().area().appendText("unsent");
            return null;
        });

        fire("prevBtn");
        assertEquals("first.test", fx(host::getText));
        assertEquals(wire(FIRST), bytes(raw), "the bytes belong to the host they would be sent to");

        // The view was filled from the request now in the editor: leaving and reopening it keeps raw edits, as before.
        fx(() -> {
            raw.requestPane().area().appendText("kept");
            return null;
        });
        fire("rawToggle");
        fire("rawToggle");
        assertEquals(wire(FIRST) + "kept", bytes(raw));

        // Like the normal editor, going to another exchange drops what was typed and not sent.
        fire("nextBtn");
        assertEquals(wire(SECOND), bytes(raw));
        fire("prevBtn");
        assertEquals(wire(FIRST), bytes(raw));
    }

    @Test
    void theHttp2ViewFollowsTheChosenExchange() throws Exception {
        sendToServer(SECOND);
        fire("h2Toggle");
        Http2ExpertPane h2 = field(tab, "h2Pane");
        fx(() -> {
            h2.rows().add(new Http2ExpertPane.Row("x-unsent", "1"));
            return null;
        });

        fire("prevBtn");
        assertEquals("first.test", fx(host::getText));
        List<Header> headers = fx(h2::headerList);
        assertTrue(headers.contains(new Header(":path", "/first")), headers.toString());
        assertTrue(headers.contains(new Header("cookie", "sid=first")), headers.toString());
        assertFalse(headers.stream().anyMatch(h -> h.name().equals("x-unsent") || h.value().contains("second")), headers.toString());
    }

    /** The same request text sent to two hosts: raw edits made for one must not come back for the other. */
    @Test
    void editsOfAClosedExpertViewDoNotReturnForAnotherHost() throws Exception {
        sendToServer(FIRST);
        fire("rawToggle");
        fire("h2Toggle");
        RawH1Pane raw = field(tab, "rawPane");
        Http2ExpertPane h2 = field(tab, "h2Pane");
        fx(() -> {
            raw.requestPane().area().appendText("for the server");
            h2.rows().add(new Http2ExpertPane.Row("x-for-the-server", "1"));
            return null;
        });
        fire("h2Toggle");

        fire("prevBtn");
        fire("rawToggle");
        assertEquals("first.test", fx(host::getText));
        assertEquals(wire(FIRST), bytes(raw));
        fire("h2Toggle");
        List<Header> headers = fx(h2::headerList);
        assertFalse(headers.stream().anyMatch(h -> h.name().equals("x-for-the-server")), headers.toString());
    }

    @Test
    void aKeptOpenRawConnectionIsNotOfferedForAnotherHost() throws Exception {
        sendToServer(SECOND);
        sendToServer(SECOND.replace("/second", "/third"));
        fire("rawToggle");
        RawH1Pane raw = field(tab, "rawPane");
        Label status = field(raw, "status");
        Button sendAgain = field(raw, "sendAgain");
        fx(() -> {
            UiTestSupport.<ChoiceBox<String>>field(raw, "connectionMode").setValue(RawH1Pane.KEEP_OPEN);
            ((TextField) field(raw, "idleTimeout")).setText("200");
            ((Button) field(raw, "send")).fire();
            return null;
        });
        await("the raw answer", () -> "Done - connection kept open".equals(status.getText()));

        fire("prevBtn");
        assertEquals(wire(SECOND), bytes(raw));
        assertFalse(fx(sendAgain::isDisabled), "same host and port: the connection can still be used");

        fire("prevBtn");
        assertEquals("first.test", fx(host::getText));
        assertTrue(fx(sendAgain::isDisabled), "the request to first.test must not go out on the connection to the server");
    }

    @Test
    void theHexTabShowsTheBytesJustLoaded() throws Exception {
        sendToServer(SECOND);
        fire("rawToggle");
        RawH1Pane raw = field(tab, "rawPane");
        BodyPane hex = field(raw, "requestHex");
        fx(() -> {
            ((TabPane) field(raw, "requestTabs")).getSelectionModel().select(1);
            return null;
        });
        assertEquals(HexDump.hex(wire(SECOND).getBytes(StandardCharsets.ISO_8859_1)), fx(() -> hex.area().getText()));

        byte[] other = "GET /other HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        fx(() -> {
            raw.load(other);
            return null;
        });
        assertEquals(HexDump.hex(other), fx(() -> hex.area().getText()));
    }

    /** Sends {@code text} from the normal editor to the loopback server and waits until it is in the history. */
    private void sendToServer(String text) throws Exception {
        Label info = field(tab, "historyInfo");
        String before = fx(info::getText);
        fx(() -> {
            host.setText(server.getAddress().getHostString());
            ((TextField) field(tab, "port")).setText(Integer.toString(server.getAddress().getPort()));
            request.area().setText(text);
            ((Button) field(tab, "send")).fire();
            return null;
        });
        await("the answer", () -> !before.equals(info.getText()));
    }

    private void fire(String button) throws Exception {
        fx(() -> {
            if (field(tab, button) instanceof ToggleButton toggle) {
                toggle.fire();
            } else {
                ((Button) field(tab, button)).fire();
            }
            return null;
        });
    }

    private static String bytes(RawH1Pane raw) throws Exception {
        return new String(fx(() -> raw.decoded().bytes()), StandardCharsets.ISO_8859_1);
    }

    private static String wire(String text) {
        return text.replace("\n", "\r\n");
    }
}
