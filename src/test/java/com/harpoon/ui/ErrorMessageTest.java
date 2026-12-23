package com.harpoon.ui;

import com.harpoon.core.OobServer;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.DialogPane;
import javafx.scene.control.TextField;
import javafx.stage.Window;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.channels.ClosedChannelException;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** An exception without a message is named by its type; the user used to read "Fetch failed: null". */
@Tag("ui")
class ErrorMessageTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    private static DialogPane openDialog() {
        for (Window w : List.copyOf(Window.getWindows())) {
            if (w.getScene() != null && w.getScene().getRoot() instanceof DialogPane pane) {
                return pane;
            }
        }
        return null;
    }

    @Test
    void aFailureWithoutAMessageIsNamedByItsType() throws Exception {
        JwtTab tab = fx(() -> new JwtTab(s -> { },
                (host, port, tls, wire) -> CompletableFuture.failedFuture(new ClosedChannelException()), host -> true));
        TextField url = field(tab, "jwksUrl");
        Button fetch = field(tab, "fetchButton");
        Platform.runLater(() -> {
            url.setText("http://127.0.0.1/jwks.json");
            fetch.fire();
        });
        await("the alert", () -> openDialog() != null);
        String text = fx(() -> {
            DialogPane pane = openDialog();
            String content = pane.getContentText();
            pane.getScene().getWindow().hide();
            return content;
        });
        assertEquals("Fetch failed: ClosedChannelException", text);
    }

    /** The HTTP client reports a refused connection without a message. */
    @Test
    void aRefusedCollectorIsNamedByTheKindOfError() throws Exception {
        int closed;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closed = socket.getLocalPort();
        }
        OobTab tab = fx(() -> new OobTab(new AtomicReference<>(new OobServer("oob.test", 5353, 8081, "127.0.0.1", "127.0.0.1")),
                "127.0.0.1"));
        TextField domain = field(tab, "remoteBaseDomainField");
        TextField url = field(tab, "remoteApiUrlField");
        TextField key = field(tab, "remoteApiKeyField");
        CheckBox plain = field(tab, "remoteAllowPlainHttp");
        Button connect = field(tab, "connectRemoteButton");
        Platform.runLater(() -> {
            domain.setText("oob.test");
            url.setText("http://127.0.0.1:" + closed);
            key.setText("key");
            plain.setSelected(true);
            connect.fire();
        });
        await("the alert", () -> openDialog() != null);
        String text = fx(() -> {
            DialogPane pane = openDialog();
            String content = pane.getContentText();
            pane.getScene().getWindow().hide();
            return content;
        });
        assertTrue(text.startsWith("Could not connect: "), text);
        assertFalse(text.contains("null"), text);
    }
}
