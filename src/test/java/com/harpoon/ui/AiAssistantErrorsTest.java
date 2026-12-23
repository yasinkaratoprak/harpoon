package com.harpoon.ui;

import com.harpoon.ai.AiPrompt;
import com.harpoon.ai.AiRedactor;
import com.harpoon.ai.AiRequest;
import com.harpoon.ai.AiSettings;
import com.harpoon.core.Engine;
import com.sun.net.httpserver.HttpServer;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.stage.Window;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The assistant says what went wrong, without quoting what the provider answered. */
@Tag("ui")
class AiAssistantErrorsTest {

    @TempDir
    Path tmp;

    private Engine engine;
    private HttpServer server;
    private ExecutorService workers;
    private AiAssistantTab tab;
    private Label status;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        workers = Executors.newCachedThreadPool();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(workers);
        server.start();
        tab = fx(() -> new AiAssistantTab(engine, List::of, null));
        status = field(tab, "status");
    }

    @AfterEach
    void close() throws Exception {
        fx(() -> {
            tab.shutdown();
            return null;
        });
        server.stop(0);
        workers.shutdownNow();
        engine.close();
    }

    @Test
    void theStatusOfTheProviderIsShownButNotItsBody() throws Exception {
        server.createContext("/api/chat", e -> {
            e.getRequestBody().readAllBytes();
            byte[] body = "secret-of-the-provider".getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(401, body.length);
            e.getResponseBody().write(body);
            e.close();
        });
        send();
        await("the error", () -> !status.getText().startsWith("Waiting"));
        String text = fx(status::getText);
        assertTrue(text.contains("Provider returned HTTP 401"), text);
        assertFalse(text.contains("secret-of-the-provider"), text);
    }

    @Test
    void aCancelledRequestDoesNotStayOnCancelling() throws Exception {
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        server.createContext("/api/chat", e -> {
            received.countDown();
            try {
                release.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            e.close();
        });
        try {
            send();
            assertTrue(received.await(15, TimeUnit.SECONDS));
            Button cancel = field(tab, "cancel");
            fx(() -> {
                cancel.fire();
                return null;
            });
            await("the end of the request", cancel::isDisabled);
            assertEquals("Cancelled; the provider may already have received the request.", fx(status::getText));
        } finally {
            release.countDown();
        }
    }

    @Test
    void aPreviewWithoutAnythingSelectedSaysSo() throws Exception {
        Method prepare = AiAssistantTab.class.getDeclaredMethod("prepare", AiPrompt.Action.class);
        prepare.setAccessible(true);
        fx(() -> prepare.invoke(tab, AiPrompt.Action.SUMMARIZE));
        await("the result", () -> !status.getText().startsWith("Preparing"));
        assertEquals("Preview unavailable: Select History entries or add findings first.", fx(status::getText));
    }

    /** Opens the review dialog for a prepared request and presses its Send button. */
    private void send() throws Exception {
        AiSettings settings = new AiSettings(AiSettings.Provider.OLLAMA,
                "http://127.0.0.1:" + server.getAddress().getPort(), "test-model", 30, 65536, 65536, true);
        AiRequest request = new AiRequest(settings,
                AiPrompt.prepare(AiPrompt.Action.SUMMARIZE, "evidence", List.of(1L), new AiRedactor(List.of())));
        Method preview = AiAssistantTab.class.getDeclaredMethod("preview", AiRequest.class, String.class);
        preview.setAccessible(true);
        Platform.runLater(() -> {
            try {
                preview.invoke(tab, request, "");
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        });
        await("the review dialog", () -> sendButton() != null);
        fx(() -> {
            sendButton().fire();
            return null;
        });
        await("the request to be sent", () -> !status.getText().startsWith("Select traffic"));
    }

    private static Button sendButton() {
        for (Window w : List.copyOf(Window.getWindows())) {
            if (w.getScene() != null && w.getScene().getRoot() instanceof DialogPane pane) {
                return (Button) pane.getButtonTypes().stream()
                        .filter(t -> t.getButtonData() == ButtonBar.ButtonData.OK_DONE).map(pane::lookupButton).findFirst().orElse(null);
            }
        }
        return null;
    }
}
