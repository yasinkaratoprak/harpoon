package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.sun.net.httpserver.HttpServer;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.MenuButton;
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
import java.util.concurrent.CopyOnWriteArrayList;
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

/** Sending from a Requester tab: "/slow" is answered only when the test releases it, everything else at once. */
@Tag("ui")
class RequesterSendTest {

    @TempDir
    Path tmp;

    private Engine engine;
    private HttpServer server;
    private ExecutorService workers;
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<String> received = new CopyOnWriteArrayList<>();
    private RequesterTab tab;
    private TabPane pane;
    private Button send;
    private Label status;
    private BodyPane request;
    private BodyPane response;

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
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().toString();
            received.add(path);
            if (path.equals("/slow")) {
                try {
                    release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            byte[] body = ("answer to " + path).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        Entry source = new Entry(0, 0, false, server.getAddress().getHostString(), server.getAddress().getPort(), "GET", "/", 0,
                text("/").replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1), null, 0);
        tab = fx(() -> new RequesterTab(engine, "login", source, s -> { }));
        pane = fx(() -> new TabPane(tab));
        send = field(tab, "send");
        status = field(tab, "status");
        request = field(tab, "request");
        response = field(tab, "response");
    }

    @AfterEach
    void close() throws Exception {
        release.countDown();
        server.stop(0);
        workers.shutdownNow();
        engine.close();
    }

    @Test
    void aNumberThatIsNoPortLeavesSendUsable() throws Exception {
        TextField port = field(tab, "port");
        for (String text : List.of("70000", "0", "-1")) {
            fx(() -> {
                port.setText(text);
                send.fire();
                return null;
            });
            assertEquals("Invalid port", fx(status::getText));
            assertFalse(fx(send::isDisabled), "Send must work again after the port was corrected");
        }
    }

    @Test
    void theTabTitleNamesTheFindingAndTheSavedRequest() throws Exception {
        fx(() -> {
            button(tab.getContent(), "Create finding").fire();
            return null;
        });
        assertEquals("login: GET /", engine.findings.all().get(0).title());
        fx(() -> {
            MenuButton collection = (MenuButton) find(tab.getContent(), n -> n instanceof MenuButton m && "Collection".equals(m.getText()));
            collection.getOnShowing().handle(null);
            collection.getItems().getLast().fire();     // "Save to a new collection"
            return null;
        });
        var saved = engine.requesterCollections.collections().getLast();
        assertEquals("login", saved.name());
        assertEquals("login", saved.tabs().getFirst().name());
    }

    @Test
    void goingBackAndSendingKeepsTheLaterExchanges() throws Exception {
        sendAndWait("/1");
        sendAndWait("/2");
        fx(() -> {
            ((Button) field(tab, "prevBtn")).fire();
            return null;
        });
        sendAndWait("/3");
        assertEquals("3/3", fx(() -> ((Label) field(tab, "historyInfo")).getText()));
        fx(() -> {
            ((Button) field(tab, "prevBtn")).fire();
            return null;
        });
        assertEquals(text("/2"), fx(request::rawText));
        assertTrue(fx(response::rawText).contains("answer to /2"));
    }

    @Test
    void anotherExchangeOpenedWhileWaitingStaysOnScreen() throws Exception {
        sendAndWait("/1");
        sendAndWait("/2");
        startSlow();
        fx(() -> {
            ((Button) field(tab, "prevBtn")).fire();
            return null;
        });
        release.countDown();
        await("the answer in the history", () -> "1/3".equals(((Label) field(tab, "historyInfo")).getText()));
        assertEquals(text("/1"), fx(request::rawText));
        assertTrue(fx(response::rawText).contains("answer to /1"), "the response belongs to the request next to it");
    }

    @Test
    void anExpertViewDoesNotChangeWhetherARequestIsUnderWay() throws Exception {
        ToggleButton raw = field(tab, "rawToggle");
        startSlow();
        fx(() -> {
            raw.fire();
            raw.fire();
            return null;
        });
        assertTrue(fx(send::isDisabled), "the first request still has no answer");
        fx(() -> {
            raw.fire();
            return null;
        });
        release.countDown();
        await("the answer", () -> response.rawText().contains("answer to /slow"));
        assertTrue(fx(send::isDisabled), "the normal Send stays off while the raw view is shown");
    }

    @Test
    void cancelEndsTheWait() throws Exception {
        startSlow();
        fx(() -> {
            button(tab.getContent(), "Cancel").fire();
            return null;
        });
        await("Send to be enabled again", () -> !send.isDisabled());
        assertTrue(fx(status::getText).startsWith("Cancelled ("), fx(status::getText));
        assertTrue(fx(response::rawText).startsWith("Cancelled."), fx(response::rawText));
        sendAndWait("/after");
    }

    private void sendAndWait(String path) throws Exception {
        fx(() -> {
            request.area().setText(text(path));
            send.fire();
            return null;
        });
        await("the answer to " + path, () -> !send.isDisabled() && response.rawText().contains("answer to " + path));
    }

    private void startSlow() throws Exception {
        fx(() -> {
            request.area().setText(text("/slow"));
            send.fire();
            return null;
        });
        await("the request at the server", () -> received.contains("/slow"));
    }

    private static String text(String path) {
        return "GET " + path + " HTTP/1.1\nHost: example.test\n\n";
    }

    private static Button button(Node root, String text) {
        return (Button) find(root, n -> n instanceof Button b && text.equals(b.getText()));
    }

    private static Node find(Node root, java.util.function.Predicate<Node> what) {
        if (what.test(root)) {
            return root;
        }
        if (root instanceof Parent p) {
            for (Node child : p.getChildrenUnmodifiable()) {
                Node found = find(child, what);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }
}
