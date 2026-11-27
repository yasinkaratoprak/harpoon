package com.harpoon.ui;

import com.harpoon.core.AuditLog;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.ScopeGuard;
import com.sun.net.httpserver.HttpServer;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The audit trail's link to History in the real tabs (headless JavaFX): a Requester tab opened from a History entry
 * sends with that entry's id, and the Scope guard tab opens the entry a row names.
 */
@Tag("ui")
class ScopeGuardAuditUiTest {

    @TempDir
    static Path tmp;
    private static Engine engine;
    private static HttpServer server;
    private static int port;
    private static long entryId;

    @BeforeAll
    static void start() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            byte[] b = "ok".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        engine.scope.add("in-scope.example");
        AtomicLong id = new AtomicLong();
        CountDownLatch stored = new CountDownLatch(1);
        engine.history.add(new Entry(0, System.currentTimeMillis(), false, "127.0.0.1", port, "GET", "/from-history",
                200, request(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1),
                3), e -> {
            id.set(e.id());
            stored.countDown();
        });
        assertTrue(stored.await(10, TimeUnit.SECONDS), "history entry was not stored");
        entryId = id.get();
    }

    @AfterAll
    static void stop() throws Exception {
        engine.close();
        server.stop(0);
    }

    @Test
    void aRequesterTabOpenedFromHistorySendsWithThatEntryIdAndTheRowOpensIt() throws Exception {
        engine.scopeGuard.setMode(ScopeGuard.Mode.WARN);
        Entry source = engine.history.getFull(entryId).get(10, TimeUnit.SECONDS);
        RequesterTab requester = fx(() -> new RequesterTab(engine, "1", source, s -> { }));
        Button send = fx(() -> descendants(requester.getContent()).stream()
                .filter(n -> n instanceof Button b && "Send".equals(b.getText())).map(n -> (Button) n).findFirst()
                .orElseThrow(() -> new AssertionError("no Send button")));
        fx(() -> {
            send.fire();
            return null;
        });
        AuditLog.Record row = awaitRow("REQUESTER", "WARN");
        assertEquals(entryId, row.entryId(), "the row names the History entry the tab was opened from");

        // A tab for a request typed by hand has no source entry.
        RequesterTab typed = fx(() -> new RequesterTab(engine, "2",
                new Entry(0, 0, false, "127.0.0.1", port, "GET", "/typed", 0, request(), null, 0), s -> { }));
        Button sendTyped = fx(() -> descendants(typed.getContent()).stream()
                .filter(n -> n instanceof Button b && "Send".equals(b.getText())).map(n -> (Button) n).findFirst()
                .orElseThrow());
        int before = engine.audit.query(new AuditLog.Filter("REQUESTER", "WARN", null), 50).get(5, TimeUnit.SECONDS).size();
        fx(() -> {
            sendTyped.fire();
            return null;
        });
        long end = System.currentTimeMillis() + 10_000;
        List<AuditLog.Record> rows = List.of();
        while (System.currentTimeMillis() < end) {
            rows = engine.audit.query(new AuditLog.Filter("REQUESTER", "WARN", null), 50).get(5, TimeUnit.SECONDS);
            if (rows.size() > before) {
                break;
            }
            Thread.sleep(25);
        }
        assertTrue(rows.size() > before, "the typed request was not audited");
        assertNull(rows.get(0).entryId());

        // The Scope guard tab: only a row that names an entry offers "Show in History".
        List<Long> opened = new CopyOnWriteArrayList<>();
        ScopeGuardTab tab = fx(() -> new ScopeGuardTab(engine.scopeGuard, engine.history::getPreview, opened::add));
        TableView<AuditLog.Record> table = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof TableView).map(n -> {
                    @SuppressWarnings("unchecked") TableView<AuditLog.Record> t = (TableView<AuditLog.Record>) n;
                    return t;
                }).findFirst().orElseThrow());
        Button show = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof Button b && "Show in History".equals(b.getText())).map(n -> (Button) n)
                .findFirst().orElseThrow(() -> new AssertionError("no Show in History button")));
        long loaded = System.currentTimeMillis() + 10_000;
        while (fx(() -> table.getItems().size()) < 2 && System.currentTimeMillis() < loaded) {
            Thread.sleep(25);
        }
        assertTrue(fx(show::isDisabled), "nothing selected yet");
        fx(() -> {
            table.getSelectionModel().select(table.getItems().stream().filter(r -> r.entryId() == null).findFirst()
                    .orElseThrow());
            return null;
        });
        assertTrue(fx(show::isDisabled), "a row without an entry has nothing to show");
        fx(() -> {
            table.getSelectionModel().select(table.getItems().stream().filter(r -> r.entryId() != null).findFirst()
                    .orElseThrow());
            return null;
        });
        assertFalse(fx(show::isDisabled));
        fx(() -> {
            show.fire();
            return null;
        });
        long jumped = System.currentTimeMillis() + 10_000;
        while (opened.isEmpty() && System.currentTimeMillis() < jumped) {
            Thread.sleep(25);
        }
        assertEquals(List.of(entryId), opened);

        // An entry that is no longer in History is reported, not opened.
        fx(() -> {
            tab.showInHistory(new AuditLog.Record(99, 0, "REQUESTER", "gone.example", 80, "WARN", "WARN", null, 987654L));
            return null;
        });
        Label status = fx(() -> descendants(tab.getContent()).stream().filter(n -> n instanceof Label l
                && l.getStyleClass().contains("hint-label") && n.getParent() == tab.getContent())
                .map(n -> (Label) n).reduce((a, b) -> b).orElseThrow());
        long reported = System.currentTimeMillis() + 10_000;
        while (!fx(status::getText).contains("no longer in History") && System.currentTimeMillis() < reported) {
            Thread.sleep(25);
        }
        assertTrue(fx(status::getText).contains("#987654 is no longer in History"), fx(status::getText));
        assertEquals(List.of(entryId), opened, "a missing entry is never opened");
    }

    // ---- helpers ----

    private static byte[] request() {
        return ("GET /from-history HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private static AuditLog.Record awaitRow(String source, String decision) throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            List<AuditLog.Record> rows = engine.audit.query(new AuditLog.Filter(source, decision, null), 1)
                    .get(5, TimeUnit.SECONDS);
            if (!rows.isEmpty()) {
                return rows.get(0);
            }
            Thread.sleep(25);
        }
        throw new AssertionError("no " + decision + " row for " + source);
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        out.add(root);
        if (root instanceof Parent parent) {
            for (Node child : parent.getChildrenUnmodifiable()) {
                out.addAll(descendants(child));
            }
        }
        return out;
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        if (Platform.isFxApplicationThread()) {
            f.run();
        } else {
            Platform.runLater(f);
        }
        return f.get(30, TimeUnit.SECONDS);
    }
}
