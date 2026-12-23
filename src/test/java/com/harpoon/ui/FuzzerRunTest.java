package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.AttackType;
import com.sun.net.httpserver.HttpServer;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.TabPane;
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

/** A running Fuzzer attack against a local server that holds every answer until the test releases it. */
@Tag("ui")
class FuzzerRunTest {

    @TempDir
    Path tmp;

    private Engine engine;
    private HttpServer server;
    private ExecutorService workers;
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<String> received = new CopyOnWriteArrayList<>();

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
            received.add(exchange.getRequestURI().toString());
            try {
                release.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void close() throws Exception {
        release.countDown();
        server.stop(0);
        workers.shutdownNow();
        engine.close();
    }

    /** Closing the tab the way Ctrl/Cmd+W and "Close tab" do it. */
    @Test
    void closingTheTabStopsTheAttack() throws Exception {
        FuzzerTab tab = newTab("/{x}");
        TabPane pane = fx(() -> new TabPane(tab));
        startAndWaitForTheFirstRequest(tab);
        FuzzerEngine.Handle handle = fx(() -> field(tab, "running"));
        fx(() -> pane.getTabs().remove(tab));
        assertTrue(handle.cancelled().get(), "the attack goes on without a tab to stop it");
    }

    private FuzzerTab newTab(String path) throws Exception {
        String host = server.getAddress().getHostString();
        int port = server.getAddress().getPort();
        byte[] request = ("GET " + path.replace("{x}", "§a§") + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry source = new Entry(0, 0, false, host, port, "GET", "/", 0, request, null, 0);
        return fx(() -> {
            FuzzerTab tab = new FuzzerTab(engine, "1", source, s -> { }, e -> { });
            tab.restoreDefinition(new FuzzerAttackDefinition(request, StandardCharsets.ISO_8859_1, host, port, false,
                    AttackType.SINGLE, List.of(new FuzzerAttackDefinition.PayloadSource("List", "p1\np2\np3", "0", "9", "1", "")),
                    List.of(), 1, false, "", "Match"));
            return tab;
        });
    }

    private void startAndWaitForTheFirstRequest(FuzzerTab tab) throws Exception {
        Button start = field(tab, "start");
        fx(() -> {
            start.fire();
            return null;
        });
        await("the first request", () -> !received.isEmpty());
    }
}
