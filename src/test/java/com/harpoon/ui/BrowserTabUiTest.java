package com.harpoon.ui;

import com.harpoon.browser.CdpTargets;
import com.harpoon.browser.FakeChromium;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser sekmesi: sahte bir DevTools uç noktasına karşı sekme listeleme, ekleme ve kanıt toplama (başsız JavaFX). */
@Tag("ui")
class BrowserTabUiTest {

    private FakeChromium chromium;
    private BrowserTab tab;
    private TextField host;
    private TextField port;
    private Label status;
    private TableView<CdpTargets.Target> targetTable;

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
    }

    @BeforeEach
    void setUp() throws Exception {
        chromium = new FakeChromium();
        tab = fx(BrowserTab::new);
        host = field(tab, "host");
        port = field(tab, "port");
        status = field(tab, "status");
        targetTable = field(tab, "targetTable");
        fx(() -> {
            host.setText("127.0.0.1");
            port.setText(Integer.toString(chromium.port()));
            return null;
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        fx(() -> {
            tab.disconnect();
            return null;
        });
        chromium.close();
    }

    @Test
    void listsTabsAttachesAndRecordsBrowserObservedEvidence() throws Exception {
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        fx(() -> null);
        assertEquals(List.of("Example", "Attached elsewhere", "Hostile"),
                fx(() -> targetTable.getItems().stream().map(CdpTargets.Target::title).toList()),
                "only page targets are listed");
        assertTrue(fx(status::getText).startsWith("Found 3 tab(s)"), fx(status::getText));

        fx(() -> {
            targetTable.getSelectionModel().select(0);
            return null;
        });
        tab.attachSelected().get(20, TimeUnit.SECONDS);
        fx(() -> null);

        // Attaching is observation only: a flattened session, then just the three listening domains.
        assertEquals("T1", chromium.awaitCommand("Target.attachToTarget", 3_000).path("params").path("targetId").asText());
        for (String enable : List.of("Network.enable", "Page.enable", "Runtime.enable")) {
            assertEquals("S-T1", chromium.awaitCommand(enable, 3_000).path("sessionId").asText(), enable);
        }
        assertTrue(chromium.commands().stream().map(c -> c.path("method").asText())
                        .noneMatch(m -> m.equals("Page.navigate") || m.equals("Runtime.evaluate")
                                || m.startsWith("Input.") || m.startsWith("Fetch.")),
                "the tab must not navigate, inject or intercept anything");
        assertTrue(fx(status::getText).startsWith("Attached to Example"), fx(status::getText));
        assertEquals("Attached", fx(() -> stateOf(0)));

        chromium.push("S-T1", "Page.frameNavigated",
                Map.of("frame", Map.of("id", "F1", "url", "http://127.0.0.1/start")));
        chromium.push("S-T1", "Page.frameNavigated",   // a sub-frame is not a page navigation
                Map.of("frame", Map.of("id", "F2", "parentId", "F1", "url", "http://127.0.0.1/ad")));
        chromium.push("S-T1", "Network.requestWillBeSent", Map.of("requestId", "R1",
                "request", Map.of("method", "GET", "url", "http://127.0.0.1/api/x")));
        chromium.push("S-T1", "Network.responseReceived", Map.of("requestId", "R1",
                "response", Map.of("status", 200, "url", "http://127.0.0.1/api/x")));
        chromium.push("S-T1", "Network.requestWillBeSent", Map.of("requestId", "R2",
                "request", Map.of("method", "POST", "url", "http://127.0.0.1/old")));
        chromium.push("S-T1", "Network.requestWillBeSent", Map.of("requestId", "R2",
                "request", Map.of("method", "GET", "url", "http://127.0.0.1/new"),
                "redirectResponse", Map.of("status", 302)));
        chromium.push("S-T1", "Network.responseReceived", Map.of("requestId", "R2",
                "response", Map.of("status", 404)));
        chromium.push("S-T1", "Network.requestWillBeSent", Map.of("requestId", "R3",
                "request", Map.of("method", "GET", "url", "http://127.0.0.1/blocked")));
        chromium.push("S-T1", "Network.loadingFailed", Map.of("requestId", "R3", "errorText", "net::ERR_BLOCKED"));
        chromium.push("S-T1", "Runtime.consoleAPICalled", Map.of("type", "warn", "args", List.of(
                Map.of("type", "string", "value", "hello\nworld"),
                Map.of("type", "number", "value", 42),
                Map.of("type", "object", "description", "Object"))));
        chromium.push("S-T1", "Runtime.exceptionThrown", Map.of("exceptionDetails", Map.of("text", "Uncaught",
                "exception", Map.of("description", "TypeError: x is not a function"))));

        waitFor(() -> fx(() -> tab.network.size() == 5 && tab.console.size() == 2));
        List<List<String>> rows = fx(() -> tab.network.stream()
                .map(r -> List.of(r.kind, r.method, r.url, r.status.get(), r.tab)).toList());
        assertEquals(List.of(
                List.of("Navigate", "NAV", "http://127.0.0.1/start", "navigated", "Example"),
                List.of("Request", "GET", "http://127.0.0.1/api/x", "200", "Example"),
                List.of("Request", "POST", "http://127.0.0.1/old", "302 (redirect)", "Example"),
                List.of("Request", "GET", "http://127.0.0.1/new", "404", "Example"),
                List.of("Request", "GET", "http://127.0.0.1/blocked", "failed: net::ERR_BLOCKED", "Example")),
                rows);
        List<List<String>> messages = fx(() -> tab.console.stream().map(r -> List.of(r.level(), r.text(), r.tab())).toList());
        assertEquals(List.of("warn", "hello world 42 Object", "Example"), messages.get(0),
                "args are joined onto one line; objects use their description");
        assertEquals(List.of("exception", "TypeError: x is not a function", "Example"), messages.get(1));
    }

    @Test
    void thePanelsAreClearlyLabelledAsBrowserObservedEvidenceNotHistory() throws Exception {
        List<String> texts = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof Label).map(n -> ((Label) n).getText()).toList());
        assertTrue(texts.stream().anyMatch(t -> t.contains("Browser-observed evidence") && t.contains("not History")),
                texts.toString());
        assertTrue(texts.stream().anyMatch(t -> t.startsWith("Network & navigation") && t.contains("evidence")));
        assertTrue(texts.stream().anyMatch(t -> t.startsWith("Console") && t.contains("evidence")));
    }

    @Test
    void aNonLoopbackHostIsRefusedWithAVisibleWarningAndNothingIsSent() throws Exception {
        for (String bad : new String[] {"example.com", "192.168.0.10", "localhost", "127.0.0.1.evil.com"}) {
            fx(() -> {
                host.setText(bad);
                return null;
            });
            tab.refreshTargets().get(5, TimeUnit.SECONDS);
            fx(() -> null);
            assertTrue(fx(status::getText).startsWith("Refused: only loopback hosts"), bad + " -> " + fx(status::getText));
            assertTrue(fx(() -> status.getStyleClass().contains("status-err")), "the warning must stand out");

            tab.attach(new CdpTargets.Target("T1", "page", "Example", "http://127.0.0.1/", null))
                    .get(5, TimeUnit.SECONDS);
            fx(() -> null);
            assertTrue(fx(status::getText).startsWith("Refused: only loopback hosts"), bad);
        }
        assertEquals(0, chromium.httpRequests.get(), "no HTTP request may be made to a refused host");
        assertFalse(chromium.hasClient(), "no DevTools connection may be opened to a refused host");
        assertEquals(0, fx(() -> targetTable.getItems().size()));
    }

    @Test
    void anInvalidPortIsReportedWithoutContactingAnything() throws Exception {
        for (String bad : new String[] {"", "abc", "0", "70000", "-1"}) {
            fx(() -> {
                port.setText(bad);
                return null;
            });
            tab.refreshTargets().get(5, TimeUnit.SECONDS);
            fx(() -> null);
            assertEquals("Enter a port between 1 and 65535.", fx(status::getText), bad);
        }
        assertEquals(0, chromium.httpRequests.get());
    }

    @Test
    void theEvidenceListsStayBoundedUnderAFloodOfEvents() throws Exception {
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        fx(() -> {
            targetTable.getSelectionModel().select(0);
            return null;
        });
        tab.attachSelected().get(20, TimeUnit.SECONDS);

        int total = BrowserTab.MAX_ROWS + 500;
        for (int i = 0; i < total; i++) {
            chromium.push("S-T1", "Runtime.consoleAPICalled",
                    Map.of("type", "log", "args", List.of(Map.of("type", "string", "value", "msg-" + i))));
        }
        String last = "msg-" + (total - 1);
        waitFor(() -> fx(() -> !tab.console.isEmpty() && last.equals(tab.console.get(tab.console.size() - 1).text())));
        int size = fx(() -> tab.console.size());
        assertTrue(size <= BrowserTab.MAX_ROWS, "the console list must stay bounded, was " + size);
        assertTrue(size > BrowserTab.MAX_ROWS / 2, "only the oldest rows are dropped, was " + size);
    }

    @Test
    void disconnectReleasesTheConnectionButKeepsTheCollectedEvidence() throws Exception {
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        fx(() -> {
            targetTable.getSelectionModel().select(0);
            return null;
        });
        tab.attachSelected().get(20, TimeUnit.SECONDS);
        chromium.push("S-T1", "Runtime.consoleAPICalled",
                Map.of("type", "log", "args", List.of(Map.of("type", "string", "value", "kept"))));
        waitFor(() -> fx(() -> tab.console.size() == 1));

        fx(() -> {
            tab.disconnect();
            return null;
        });
        assertEquals("Disconnected.", fx(status::getText));
        assertEquals("", fx(() -> stateOf(0)));
        waitFor(() -> !chromium.hasClient());
        assertEquals(1, fx(() -> tab.console.size()), "the evidence collected so far is kept");
    }

    @Test
    void aConnectionClosedByTheBrowserIsReported() throws Exception {
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        fx(() -> {
            targetTable.getSelectionModel().select(0);
            return null;
        });
        tab.attachSelected().get(20, TimeUnit.SECONDS);
        assertNotNull(chromium.awaitCommand("Runtime.enable", 3_000));

        chromium.closeClients();

        waitFor(() -> fx(() -> status.getText().equals("The browser closed the connection.")));
        assertEquals("", fx(() -> stateOf(0)));
    }

    // ---- yardımcılar ----

    private String stateOf(int row) {
        targetTable.refresh();
        // The State column is computed from the attached set when its cell value is read.
        CdpTargets.Target target = targetTable.getItems().get(row);
        return targetTable.getColumns().get(3).getCellObservableValue(target).getValue().toString();
    }

    @Test
    void cookiesAndStorageAreReadOnRequestMaskedAndEditedOnlyForTheOriginShown() throws Exception {
        java.util.Map<String, Object> sid = new java.util.LinkedHashMap<>();
        sid.put("name", "sid"); sid.put("value", "very-secret-session"); sid.put("domain", "app.example.test"); sid.put("path", "/");
        sid.put("expires", -1); sid.put("secure", true); sid.put("httpOnly", true); sid.put("sameSite", "Lax");
        chromium.cookies.add(sid);
        chromium.localStorage.put("token", "secret-token-value");
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        fx(() -> { targetTable.getSelectionModel().select(0); return null; });
        tab.attachSelected().get(20, TimeUnit.SECONDS);
        BrowserStatePane pane = tab.statePane;
        waitFor(() -> fx(() -> pane.tabs.getValue() != null));
        assertEquals("Example", fx(() -> pane.tabs.getValue().label()));
        assertTrue(chromium.evaluated.isEmpty(), "nothing is read from the page until Refresh");

        fx(pane::refresh).get(10, TimeUnit.SECONDS);
        waitFor(() -> fx(() -> pane.cookies.getItems().size() == 1 && pane.storage.getItems().size() == 1));
        String masked = fx(() -> String.valueOf(pane.cookies.getColumns().get(1).getCellObservableValue(0).getValue()));
        assertFalse(masked.contains("secret"), masked);
        Label target = field(pane, "target");
        assertTrue(fx(target::getText).contains("origin https://app.example.test"), fx(target::getText));

        TextField key = field(pane, "sKey"), value = field(pane, "sValue");
        Label status = field(pane, "status");
        fx(() -> { status.setText(""); return null; });   // so the wait below only sees the refresh after the edit
        fx(() -> { key.setText("token"); value.setText("edited \"value\""); pane.edit("Item set", (i, origin) -> i.setItem(origin,
                com.harpoon.browser.BrowserStateInspector.Area.LOCAL, key.getText(), value.getText())); return null; });
        waitFor(() -> "edited \"value\"".equals(chromium.localStorage.get("token")));
        waitFor(() -> fx(status::getText).startsWith("1 cookie(s)"));   // the refresh after the edit is done

        chromium.pageOrigin = "https://somewhere-else.example";   // the tab navigated after the last refresh
        fx(() -> { value.setText("must not land"); pane.edit("Item set", (i, origin) -> i.setItem(origin,
                com.harpoon.browser.BrowserStateInspector.Area.LOCAL, key.getText(), value.getText())); return null; });
        waitFor(() -> fx(status::getText).startsWith("Not changed"));
        assertEquals("edited \"value\"", chromium.localStorage.get("token"));
        assertTrue(fx(status::getText).contains("somewhere-else"), fx(status::getText));
    }

    @Test
    void theStatePaneActsOnlyOnWhatItShows() throws Exception {
        chromium.localStorage.put("token", "secret-token-value");
        tab.refreshTargets().get(15, TimeUnit.SECONDS);
        TableView<CdpTargets.Target> targetTable = field(tab, "targetTable");
        fx(() -> { targetTable.getSelectionModel().select(0); return null; });
        tab.attachSelected().get(20, TimeUnit.SECONDS);
        BrowserStatePane pane = tab.statePane;
        waitFor(() -> fx(() -> pane.tabs.getValue() != null));
        Label status = field(pane, "status");
        TextField value = field(pane, "sValue");
        fx(pane::refresh).get(10, TimeUnit.SECONDS);
        waitFor(() -> fx(() -> pane.storage.getItems().size() == 1));

        fx(() -> { pane.storage.getSelectionModel().select(0); return null; });
        assertEquals("secret-token-value", fx(value::getText));
        assertFalse(fx(value::isVisible), "a selected row does not show its value while values are masked");

        javafx.scene.control.Button clear = button(pane, "Clear area…");
        Platform.runLater(clear::fire);
        waitFor(() -> fx(() -> confirmation() != null));
        chromium.pageOrigin = "https://somewhere-else.example";   // the tab moved on, and is read again behind the question
        fx(() -> { status.setText(""); return null; });
        fx(pane::refresh).get(10, TimeUnit.SECONDS);
        waitFor(() -> fx(status::getText).contains("cookie(s)"));
        fx(() -> { ((javafx.scene.control.Button) confirmation().lookupButton(javafx.scene.control.ButtonType.OK)).fire(); return null; });
        waitFor(() -> fx(status::getText).startsWith("Not cleared"));
        assertEquals("secret-token-value", chromium.localStorage.get("token"));

        CompletableFuture<Void> late = fx(() -> {
            var reading = pane.refresh();
            pane.tabs.setValue(null);     // another tab is chosen before the answer is there
            return reading;
        });
        late.get(10, TimeUnit.SECONDS);
        fx(() -> null);
        assertEquals(0, fx(() -> pane.storage.getItems().size()), "the state of the tab chosen before is not shown");
        assertEquals("", fx(value::getText));
    }

    private static javafx.scene.control.DialogPane confirmation() {
        for (javafx.stage.Window w : javafx.stage.Window.getWindows()) {
            if (w.isShowing() && w.getScene() != null && w.getScene().getRoot() instanceof javafx.scene.control.DialogPane d) {
                return d;
            }
        }
        return null;
    }

    @Test
    void evidencePaneEnforcesScopeCapturesReplaysAndCleansUp(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        com.harpoon.core.Scope scope = new com.harpoon.core.Scope();
        List<com.harpoon.core.Issue> issues = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (com.harpoon.core.HistoryStore history = new com.harpoon.core.HistoryStore(dir.resolve("history.db"))) {
            BrowserTab scopedTab = fx(() -> new BrowserTab(dir, scope, history, (i, e) -> issues.add(i)));
            try {
                TextField scopedHost = field(scopedTab, "host"), scopedPort = field(scopedTab, "port");
                TableView<CdpTargets.Target> scopedTargets = field(scopedTab, "targetTable");
                fx(() -> {
                    scopedHost.setText("127.0.0.1");
                    scopedPort.setText(Integer.toString(chromium.port()));
                    return null;
                });
                scopedTab.refreshTargets().get(15, TimeUnit.SECONDS);
                fx(() -> { scopedTargets.getSelectionModel().select(0); return null; });
                scopedTab.attachSelected().get(20, TimeUnit.SECONDS);

                BrowserEvidencePane pane = scopedTab.evidencePane;
                Label evStatus = field(pane, "status");
                TableView<?> evTable = field(pane, "table");
                TextField evOrigin = field(pane, "targetOrigin");
                javafx.scene.control.Button enableBtn = button(pane, "Enable for selected tab");
                javafx.scene.control.Button disableBtn = button(pane, "Disable for selected tab");
                javafx.scene.control.Button replayBtn = button(pane, "Replay selected message");
                javafx.scene.control.Button clearBtn = button(pane, "Clear messages");

                assertTrue(descendants(pane).stream().anyMatch(n -> n instanceof Label l
                        && l.getText().contains("modifying this page's JavaScript")));

                // Out-of-scope origin is refused before installing any document hook.
                fx(() -> { enableBtn.fire(); return null; });
                waitFor(() -> fx(evStatus::getText).contains("Scope"));
                assertTrue(chromium.commands().stream().noneMatch(c -> "Page.addScriptToEvaluateOnNewDocument".equals(c.path("method").asText())));

                // In-scope origin installs both hooks cleanly.
                scope.add("app.example.test");
                fx(() -> { enableBtn.fire(); return null; });
                waitFor(() -> fx(evStatus::getText).startsWith("Enabled for Example"));
                String pmBinding = chromium.commands().stream()
                        .filter(c -> "Runtime.addBinding".equals(c.path("method").asText()))
                        .map(c -> c.path("params").path("name").asText())
                        .filter(n -> n.startsWith("__harpoonMessage_"))
                        .findFirst().orElseThrow();

                // Simulate top-document context creation + captured postMessage event.
                chromium.push("S-T1", "Runtime.executionContextCreated", Map.of("context", Map.of(
                        "id", 101, "origin", "https://app.example.test",
                        "auxData", Map.of("isDefault", true, "frameId", "F-1"))));
                chromium.push("S-T1", "Runtime.bindingCalled", Map.of(
                        "name", pmBinding,
                        "executionContextId", 101,
                        "payload", com.harpoon.core.Json.write(Map.of(
                                "direction", "sent", "origin", "https://app.example.test",
                                "targetOrigin", "*", "payload", com.harpoon.core.Json.write(Map.of("msg", "\"); alert(1); //")),
                                "stack", "at app.js:1", "replayable", true))));
                waitFor(() -> fx(() -> evTable.getItems().size() == 1));

                fx(() -> {
                    evTable.getSelectionModel().select(0);
                    evOrigin.setText("https://app.example.test");
                    replayBtn.fire();
                    return null;
                });
                waitFor(() -> fx(evStatus::getText).startsWith("Message replayed on"), evStatus::getText);
                var call = chromium.awaitCommand("Runtime.callFunctionOn", 3_000);
                assertNotNull(call);
                assertEquals("https://app.example.test", call.path("params").path("arguments").get(2).path("value").asText());

                fx(() -> { clearBtn.fire(); disableBtn.fire(); return null; });
                assertEquals(0, fx(() -> evTable.getItems().size()));
                waitFor(() -> fx(evStatus::getText).startsWith("Disabled for Example"));
            } finally {
                fx(() -> { scopedTab.disconnect(); return null; });
            }
        }
    }

    private static javafx.scene.control.Button button(Parent root, String text) {
        return descendants(root).stream()
                .filter(n -> n instanceof javafx.scene.control.Button b && text.equals(b.getText()))
                .map(javafx.scene.control.Button.class::cast)
                .findFirst().orElseThrow();
    }

    private static void waitFor(Callable<Boolean> condition) throws Exception {
        waitFor(condition, () -> "condition was not reached in time");
    }

    private static void waitFor(Callable<Boolean> condition, Callable<String> detail) throws Exception {
        long deadline = System.currentTimeMillis() + 20_000;
        while (!condition.call() && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertTrue(condition.call(), "condition was not reached in time: " + detail.call());
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(20, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(target);
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(Node n, List<Node> out) {
        out.add(n);
        // SplitPane/ScrollPane/TitledPane içerikleri skin oluşmadan alt düğüm olarak görünmez; ayrıca gezilir.
        if (n instanceof SplitPane sp) {
            sp.getItems().forEach(c -> collect(c, out));
        } else if (n instanceof ScrollPane sc && sc.getContent() != null) {
            collect(sc.getContent(), out);
        } else if (n instanceof TitledPane tp && tp.getContent() != null) {
            collect(tp.getContent(), out);
        }
        if (n instanceof Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collect(c, out);
            }
        }
    }
}
