package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.InterceptManager;
import com.harpoon.core.MapRules;
import javafx.beans.property.Property;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.prefs.Preferences;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the tools do with the input a tester gives them; no test here sends anything. */
@Tag("ui")
class ToolInputTest {

    @TempDir
    Path tmp;

    private Engine engine;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterEach
    void close() throws Exception {
        engine.close();
    }

    // ---- Fuzzer ----

    @Test
    void theFuzzerRefusesANumberThatIsNoPort() throws Exception {
        FuzzerTab tab = fuzzer("GET /§a§ HTTP/1.1\r\nHost: example.test\r\n\r\n", 70000);
        fx(() -> {
            ((Button) field(tab, "start")).fire();
            assertEquals("Invalid port", ((Label) field(tab, "progress")).getText());
            assertFalse(((Button) field(tab, "start")).isDisabled(), "Start must work again after the port was corrected");
            return null;
        });
    }

    @Test
    void aLongRequestReachesTheFuzzerComplete() throws Exception {
        String body = "x".repeat(450_000) + "END";
        FuzzerTab tab = fuzzer("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + body.length() + "\r\n\r\n" + body, 80);
        String text = fx(() -> ((TextArea) field(tab, "requestArea")).getText());
        assertTrue(text.endsWith("xEND"), () -> "ends with: " + text.substring(text.length() - 60));
    }

    private FuzzerTab fuzzer(String request, int port) throws Exception {
        Entry source = new Entry(0, 0, false, "127.0.0.1", port, "GET", "/", 0, request.getBytes(StandardCharsets.UTF_8), null, 0);
        FuzzerTab tab = fx(() -> new FuzzerTab(engine, "1", source, s -> { }, e -> { }));
        fx(() -> {
            for (Object box : (List<?>) field(tab, "editors")) {
                ((TextArea) field(box, "list")).setText("p1");
            }
            return null;
        });
        return tab;
    }

    // ---- Intercept ----

    @Test
    void forwardAllSendsTheEditedMessages() throws Exception {
        assertEditIsForwarded("Forward all");
    }

    @Test
    void turningInterceptOffSendsTheEditedMessages() throws Exception {
        assertEditIsForwarded("Intercept on");
    }

    private void assertEditIsForwarded(String control) throws Exception {
        InterceptTab tab = fx(() -> new InterceptTab(engine, s -> { }));
        TableView<InterceptManager.Held> queue = field(tab, "queue");
        TextArea editor = field(tab, "editor");
        fx(() -> {
            ((javafx.scene.control.ToggleButton) field(tab, "toggle")).fire();
            return null;
        });
        var first = engine.intercept.submit("example.test", 80, false, request("/first"));
        var second = engine.intercept.submit("example.test", 80, false, request("/second"));
        await("both requests", () -> queue.getItems().size() == 2);
        fx(() -> {
            queue.getSelectionModel().select(0);
            editor.setText(editor.getText().replace("/first", "/edited"));
            queue.getSelectionModel().select(1);
            ((javafx.scene.control.ButtonBase) find(tab.getContent(),
                    n -> n instanceof javafx.scene.control.ButtonBase b && control.equals(b.getText()))).fire();
            return null;
        });
        assertEquals(new String(request("/edited"), StandardCharsets.ISO_8859_1),
                new String(first.get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1));
        assertEquals(new String(request("/second"), StandardCharsets.ISO_8859_1),
                new String(second.get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1));
        await("the empty queue", () -> queue.getItems().isEmpty());
    }

    private static byte[] request(String path) {
        return ("GET " + path + " HTTP/1.1\r\nHost: example.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    // ---- Local/Mock ----

    @Test
    void aRuleSwitchedOffAndOnAgainIsOnAndCanBeRemoved() throws Exception {
        MapRulesTab tab = fx(() -> new MapRulesTab(engine.mapRules));
        TableView<MapRules.Rule> table = field(tab, "table");
        fx(() -> {
            ((TextField) field(tab, "name")).setText("mock");
            ((TextField) field(tab, "host")).setText("example.test");
            tab.save();
            table.getSelectionModel().select(0);
            ((TextField) field(tab, "path")).setText("/typed");
            setEnabled(table, false);
            assertFalse(engine.mapRules.rules().getFirst().enabled());
            assertEquals("/typed", ((TextField) field(tab, "path")).getText(), "the form keeps what was typed");
            setEnabled(table, true);
            assertTrue(engine.mapRules.rules().getFirst().enabled(), "the box is ticked, so the rule has to be on");
            table.getSelectionModel().select(0);
            setEnabled(table, false);
            ((Button) find(tab.getContent(), n -> n instanceof Button b && !b.isDisabled() && "Remove".equals(b.getText()))).fire();
            assertEquals(List.of(), engine.mapRules.rules());
            return null;
        });
    }

    /** What a click on the row's Enabled box does. */
    @SuppressWarnings("unchecked")
    private static void setEnabled(TableView<MapRules.Rule> table, boolean on) {
        ((Property<Boolean>) table.getColumns().getFirst().getCellObservableValue(0)).setValue(on);
    }

    // ---- Diff ----

    @Test
    void clearAlsoDiscardsAComparisonThatIsStillRunning() throws Exception {
        DiffTab tab = fx(DiffTab::new);
        fx(() -> {
            tab.compareTexts("a\nb", "a\nc");
            ((Button) find(tab.getContent(), n -> n instanceof Button b && "Clear".equals(b.getText()))).fire();
            return null;
        });
        // The common pool runs a later comparison; when that one is shown, the first has reported too.
        DiffTab later = fx(DiffTab::new);
        fx(() -> {
            later.compareTexts("a", "b");
            return null;
        });
        await("the later comparison", () -> ((Label) field(later, "summary")).getText().contains("added"));
        java.util.concurrent.ForkJoinPool.commonPool().awaitQuiescence(10, TimeUnit.SECONDS);
        fx(() -> null);
        fx(() -> {
            assertEquals("", ((Label) field(tab, "summary")).getText());
            assertTrue(((ListView<?>) field(tab, "unifiedView")).getItems().isEmpty());
            assertFalse(((Button) field(tab, "compare")).isDisabled());
            return null;
        });
    }

    // ---- JWT ----

    @Test
    void decodingShowsTheHeaderAsItIsInTheToken() throws Exception {
        String header = "{\"alg\":\"EdDSA\",\"kid\":\"1\"}";
        JwtTab tab = fx(() -> new JwtTab(s -> { }));
        String shown = fx(() -> {
            ComboBox<String> algorithm = field(tab, "algCombo");
            algorithm.setValue("RS256");
            ((TextField) field(tab, "tokenField")).setText(segment(header) + "." + segment("{}") + ".AAAA");
            ((Button) field(tab, "decodeButton")).fire();
            return ((TextArea) field(tab, "headerArea")).getText();
        });
        assertEquals(header, shown.replaceAll("\\s", ""));
    }

    private static String segment(String json) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    // ---- Settings ----

    /** The Preferences node of the isolated test home. */
    @Test
    void anUpstreamProxyWithAnImpossiblePortIsRefusedAndNotSaved() throws Exception {
        Preferences prefs = Preferences.userRoot().node("com/harpoon");
        String modeBefore = prefs.get("upstreamProxyMode", null);
        String portBefore = prefs.get("upstreamProxyPort", null);
        SettingsTab tab = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        try {
            fx(() -> {
                ComboBox<?> type = (ComboBox<?>) find(tab.getContent(), n -> n instanceof ComboBox<?> c
                        && c.getItems().contains(com.harpoon.core.UpstreamProxyConfig.Mode.SOCKS5));
                type.getSelectionModel().select(1);
                Parent row = type.getParent();
                ((TextField) find(row, n -> n instanceof TextField f && "Host".equals(f.getPromptText()))).setText("127.0.0.1");
                ((TextField) find(row, n -> n instanceof TextField f && "Port".equals(f.getPromptText()))).setText("99999");
                List<Node> section = row.getParent().getChildrenUnmodifiable();
                List<Node> below = section.subList(section.indexOf(row), section.size());
                ((Button) below.stream().map(node -> find(node, n -> n instanceof Button b && "Apply".equals(b.getText())))
                        .filter(Objects::nonNull).findFirst().orElseThrow()).fire();
                return null;
            });
            assertTrue(fx(() -> find(tab.getContent(), n -> n instanceof Label l && l.getText() != null
                    && l.getText().startsWith("Upstream proxy not changed")) != null), "says that nothing was applied");
            assertFalse(engine.upstreamProxy().isEnabled());
            assertEquals(Objects.toString(portBefore), Objects.toString(prefs.get("upstreamProxyPort", null)));
        } finally {
            fx(() -> {
                tab.shutdown();
                return null;
            });
            restore(prefs, "upstreamProxyMode", modeBefore);
            restore(prefs, "upstreamProxyPort", portBefore);
        }
    }

    private static void restore(Preferences prefs, String key, String value) {
        if (value == null) {
            prefs.remove(key);
        } else {
            prefs.put(key, value);
        }
    }

    // ---- search in a message ----

    @Test
    void lettersBeforeAMatchDoNotShiftIt() throws Exception {
        assertEquals("needle", fx(() -> {
            BodyPane pane = new BodyPane(true);
            pane.showHeadAndBody("GET / HTTP/1.1\n\nİİİ needle", StandardCharsets.UTF_8);
            ((TextField) field(pane, "searchField")).setText("needle");
            return pane.area().getSelectedText();
        }));
    }

    @Test
    void nextFindsTheMatchAfterTheTextWasEdited() throws Exception {
        Method step = BodyPane.class.getDeclaredMethod("stepMatch", int.class);
        step.setAccessible(true);
        fx(() -> {
            BodyPane pane = new BodyPane(true);
            pane.showHeadAndBody("GET / HTTP/1.1\n\nneedle 1 needle 2", StandardCharsets.UTF_8);
            ((TextField) field(pane, "searchField")).setText("needle");
            pane.area().insertText(0, "X-Inserted: 1\n");
            step.invoke(pane, 1);
            assertEquals("needle", pane.area().getSelectedText());
            assertEquals("1/2", ((Label) field(pane, "searchStatus")).getText());
            step.invoke(pane, 1);
            assertEquals("needle", pane.area().getSelectedText());
            assertEquals("2/2", ((Label) field(pane, "searchStatus")).getText());
            return null;
        });
    }

    private static Node find(Node root, Predicate<Node> what) {
        if (what.test(root)) {
            return root;
        }
        // Not shown, so a ScrollPane and a SplitPane have no children yet.
        List<Node> children = root instanceof ScrollPane s ? List.of(s.getContent())
                : root instanceof SplitPane s ? s.getItems()
                : root instanceof Parent p ? p.getChildrenUnmodifiable() : List.of();
        for (Node child : children) {
            Node found = find(child, what);
            if (found != null) {
                return found;
            }
        }
        return null;
    }
}
