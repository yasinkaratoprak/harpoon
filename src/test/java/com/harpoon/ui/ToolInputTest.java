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

    /** What a click on the row's Enabled box does. */
    @SuppressWarnings("unchecked")
    private static void setEnabled(TableView<MapRules.Rule> table, boolean on) {
        ((Property<Boolean>) table.getColumns().getFirst().getCellObservableValue(0)).setValue(on);
    }

    // ---- Diff ----

    // ---- JWT ----

    private static String segment(String json) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    // ---- Settings ----

    private static void restore(Preferences prefs, String key, String value) {
        if (value == null) {
            prefs.remove(key);
        } else {
            prefs.put(key, value);
        }
    }

    // ---- search in a message ----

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
