package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.CookieJar;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.EnvironmentStore;
import com.harpoon.core.scan.ScanJob;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeTableView;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a tab shows and keeps while traffic, scans and other tabs go on around it. */
@Tag("ui")
class TabStateTest {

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

    // ---- Cookie jar ----

    @Test
    void aCookieOfOtherTrafficLeavesTheFormSelectionAndTreeAlone() throws Exception {
        CookieJar jar = CookieJar.inMemory();
        jar.put(cookie("sid", "1", "a.test"));
        jar.put(cookie("other", "1", "b.test"));
        CookieJarTab tab = fx(() -> new CookieJarTab(jar));
        TreeTableView<CookieJar.Cookie> tree = field(tab, "tree");
        TextField value = field(tab, "value");
        fx(() -> {
            tree.getRoot().getChildren().get(1).setExpanded(false);
            tree.getSelectionModel().select(tree.getRoot().getChildren().get(0).getChildren().getFirst());
            assertEquals("1", value.getText());
            value.setText("typing");
            return null;
        });
        jar.put(cookie("new", "1", "c.test"));
        await("the new cookie", () -> tree.getRoot().getChildren().size() == 3);
        fx(() -> {
            assertEquals("typing", value.getText());
            assertEquals("sid", tree.getSelectionModel().getSelectedItem().getValue().name());
            assertEquals(List.of(true, false, true), tree.getRoot().getChildren().stream().map(TreeItem::isExpanded).toList());
            return null;
        });
    }

    @Test
    void anUntouchedFormFollowsTheCookieItShows() throws Exception {
        CookieJar jar = CookieJar.inMemory();
        jar.put(cookie("sid", "old", "a.test"));
        CookieJarTab tab = fx(() -> new CookieJarTab(jar));
        TreeTableView<CookieJar.Cookie> tree = field(tab, "tree");
        fx(() -> {
            tree.getSelectionModel().select(tree.getRoot().getChildren().getFirst().getChildren().getFirst());
            return null;
        });
        jar.put(cookie("sid", "fresh", "a.test"));
        await("the new value in the form", () -> "fresh".equals(((TextField) field(tab, "value")).getText()));
    }

    private static CookieJar.Cookie cookie(String name, String value, String domain) {
        return new CookieJar.Cookie(name, value, domain, true, "/", Long.MAX_VALUE, false, false, false,
                CookieJar.SameSite.DEFAULT, 1);
    }

    // ---- WebSocket ----

    @Test
    void forwardAllSendsTheEditedFrame() throws Exception {
        assertFrameEditIsForwarded("Forward all");
    }

    @Test
    void turningFrameInterceptOffSendsTheEditedFrame() throws Exception {
        assertFrameEditIsForwarded("Frame intercept on");
    }

    private void assertFrameEditIsForwarded(String control) throws Exception {
        WebSocketTab tab = fx(() -> new WebSocketTab(engine));
        TextArea editor = field(tab, "interceptEditor");
        fx(() -> {
            ((ToggleButton) field(tab, "interceptToggle")).fire();
            return null;
        });
        var first = engine.wsIntercept.submit(1, "C2S", "TEXT", "first".getBytes(StandardCharsets.UTF_8));
        var second = engine.wsIntercept.submit(1, "C2S", "TEXT", "second".getBytes(StandardCharsets.UTF_8));
        await("both frames", () -> tab.getText().equals("WebSocket (2)"));
        fx(() -> {
            assertEquals("first", editor.getText());
            editor.setText("edited");
            ((javafx.scene.control.ButtonBase) find(tab.getContent(),
                    n -> n instanceof javafx.scene.control.ButtonBase b && control.equals(b.getText()))).fire();
            return null;
        });
        assertEquals("edited", new String(first.get(10, TimeUnit.SECONDS), StandardCharsets.UTF_8));
        assertEquals("second", new String(second.get(10, TimeUnit.SECONDS), StandardCharsets.UTF_8));
    }

    @Test
    void aFrameTooLongToShowCannotBeEdited() throws Exception {
        WebSocketTab tab = fx(() -> new WebSocketTab(engine));
        TextArea editor = field(tab, "interceptEditor");
        fx(() -> {
            ((ToggleButton) field(tab, "interceptToggle")).fire();
            return null;
        });
        engine.wsIntercept.submit(1, "C2S", "TEXT", "x".repeat(500_000).getBytes(StandardCharsets.UTF_8));
        engine.wsIntercept.submit(1, "C2S", "TEXT", "short".getBytes(StandardCharsets.UTF_8));
        await("both frames", () -> tab.getText().equals("WebSocket (2)"));
        assertFalse(fx(editor::isEditable), "an edit would forward the cut text");
        fx(() -> {
            ((Button) field(tab, "forward")).fire();
            return null;
        });
        assertTrue(fx(editor::isEditable));
    }

    // ---- Scans ----

    @Test
    void aScanQueuedFromAnotherGroupShowsTheScansTab() throws Exception {
        engine.scope.add("127.0.0.1");
        ScansTab scans = fx(() -> new ScansTab(engine.scans));
        Tab traffic = fx(() -> MainApp.groupTab("Traffic", "#58a6ff", new Tab("History")));
        TabPane groups = fx(() -> new TabPane(traffic, MainApp.groupTab("Analysis", "#d6a622", new Tab("Issues"), scans)));
        // Nothing listens on port 1: the scan ends with an error, which is of no interest here.
        Entry entry = new Entry(0, 0, false, "127.0.0.1", 1, "GET", "/", 200,
                "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), null, 0);
        CompletableFuture<Void> asked = new CompletableFuture<>();
        Platform.runLater(() -> {
            scans.promptAndScan(List.of(entry));
            asked.complete(null);
        });
        await("the scan to be queued", () -> {
            for (Window w : List.copyOf(Window.getWindows())) {
                if (w.isShowing() && w.getScene().getRoot() instanceof DialogPane dialog) {
                    ((Button) dialog.lookupButton(ButtonType.OK)).fire();
                }
            }
            return asked.isDone() && !((TableView<?>) field(scans, "table")).getItems().isEmpty();
        });
        await("the Scans tab", () -> scans.isSelected() && groups.getSelectionModel().getSelectedItem() != traffic);
        for (ScanJob job : engine.scans.jobs()) {
            engine.scans.cancel(job.id());
        }
    }

    // ---- light theme ----

    @Test
    void theWarningAboutAnUnknownVariableUsesTheColourOfTheTheme() throws Exception {
        EnvironmentStore store = EnvironmentStore.inMemory();
        EnvironmentPicker picker = fx(() -> new EnvironmentPicker(store));
        Label indicator = field(picker, "indicator");
        fx(() -> {
            picker.show(new EnvironmentStore.Applied(new byte[0], "", List.of(), List.of("token")));
            assertTrue(indicator.getStyleClass().contains("status-warn"));
            assertEquals("", indicator.getStyle());
            picker.show(null);
            assertFalse(indicator.getStyleClass().contains("status-warn"));
            return null;
        });
    }

    // ---- empty tables and trees ----

    @Test
    void anEmptyTreeSaysWhatToDo() throws Exception {
        CollectionsTab tab = fx(() -> new CollectionsTab(engine, e -> { }));
        Stage stage = fx(() -> UiTestSupport.show(tab));
        try {
            Predicate<Node> hint = n -> n instanceof Label l && l.getText() != null && l.getText().startsWith("No collections yet.");
            Node label = fx(() -> find(tab.getContent(), hint));
            assertNotNull(label, "the empty tree has a text");
            await("the text to show", label::isVisible);
            fx(() -> {
                engine.requesterCollections.addCollection("one");
                return null;
            });
            await("the text to go", () -> !label.isVisible());
        } finally {
            fx(() -> {
                stage.hide();
                return null;
            });
        }
    }

    @Test
    void anEmptyTableTellsAFilterFromNoTraffic() throws Exception {
        LoggerTab tab = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("a.txt")), e -> { }, e -> { }));
        TableView<Entry> table = field(tab, "table");
        String empty = fx(() -> ((Label) table.getPlaceholder()).getText());
        assertTrue(empty.startsWith("No traffic logged yet."), empty);
        fx(() -> {
            tab.addAll(List.of(UiTestSupport.entry(1, 10)));
            return null;
        });
        String filtered = fx(() -> ((Label) table.getPlaceholder()).getText());
        assertTrue(filtered.startsWith("Nothing matches the filter."), filtered);
    }

    // ---- command palette ----

    @Test
    void theCommandPaletteOpensMoreThanOnce() throws Exception {
        CommandPalette palette = fx(() -> new CommandPalette(new CommandRegistry()));
        for (int i = 0; i < 3; i++) {
            assertTrue(fx(() -> {
                palette.show(null);
                boolean open = palette.isShowing();
                palette.close();
                return open;
            }));
        }
    }

    // ---- checklist ----

    @Test
    void aNoteBeingWrittenSurvivesAStatusChangeAndNewLinks() throws Exception {
        ChecklistTab tab = fx(() -> new ChecklistTab(com.harpoon.core.WstgChecklist.loadOrCreate(tmp.resolve("checklist.json")), () -> List.of(7L)));
        TableView<com.harpoon.core.ChecklistItem> table = field(tab, "table");
        TextArea note = field(tab, "noteArea");
        Label linked = field(tab, "linkedIdsLabel");
        Button link = field(tab, "linkHistoryBtn"), clear = field(tab, "clearIdsBtn");
        javafx.scene.control.ComboBox<com.harpoon.core.ChecklistStatus> status = field(tab, "statusCombo");
        fx(() -> {
            table.getSelectionModel().select(0);
            note.setText("not saved yet");
            for (var item : table.getContextMenu() != null ? table.getContextMenu().getItems()
                    : table.getRowFactory().call(table).getContextMenu().getItems()) {
                if (item.getText() != null && item.getText().contains("Done")) item.fire();
            }
            assertEquals(com.harpoon.core.ChecklistStatus.DONE, status.getValue());
            assertEquals("not saved yet", note.getText());
            link.fire();
            assertTrue(linked.getText().contains("7"), linked.getText());
            assertFalse(clear.isDisabled());
            assertEquals("not saved yet", note.getText());
            clear.fire();
            assertTrue(clear.isDisabled());
            assertEquals("not saved yet", note.getText());
            return null;
        });
    }

    @Test
    void theChecklistFilterWorksInTurkish() throws Exception {
        java.util.Locale before = java.util.Locale.getDefault();
        java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
        try {
            ChecklistTab tab = fx(() -> new ChecklistTab(com.harpoon.core.WstgChecklist.loadOrCreate(tmp.resolve("checklist.json"))));
            TableView<com.harpoon.core.ChecklistItem> table = field(tab, "table");
            TextField filter = field(tab, "filterField");
            fx(() -> {
                for (String text : List.of("wstg-info", "WSTG-INFO")) {
                    filter.setText(text);
                    assertFalse(table.getItems().isEmpty(), text);
                }
                return null;
            });
        } finally {
            java.util.Locale.setDefault(before);
        }
    }

    // ---- classification ----

    @Test
    void theSameCategoryCanBeGivenToTwoFindingsInARow() throws Exception {
        java.util.concurrent.atomic.AtomicReference<com.harpoon.core.classify.FindingClassification> saved = new java.util.concurrent.atomic.AtomicReference<>();
        ClassificationEditor editor = fx(() -> new ClassificationEditor(saved::set));
        Button apply = (Button) fx(() -> find(editor, n -> n instanceof Button b && "Apply classification".equals(b.getText())));
        await("the catalogs", () -> !apply.isDisabled());
        javafx.scene.control.ListView<?> list = field(field(editor, "cwe"), "list");
        for (int finding = 0; finding < 2; finding++) {
            fx(() -> {
                editor.show(new com.harpoon.core.classify.FindingClassification(null, null, null));
                list.getSelectionModel().select(0);
                apply.fire();
                return null;
            });
            assertNotNull(saved.get().cwe(), "finding " + finding);
        }
    }

    private static Node find(Node root, Predicate<Node> what) {
        if (what.test(root)) {
            return root;
        }
        List<Node> children = root instanceof javafx.scene.control.SplitPane s ? s.getItems()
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
