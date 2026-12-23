package com.harpoon.ui;

import com.harpoon.core.CollectionRunner;
import com.harpoon.core.Engine;
import com.harpoon.core.RequesterCollections;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TreeView;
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

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

@Tag("ui")
class CollectionsTabTest {

    @TempDir
    Path tmp;

    private Engine engine;
    private RequesterCollections store;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        store = engine.requesterCollections;
        int first = store.addCollection("first");
        for (String name : List.of("a", "b", "c")) {
            store.addTab(first, request(name));
        }
        store.addTab(store.addCollection("second"), request("d"));
    }

    @AfterEach
    void close() throws Exception {
        engine.close();
    }

    /** Out of scope: nothing is sent, but every row is replaced by its result. */
    @Test
    void theSelectedResultStaysSelectedDuringARun() throws Exception {
        CollectionsTab tab = fx(() -> new CollectionsTab(engine, e -> { }));
        TreeView<CollectionsTab.Ref> tree = field(tab, "tree");
        TableView<String[]> table = field(tab, "resultTable");
        CollectionRunner.Handle run = fx(() -> {
            tree.getSelectionModel().select(tree.getRoot().getChildren().get(0));
            ((Button) field(tab, "run")).fire();
            table.getSelectionModel().select(1);
            return field(tab, "running");
        });
        run.done().join();
        await("the results", () -> table.getItems().stream().noneMatch(r -> r[1].equals("waiting")));
        assertEquals("b", fx(() -> {
            String[] selected = table.getSelectionModel().getSelectedItem();
            return selected == null ? null : selected[0];
        }));
    }

    @Test
    void aCollapsedCollectionStaysCollapsedWhenAnotherOneChanges() throws Exception {
        CollectionsTab tab = fx(() -> new CollectionsTab(engine, e -> { }));
        TreeView<CollectionsTab.Ref> tree = field(tab, "tree");
        fx(() -> {
            tree.getRoot().getChildren().get(0).setExpanded(false);
            return null;
        });
        store.addTab(1, request("e"));
        await("the change", () -> tree.getRoot().getChildren().get(1).getChildren().size() == 2);
        assertFalse(fx(() -> tree.getRoot().getChildren().get(0).isExpanded()));
    }

    @Test
    void cancellingTheNamePromptCreatesNoCollection() throws Exception {
        CollectionsTab tab = fx(() -> new CollectionsTab(engine, e -> { }));
        Stage window = fx(() -> UiTestSupport.show(tab));
        try {
            Button create = fx(() -> button(tab.getContent(), "New collection"));
            Platform.runLater(create::fire);
            await("the prompt", () -> openDialog() != null);
            fx(() -> {
                ((Button) openDialog().lookupButton(ButtonType.CANCEL)).fire();
                return null;
            });
            await("the prompt to close", () -> openDialog() == null);
            assertEquals(List.of("first", "second"),
                    fx(() -> store.collections().stream().map(RequesterCollections.Collection::name).toList()));
        } finally {
            fx(() -> {
                window.hide();
                return null;
            });
        }
    }

    private static RequesterCollections.Tab request(String name) {
        return new RequesterCollections.Tab(name, "out-of-scope.test", 80, false, false,
                ("GET /" + name + " HTTP/1.1\r\nHost: out-of-scope.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1), List.of());
    }

    private static Button button(Node root, String text) {
        if (root instanceof Button b && text.equals(b.getText())) {
            return b;
        }
        if (root instanceof Parent p) {
            for (Node child : p.getChildrenUnmodifiable()) {
                Button found = button(child, text);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private static DialogPane openDialog() {
        for (Window w : List.copyOf(Window.getWindows())) {
            if (w.getScene() != null && w.getScene().getRoot() instanceof DialogPane pane) {
                return pane;
            }
        }
        return null;
    }
}
