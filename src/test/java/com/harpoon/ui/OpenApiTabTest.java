package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.interop.OpenApiImporter;
import javafx.beans.property.StringProperty;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.Pane;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the user typed in the OpenAPI tab stays, or the tab says why it cannot be used. */
@Tag("ui")
class OpenApiTabTest {

    private static final String DOCUMENT = """
            {"openapi":"3.0.3","servers":[{"url":"https://prod.test"},{"url":"https://staging.test"}],"paths":{
              "/orders":{"get":{"servers":[{"url":"https://orders.test"},{"url":"https://staging.test"}],
                "parameters":[{"name":"page","in":"query","schema":{"type":"string"},"example":"1"}]}},
              "/users":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"},"example":"a"}]}}}}""";

    private final List<Entry> opened = new CopyOnWriteArrayList<>();
    private OpenApiTab tab;
    private Stage stage;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        tab = fx(() -> new OpenApiTab(null, opened::add, opened::add, opened::add));
        stage = fx(() -> {
            tab.load(OpenApiImporter.parse(DOCUMENT.getBytes(StandardCharsets.UTF_8)), null);
            return UiTestSupport.show(tab);
        });
    }

    @AfterEach
    void close() throws Exception {
        fx(() -> {
            stage.hide();
            return null;
        });
    }

    // ---- server ----

    @Test
    void anUntouchedServerFollowsTheSelectedOperation() throws Exception {
        select("/users", "q");
        assertEquals("https://prod.test", server());
        select("/orders", "page");
        assertEquals("https://orders.test", server());
    }

    @Test
    void aTypedServerStaysWhenAnotherOperationIsSelected() throws Exception {
        select("/users", "q");
        type(serverField(), "https://typed.test/api");
        select("/orders", "page");
        assertEquals("https://typed.test/api", server());
        type(serverField(), " ");
        select("/users", "q");
        assertEquals("https://prod.test", server());
    }

    @Test
    void aServerPickedFromTheListStaysWhenAnotherOperationIsSelected() throws Exception {
        select("/users", "q");
        ComboBox<String> box = field(tab, "server");
        fx(() -> {
            box.getSelectionModel().select("https://staging.test");
            return null;
        });
        assertEquals("https://staging.test", server());
        select("/orders", "page");
        assertEquals("https://staging.test", server());
    }

    // ---- preview ----

    @Test
    void editsOfAnOutdatedPreviewAreNotReplacedByAFreshRequest() throws Exception {
        select("/users", "q");
        build("q=a");
        type(previewArea(), previewText().replace("GET /users", "GET /edited"));
        setParameter("changed");
        press("Open selected in Requester");
        await("the reason", () -> status().contains("The preview is outdated; build the request again"));
        assertEquals(List.of(), opened);
        assertTrue(previewText().startsWith("GET /edited"), previewText());

        build("q=changed");
        press("Open selected in Requester");
        await("the opened request", () -> opened.size() == 1);
        assertEquals("/users?q=changed", opened.getFirst().path());
    }

    @Test
    void aPreviewThatWasNotEditedDoesNotHoldBackAFreshRequest() throws Exception {
        select("/users", "q");
        build("q=a");
        setParameter("changed");
        press("Open selected in Requester");
        await("the opened request", () -> opened.size() == 1);
        assertEquals("/users?q=changed", opened.getFirst().path());
    }

    // ---- search ----

    @Test
    void searchingKeepsTheCurrentOperationAndItsEdits() throws Exception {
        select("/users", "q");
        setParameter("mine");
        build("q=mine");
        type(previewArea(), previewText().replace("GET /users", "GET /edited"));

        search("users");
        assertEquals("/users", selected());
        assertEdits();
        search("orders");
        assertNull(selected());
        assertEdits();
        search("");
        assertEquals("/users", selected());
        assertEdits();

        press("Open selected in Requester");
        await("the opened request", () -> opened.size() == 1);
        assertEquals("/edited?q=mine", opened.getFirst().path());
    }

    @Test
    void anotherDocumentReplacesTheCurrentOperation() throws Exception {
        select("/users", "q");
        type(serverField(), "https://typed.test/api");
        search("orders");
        fx(() -> {
            tab.load(OpenApiImporter.parse(DOCUMENT.getBytes(StandardCharsets.UTF_8)), null);
            return null;
        });
        search("");
        assertNull(selected());
        TableView<?> parameters = field(tab, "parameters");
        assertEquals(0, fx(() -> parameters.getItems().size()));
        assertEquals("", server(), "a server typed for the last document");
    }

    private void assertEdits() throws Exception {
        fx(() -> null); // what a selection change would load in the background
        assertEquals("mine", fx(() -> parameter().get()));
        assertTrue(previewText().startsWith("GET /edited"), previewText());
    }

    // ---- helpers ----

    /** Selects the operation in the tree and waits until its parameter {@code name} is shown. */
    private void select(String path, String name) throws Exception {
        TreeView<String> tree = field(tab, "tree");
        fx(() -> {
            TreeItem<String> item = tree.getRoot().getChildren().stream().filter(group -> group.getValue().equals(path))
                    .findFirst().orElseThrow().getChildren().getFirst();
            tree.getSelectionModel().clearAndSelect(tree.getRow(item));
            return null;
        });
        TableView<Object> parameters = field(tab, "parameters");
        await("the parameters of " + path, () -> parameters.getItems().size() == 1
                && parameters.getItems().getFirst().toString().contains("name=" + name + ","));
    }

    private String selected() throws Exception {
        TreeView<String> tree = field(tab, "tree");
        return fx(() -> {
            TreeItem<String> item = tree.getSelectionModel().getSelectedItem();
            return item == null ? null : item.getParent().getValue();
        });
    }

    private void search(String text) throws Exception {
        type(field(tab, "search"), text);
    }

    private StringProperty parameter() throws Exception {
        TableView<Object> parameters = field(tab, "parameters");
        return field(parameters.getItems().getFirst(), "value");
    }

    private void setParameter(String value) throws Exception {
        fx(() -> {
            parameter().set(value);
            return null;
        });
    }

    private void build(String expected) throws Exception {
        press("Build request");
        await("the preview with " + expected, () -> previewText().contains(expected));
    }

    private void press(String label) throws Exception {
        fx(() -> {
            Pane bar = (Pane) ((BorderPane) tab.getContent()).getTop();
            for (Node node : bar.getChildren()) {
                if (node instanceof Button button && label.equals(button.getText())) {
                    button.fire();
                    return null;
                }
            }
            throw new AssertionError("no button: " + label);
        });
    }

    private void type(javafx.scene.control.TextInputControl input, String text) throws Exception {
        assertNotNull(input);
        fx(() -> {
            input.setText(text);
            return null;
        });
    }

    private TextField serverField() throws Exception {
        ComboBox<String> box = field(tab, "server");
        return box.getEditor();
    }

    private String server() throws Exception {
        TextField editor = serverField();
        return fx(editor::getText);
    }

    private TextArea previewArea() throws Exception {
        return field(field(tab, "preview"), "area");
    }

    private String previewText() throws Exception {
        BodyPane preview = field(tab, "preview");
        return preview.rawText();
    }

    private String status() throws Exception {
        return ((Label) field(tab, "status")).getText();
    }
}
