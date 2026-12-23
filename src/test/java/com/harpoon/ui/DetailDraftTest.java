package com.harpoon.ui;

import com.harpoon.core.Finding;
import com.harpoon.core.FindingStore;
import com.harpoon.core.Issue;
import com.harpoon.core.Notebook;
import com.harpoon.core.Severity;
import javafx.scene.control.ListView;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static com.harpoon.ui.UiTestSupport.entry;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** Findings and notes arrive while the user works on one of them: selection and unsaved text must survive. */
@Tag("ui")
class DetailDraftTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void aNewFindingKeepsEverySelectedFinding() throws Exception {
        fx(() -> {
            IssuesTab tab = new IssuesTab();
            tab.add(List.of(issue("a", "/"), issue("b", "/"), issue("c", "/")));
            TableView<Finding> table = field(tab, "table");
            table.getSelectionModel().clearSelection();
            table.getSelectionModel().selectRange(0, 2);
            Set<String> before = titles(table);
            assertEquals(2, before.size());
            String current = table.getSelectionModel().getSelectedItem().title();
            tab.add(List.of(issue("d", "/")));
            assertEquals(before, titles(table));
            assertEquals(current, table.getSelectionModel().getSelectedItem().title());
            return null;
        });
    }

    @Test
    void aNewPlaceForTheOpenFindingKeepsTheUnsavedDescription() throws Exception {
        fx(() -> {
            FindingStore store = FindingStore.inMemory();
            IssuesTab tab = new IssuesTab(store);
            tab.add(List.of(issue("a", "/one"), issue("b", "/one")));
            TableView<Finding> table = field(tab, "table");
            table.getSelectionModel().clearSelection();
            table.getSelectionModel().select(0);
            long id = table.getSelectionModel().getSelectedItem().id();
            TextArea description = field(tab, "description");
            TextArea remediation = field(tab, "remediation");
            description.setText("half-written");
            store.addNote(id, "from elsewhere");
            tab.refresh();
            assertEquals(1, table.getSelectionModel().getSelectedItem().notes().size());
            assertEquals("half-written", description.getText());
            // text the user has not touched still follows the store
            store.setText(id, "stored", "stored fix");
            tab.refresh();
            assertEquals("half-written", description.getText());
            assertEquals("stored fix", remediation.getText());
            // and another finding never shows the draft
            table.getSelectionModel().clearSelection();
            table.getSelectionModel().select(1);
            assertEquals("text", description.getText());
            return null;
        });
    }

    @Test
    void savingAnotherRequestToTheNotebookKeepsTheUnsavedNote() throws Exception {
        Notebook notebook = new Notebook();
        fx(() -> {
            notebook.add("first", "", entry(1, 1));
            NotebookTab tab = new NotebookTab(notebook, e -> { });
            ListView<Notebook.Saved> list = field(tab, "list");
            TextField title = field(tab, "title");
            TextArea note = field(tab, "note");
            list.getSelectionModel().select(0);
            title.setText("Login bypass");
            note.setText("try the second factor");
            notebook.add("second", "other", entry(2, 1));
            tab.refresh();
            assertEquals(2, list.getItems().size());
            assertEquals("Login bypass", title.getText());
            assertEquals("try the second factor", note.getText());
            list.getSelectionModel().select(1);
            assertEquals("other", note.getText());
            return null;
        });
    }

    private static Issue issue(String title, String path) {
        return new Issue(Severity.LOW, title, "text", "example.test", path);
    }

    private static Set<String> titles(TableView<Finding> table) {
        return table.getSelectionModel().getSelectedItems().stream().map(Finding::title).collect(Collectors.toSet());
    }
}
