package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Finding;
import com.harpoon.core.Issue;
import com.harpoon.core.Severity;
import javafx.scene.control.TableColumn.SortType;
import javafx.scene.control.TableView;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static com.harpoon.ui.UiTestSupport.entry;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static com.harpoon.ui.UiTestSupport.sortBy;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** A click on a column header has to order the rows by what the column means, not by its characters. */
@Tag("ui")
class TableSortingTest {

    @TempDir
    static Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void historySortsNumbersByValueWithMissingOnesFirst() throws Exception {
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            fx(() -> {
                HistoryTab tab = new HistoryTab(engine, e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { },
                        e -> { }, e -> { }, e -> { }, () -> { });
                tab.add(entry(9, 200));
                tab.add(entry(10, 1000));
                tab.add(entry(100, 30));
                Entry noResponse = new Entry(11, 1, false, "example.test", 80, "GET", "/", 0,
                        entry(11, 0).request(), null, 5);
                tab.add(noResponse);
                TableView<Entry> table = field(tab, "table");
                sortBy(table, "Size", SortType.ASCENDING);
                assertEquals(List.of(11L, 100L, 9L, 10L), table.getItems().stream().map(Entry::id).toList());
                sortBy(table, "#", SortType.DESCENDING);
                assertEquals(List.of(100L, 11L, 10L, 9L), table.getItems().stream().map(Entry::id).toList());
                sortBy(table, "ms", SortType.ASCENDING);
                assertEquals(List.of(11L, 9L, 10L, 100L), table.getItems().stream().map(Entry::id).toList());
                return null;
            });
        }
    }

    @Test
    void issuesSortBySeverityRankAndKeepTheOrderForNewFindings() throws Exception {
        fx(() -> {
            IssuesTab tab = new IssuesTab();
            tab.add(List.of(issue(Severity.LOW), issue(Severity.HIGH), issue(Severity.INFO)));
            TableView<Finding> table = field(tab, "table");
            sortBy(table, "Severity", SortType.DESCENDING);
            assertEquals(List.of(Severity.HIGH, Severity.LOW, Severity.INFO), severities(table));
            tab.add(List.of(issue(Severity.MEDIUM)));
            assertEquals(List.of(Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO), severities(table));
            return null;
        });
    }

    private static Issue issue(Severity severity) {
        return new Issue(severity, "finding " + severity, "text", "example.test", "/");
    }

    private static List<Severity> severities(TableView<Finding> table) {
        return table.getItems().stream().map(Finding::severity).toList();
    }
}
