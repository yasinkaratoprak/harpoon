package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.EnvironmentStore;
import com.harpoon.core.TagStore;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.stage.Stage;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A store that could not be read does not save: the window has to say so, not only the log. */
@Tag("ui")
class NotSavedNoticeTest {

    private static final String NOTICE = "not being saved";

    @TempDir
    Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void collectionsAndTagsSayThatChangesAreNotSaved() throws Exception {
        Path project = Files.createDirectories(tmp.resolve("project"));
        foreignTable(project.resolve("requester.db"), "collections");
        foreignTable(project.resolve("tags.db"), "tags");
        try (Engine engine = new Engine(tmp.resolve("global"), project, e -> { })) {
            assertNotice(fx(() -> new CollectionsTab(engine, e -> { })));
            TagFilterBar bar = fx(() -> new TagFilterBar(engine.tags));
            await("the notice next to the tag filter", () -> shows(bar));
        }
    }

    @Test
    void environmentsSayThatChangesAreNotSaved() throws Exception {
        EnvironmentStore store = EnvironmentStore.open(tmp);
        store.put(new EnvironmentStore.Environment("dev", List.of(new EnvironmentStore.Variable("k", "v", false))));
        store.flush();
        Path file = tmp.resolve(EnvironmentStore.JSON_FILE);
        Assumptions.assumeTrue(file.toFile().setReadable(false) && !Files.isReadable(file),
                "needs a file system and a user for which a file can be made unreadable");
        try {
            EnvironmentStore blocked = EnvironmentStore.open(tmp);
            assertNotice(fx(() -> new EnvironmentsTab(blocked)));
        } finally {
            file.toFile().setReadable(true);
        }
    }

    @Test
    void nothingIsShownWhileTheStoresAreFine() throws Exception {
        assertFalse(fx(() -> shows(new TagFilterBar(TagStore.inMemory()))));
        EnvironmentsTab tab = fx(() -> new EnvironmentsTab(EnvironmentStore.inMemory()));
        Stage window = fx(() -> UiTestSupport.show(tab));
        try {
            assertFalse(fx(() -> shows(tab.getContent())));
        } finally {
            fx(() -> {
                window.hide();
                return null;
            });
        }
    }

    private static void assertNotice(Tab tab) throws Exception {
        Stage window = fx(() -> UiTestSupport.show(tab));       // a SplitPane has its items as children only once shown
        try {
            await("the notice in " + tab.getText(), () -> shows(tab.getContent()));
        } finally {
            fx(() -> {
                window.hide();
                return null;
            });
        }
    }

    /** A healthy SQLite file with a table of that name but other columns: an error, but not a damaged file. */
    private static void foreignTable(Path file, String table) throws Exception {
        try (Connection db = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = db.createStatement()) {
            s.execute("CREATE TABLE " + table + "(something TEXT)");
        }
        assertTrue(Files.isRegularFile(file));
    }

    private static boolean shows(Node node) {
        if (!node.isVisible()) {
            return false;
        }
        if (node instanceof Label l && l.getText() != null && l.getText().contains(NOTICE)) {
            return true;
        }
        return node instanceof Parent p && p.getChildrenUnmodifiable().stream().anyMatch(NotSavedNoticeTest::shows);
    }
}
