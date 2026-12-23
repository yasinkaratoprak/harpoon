package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Scope;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static com.harpoon.ui.UiTestSupport.entry;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Site Map while traffic arrives and while a stored history is loaded, newest batch first. */
@Tag("ui")
class SiteMapUpdatesTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void aCollapsedHostStaysCollapsedWhenTrafficArrives() throws Exception {
        fx(() -> {
            SiteMapTab tab = newTab();
            TreeView<String> tree = field(tab, "tree");
            tab.add(entry(1, 1));
            TreeItem<String> host = tree.getRoot().getChildren().get(0);
            assertTrue(host.isExpanded(), "a new host shows its paths");
            host.setExpanded(false);
            tab.add(entry(2, 1));
            assertFalse(host.isExpanded());
            return null;
        });
    }

    @Test
    void anOlderStoredExchangeDoesNotReplaceTheLatestOne() throws Exception {
        fx(() -> {
            SiteMapTab tab = newTab();
            TreeView<String> tree = field(tab, "tree");
            BodyPane response = field(tab, "response");
            tab.add(exchange(300, "latest"));
            tab.add(exchange(20, "oldest"));
            tree.getSelectionModel().select(tree.getRoot().getChildren().get(0).getChildren().get(0));
            assertTrue(response.rawText().endsWith("latest"), response.rawText());
            tab.add(exchange(301, "newer"));
            assertTrue(response.rawText().endsWith("newer"), response.rawText());
            return null;
        });
    }

    private static SiteMapTab newTab() {
        return new SiteMapTab(e -> { }, e -> { }, e -> { }, e -> { }, new Scope(), () -> { });
    }

    private static Entry exchange(long id, String body) {
        return new Entry(id, id, false, "example.test", 80, "GET", "/page", 200,
                "GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                ("HTTP/1.1 200 OK\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1), 1);
    }
}
