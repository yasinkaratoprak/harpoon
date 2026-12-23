package com.harpoon.ui;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The JSON tree shows numbers as the body has them and leaves the ones the user did not edit alone. */
@Tag("ui")
class JsonTreePaneNumbersTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void editingOneValueLeavesOtherNumbersAsWritten() throws Exception {
        JsonTreePane pane = fx(JsonTreePane::new);
        List<String> edits = new CopyOnWriteArrayList<>();
        String body = "{\"price\":0.12345678901234567890,\"huge\":1e400,\"rate\":1.50,\"name\":\"%s\"}";
        assertTrue(fx(() -> pane.show(body.formatted("old"), true, edits::add)));
        assertEquals("1e400", fx(() -> pane.table().getColumns().get(1).getCellData(2)));
        fx(() -> {
            pane.commitValue("/name", "new");
            return null;
        });
        assertEquals(List.of(body.formatted("new")), edits);
    }
}
