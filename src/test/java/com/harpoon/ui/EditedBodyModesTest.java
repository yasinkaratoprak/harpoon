package com.harpoon.ui;

import javafx.scene.control.ToggleButton;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("ui")
class EditedBodyModesTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    /** A new Requester tab starts without a body, so the JSON editor has to appear for a body that is typed in. */
    @Test
    void theJsonButtonFollowsTheTypedBody() throws Exception {
        BodyPane pane = fx(() -> {
            BodyPane p = new BodyPane(true);
            p.showHeadAndBody("GET / HTTP/1.1\nHost: example.test\n\n", StandardCharsets.UTF_8);
            return p;
        });
        ToggleButton json = field(pane, "jsonButton");
        assertTrue(fx(json::isDisable));
        fx(() -> {
            pane.area().appendText("{\"id\": 1}");
            return null;
        });
        await("JSON to be offered", () -> !json.isDisable());
        fx(() -> {
            pane.area().appendText(",");
            return null;
        });
        await("JSON to be withdrawn", json::isDisable);
    }

    /** The text control drops every CR: typing one letter must not turn a multipart body into LF-only lines. */
    @Test
    void anEditKeepsTheLineBreaksOfTheBody() throws Exception {
        String message = "POST / HTTP/1.1\nHost: example.test\n\n--X\r\n\r\nold\r\n--X--\r\n";
        assertEquals(message.replace("old", "newer"), fx(() -> {
            BodyPane p = new BodyPane(true);
            p.showHeadAndBody(message, StandardCharsets.UTF_8);
            int at = p.area().getText().indexOf("old");
            p.area().replaceText(at, at + 3, "new");
            p.area().insertText(at + 3, "er");
            return p.rawText();
        }));
    }

    /** Text without a message head has the same modes: only Raw takes edits, in the others they would be lost. */
    @Test
    void plainTextIsEditedInRawModeOnly() throws Exception {
        fx(() -> {
            BodyPane p = new BodyPane(true);
            p.showPlain("{\"id\": 1}");
            assertTrue(p.area().isEditable());
            ToggleButton json = field(p, "jsonButton");
            for (var toggle : json.getToggleGroup().getToggles()) {
                ToggleButton b = (ToggleButton) toggle;
                if (b.isDisabled() || !b.isVisible()) continue;
                b.setSelected(true);
                assertEquals("Raw".equals(b.getText()), p.area().isEditable(), b.getText());
            }
            return null;
        });
    }
}
