package com.harpoon.ui;

import javafx.scene.control.ToggleButton;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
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
}
