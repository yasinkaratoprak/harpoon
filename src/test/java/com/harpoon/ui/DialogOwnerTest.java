package com.harpoon.ui;

import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.DialogPane;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.entry;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A modal dialog belongs to the window it blocks: without an owner it can open behind it. */
@Tag("ui")
class DialogOwnerTest {

    @TempDir
    Path tmp;

    private Stage window;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @AfterEach
    void hideWindows() throws Exception {
        fx(() -> {
            Stage dialog = openDialog();
            if (dialog != null) {
                dialog.hide();
            }
            window.hide();
            return null;
        });
    }

    @Test
    void messagesAndPromptsAreOwnedByTheWindowAndUseItsTheme() throws Exception {
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            FuzzerTab tab = fx(() -> new FuzzerTab(engine, "1", entry(1, 1), s -> { }, e -> { }));
            window = fx(() -> UiTestSupport.show(tab));
            fx(() -> {
                window.requestFocus();
                return null;
            });
            assertOwned(() -> Ui.showAlert(Alert.AlertType.WARNING, "Something to read"));
            Button save = field(tab, "saveAttack");
            assertOwned(save::fire);
        }
    }

    /** {@code opens} blocks in showAndWait until the dialog is closed here. */
    private void assertOwned(Runnable opens) throws Exception {
        Platform.runLater(opens);
        await("the dialog", () -> openDialog() != null);
        fx(() -> {
            Stage dialog = openDialog();
            Window owner = dialog.getOwner();
            boolean themed = !dialog.getScene().getRoot().getStylesheets().isEmpty();
            dialog.hide();
            assertSame(window, owner);
            assertTrue(themed, "the dialog uses the application theme");
            return null;
        });
        await("the dialog to close", () -> openDialog() == null);
    }

    private Stage openDialog() {
        for (Window w : List.copyOf(Window.getWindows())) {
            if (w instanceof Stage s && s != window && s.getScene() != null && s.getScene().getRoot() instanceof DialogPane) {
                return s;
            }
        }
        return null;
    }
}
