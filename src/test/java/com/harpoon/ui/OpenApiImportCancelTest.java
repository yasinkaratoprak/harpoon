package com.harpoon.ui;

import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** Cancel in "Import OpenAPI…" is no document: the callers read one from any result they get. */
@Tag("ui")
class OpenApiImportCancelTest {

    @TempDir
    Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void cancelGivesNoResult() throws Exception {
        assertFalse(answer("", ButtonType.CANCEL).isPresent(), "the Cancel button is not an imported document");
    }

    @Test
    void importStillGivesTheDocument() throws Exception {
        Path file = Files.writeString(tmp.resolve("api.json"), """
                {"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"http://a.test"}],
                 "paths":{"/p":{"get":{"responses":{"200":{"description":"ok"}}}}}}""");
        assertInstanceOf(OpenApiImportDialog.Imported.class, answer(file.toString(), ButtonType.OK).orElseThrow());
    }

    /** Types {@code location}, presses {@code button} and returns what the callers of the dialog get. */
    private Optional<?> answer(String location, ButtonType button) throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            OpenApiImportDialog dialog = fx(() -> new OpenApiImportDialog(engine));
            CompletableFuture<Optional<?>> answer = new CompletableFuture<>();
            Platform.runLater(() -> answer.complete(dialog.showAndWait()));
            await("the dialog", dialog::isShowing);
            fx(() -> {
                ((VBox) dialog.getDialogPane().getContent()).getChildren().stream().filter(TextField.class::isInstance)
                        .map(TextField.class::cast).findFirst().orElseThrow().setText(location);
                ((Button) dialog.getDialogPane().lookupButton(button)).fire();
                return null;
            });
            return answer.get(20, TimeUnit.SECONDS);
        } finally {
            engine.close();
        }
    }
}
