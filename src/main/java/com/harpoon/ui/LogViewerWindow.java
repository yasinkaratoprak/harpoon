package com.harpoon.ui;

import com.harpoon.core.DiagnosticsLogger;
import javafx.scene.Scene;
import javafx.stage.Stage;

import java.nio.file.Path;

/**
 * Teşhis loglarını gösteren ayrı pencere (Help -> "View logs").
 */
public final class LogViewerWindow {

    private LogViewerWindow() {
    }

    public static Stage show(Stage owner) {
        return show(owner, DiagnosticsLogger.getActiveLogFile());
    }

    public static Stage show(Stage owner, Path logFile) {
        Stage stage = new Stage();
        stage.setTitle("Harpoon — Diagnostics Log");
        Ui.applyAppIcon(stage);
        if (owner != null) {
            stage.initOwner(owner);
        }
        stage.setMinWidth(600);
        stage.setMinHeight(400);

        LogViewerPane pane = new LogViewerPane(logFile);
        Scene scene = new Scene(pane, 850, 600);
        Theme.load().applyTo(scene);
        stage.setScene(scene);
        stage.show();
        return stage;
    }
}

