package com.harpoon.ui;

import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** The destructive action runs only after its backup succeeds; callers already collected confirmation. */
final class BackupActions {
    private BackupActions() { }
    static void run(Node anchor, Supplier<CompletableFuture<Path>> backup, Runnable action) {
        Node root = anchor.getScene() == null ? anchor : anchor.getScene().getRoot();
        root.setDisable(true);
        try {
            backup.get().whenComplete((file, error) -> Platform.runLater(() -> {
                root.setDisable(false);
                if (error == null) action.run();
                else Ui.showAlert(Alert.AlertType.ERROR, "Backup failed. The destructive operation was cancelled.");
            }));
        } catch (Exception ex) { root.setDisable(false); Ui.showAlert(Alert.AlertType.ERROR, "Backup failed. The destructive operation was cancelled."); }
    }
}
