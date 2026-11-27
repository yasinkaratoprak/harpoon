package com.harpoon.ui;

import com.harpoon.core.DiagnosticsLogger;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.awt.Desktop;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * Teşhis loglarının kuyruğunu (sondan en fazla 2.000 satır) gösteren, yenileme ve dışa aktarma
 * düğmelerine sahip arayüz paneli. Dosya okumaları JavaFX iş parçacığını bloklamamak için
 * arka planda yürütülür.
 */
public final class LogViewerPane extends BorderPane {

    private final Path logFile;
    private final TextArea logArea;
    private final Label statusLabel;
    private final Button refreshBtn;
    private final Button copyPathBtn;
    private final Button openFolderBtn;

    public LogViewerPane() {
        this(DiagnosticsLogger.getActiveLogFile());
    }

    public LogViewerPane(Path logFile) {
        this.logFile = logFile != null ? logFile : DiagnosticsLogger.getActiveLogFile();

        this.refreshBtn = new Button("Refresh");
        this.copyPathBtn = new Button("Copy path");
        this.openFolderBtn = new Button("Open folder");
        this.statusLabel = new Label("Ready");
        this.statusLabel.getStyleClass().add("hint");

        refreshBtn.setOnAction(e -> refresh());
        copyPathBtn.setOnAction(e -> copyPath());
        openFolderBtn.setOnAction(e -> openFolder());

        FlowPane toolbar = new FlowPane(8, 8, refreshBtn, copyPathBtn, openFolderBtn, statusLabel);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(8));
        toolbar.getStyleClass().add("toolbar");

        this.logArea = new TextArea();
        this.logArea.setEditable(false);
        this.logArea.setWrapText(false);
        this.logArea.setStyle("-fx-font-family: monospace;");
        VBox.setVgrow(logArea, Priority.ALWAYS);

        Label bottomHint = Ui.hint("Showing up to the last 2,000 lines of diagnostics log. Secrets (tokens, cookies, auth) are automatically redacted.");
        HBox bottomBar = new HBox(bottomHint);
        bottomBar.setPadding(new Insets(4, 8, 4, 8));

        VBox content = new VBox(4, toolbar, logArea, bottomBar);
        VBox.setVgrow(content, Priority.ALWAYS);
        setCenter(content);

        refresh();
    }

    public void refresh() {
        statusLabel.setText("Reading log...");
        refreshBtn.setDisable(true);

        CompletableFuture.supplyAsync(() -> {
            try {
                if (!Files.exists(logFile)) {
                    return List.of("(Log file has not been created yet or is empty: " + logFile.toAbsolutePath() + ")");
                }
                List<String> lines = DiagnosticsLogger.readTail(logFile, DiagnosticsLogger.MAX_TAIL_LINES);
                if (lines.isEmpty()) {
                    return List.of("(Log file is empty: " + logFile.toAbsolutePath() + ")");
                }
                return lines;
            } catch (IOException e) {
                return List.of("Failed to read log file: " + e.getMessage());
            }
        }).thenAccept(lines -> Platform.runLater(() -> {
            logArea.setText(String.join("\n", lines));
            logArea.positionCaret(logArea.getLength()); // Sondan takip et
            statusLabel.setText(logFile.getFileName() + " (" + lines.size() + " lines)");
            refreshBtn.setDisable(false);
        })).exceptionally(err -> {
            Platform.runLater(() -> {
                statusLabel.setText("Error: " + err.getMessage());
                refreshBtn.setDisable(false);
            });
            return null;
        });
    }

    public void copyPath() {
        ClipboardContent content = new ClipboardContent();
        content.putString(logFile.toAbsolutePath().toString());
        Clipboard.getSystemClipboard().setContent(content);
        statusLabel.setText("Path copied: " + logFile.getFileName());
    }

    public void openFolder() {
        Path folder = logFile.getParent();
        if (folder == null) {
            folder = DiagnosticsLogger.getLogDir();
        }
        final Path targetDir = folder;
        if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
            CompletableFuture.runAsync(() -> {
                try {
                    Desktop.getDesktop().open(targetDir.toFile());
                } catch (Exception ex) {
                    Platform.runLater(() -> statusLabel.setText("Failed to open folder: " + ex.getMessage()));
                }
            });
        } else {
            statusLabel.setText("Folder: " + targetDir.toAbsolutePath());
        }
    }

    public TextArea getLogArea() {
        return logArea;
    }

    public Button getRefreshBtn() {
        return refreshBtn;
    }

    public Button getCopyPathBtn() {
        return copyPathBtn;
    }
}

