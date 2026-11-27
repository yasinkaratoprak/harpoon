package com.harpoon.ui;

import com.harpoon.archive.*;
import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.VBox;
import javafx.stage.*;
import java.nio.file.*;
import java.util.Arrays;

/** Archive work stays off the FX thread. Imports are never opened or executed automatically. */
final class ProjectArchiveUi {
    private ProjectArchiveUi() { }
    static FileChooser chooser() {
        FileChooser c = new FileChooser(); c.getExtensionFilters().add(new FileChooser.ExtensionFilter("Harpoon project", "*.harpoonproj")); return c;
    }
    static void background(Window owner, HarDialogs.Work work) {
        Thread.ofVirtual().name("project-archive").start(() -> {
            try { work.run(); }
            catch (Exception ex) {
                String message = ex instanceof java.io.IOException || ex instanceof IllegalArgumentException
                        ? ex.getMessage() : "Could not complete the project operation.";
                Platform.runLater(() -> HarDialogs.message(owner, "Project archive failed", message));
            }
        });
    }
    static void exportProject(Window owner, Engine engine) {
        Path project;
        if (engine == null) {
            DirectoryChooser c = new DirectoryChooser(); c.setTitle("Select project to export"); var folder = c.showDialog(owner);
            if (folder == null) return; project = folder.toPath();
        } else project = engine.projectDir();
        Dialog<char[]> dialog = new Dialog<>(); dialog.initOwner(owner); dialog.setTitle("Export project");
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        CheckBox encrypt = new CheckBox("Encrypt with a password (64 MiB encrypted archive limit)");
        PasswordField password = new PasswordField(); password.setPromptText("Archive password"); password.setDisable(true);
        encrypt.selectedProperty().addListener((o,a,b) -> password.setDisable(!b));
        Label warning = new Label("The archive includes all project files and credentials. Store it securely. Backups/ is excluded."); warning.setWrapText(true);
        dialog.getDialogPane().setContent(new VBox(8, warning, encrypt, password));
        dialog.getDialogPane().lookupButton(ButtonType.OK).disableProperty().bind(encrypt.selectedProperty().and(password.textProperty().isEmpty()));
        dialog.setResultConverter(b -> b == ButtonType.OK ? (encrypt.isSelected() ? password.getText().toCharArray() : new char[0]) : null);
        var choice = dialog.showAndWait(); if (choice.isEmpty()) return; char[] secret = choice.get(); password.clear();
        FileChooser file = chooser(); file.setInitialFileName("project.harpoonproj"); var selected = file.showSaveDialog(owner);
        if (selected == null) { Arrays.fill(secret, '\0'); return; }
        background(owner, () -> {
            try {
                if (engine != null) engine.flushForArchive(true);
                ProjectArchiver.export(project, selected.toPath(), secret);
                Platform.runLater(() -> HarDialogs.message(owner, "Project export", "Project archive saved."));
            } finally { Arrays.fill(secret, '\0'); }
        });
    }
    static void importProject(Window owner, Engine active, boolean fromBackup) {
        var chooser = chooser(); chooser.setTitle(fromBackup ? "Restore from backup" : "Import project");
        if (fromBackup && active != null && Files.isDirectory(active.projectDir().resolve("backups"))) chooser.setInitialDirectory(active.projectDir().resolve("backups").toFile());
        var file = chooser.showOpenDialog(owner); if (file == null) return;
        background(owner, () -> {
            boolean encrypted = ProjectArchiver.encrypted(file.toPath());
            Platform.runLater(() -> {
                char[] password = new char[0];
                if (encrypted) {
                    Dialog<char[]> prompt = new Dialog<>(); prompt.initOwner(owner); prompt.setTitle("Archive password");
                    prompt.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
                    PasswordField field = new PasswordField(); field.setPromptText("Password"); prompt.getDialogPane().setContent(field);
                    prompt.setResultConverter(b -> b == ButtonType.OK ? field.getText().toCharArray() : null);
                    var result = prompt.showAndWait(); field.clear(); if (result.isEmpty()) return; password = result.get();
                }
                char[] secret = password;
                background(owner, () -> {
                    ProjectArchiver.PreparedRestore prepared;
                    try { prepared = ProjectArchiver.prepareRestore(file.toPath(), secret); }
                    finally { Arrays.fill(secret, '\0'); }
                    String preview = previewText(prepared.preview());
                    Platform.runLater(() -> previewAndRestore(owner, active, prepared, preview));
                });
            });
        });
    }
    static String previewText(ProjectArchiver.Preview p) {
        StringBuilder text = new StringBuilder("Encrypted: " + (p.encrypted() ? "yes" : "no") + "\nCreated: " + p.createdAt()
                + "\nFiles: " + p.files().size() + " | Bytes: " + p.totalSize() + "\n\n");
        for (var file : p.files()) text.append(file.path()).append(" — ").append(file.size()).append(" bytes\n");
        return text.toString();
    }
    private static void previewAndRestore(Window owner, Engine active, ProjectArchiver.PreparedRestore prepared, String listing) {
        Alert preview = new Alert(Alert.AlertType.CONFIRMATION); preview.initOwner(owner); preview.setTitle("Restore project preview");
        preview.setHeaderText("All file hashes verified. Select an inactive destination folder.");
        TextArea files = new TextArea(listing); files.setEditable(false); files.setPrefSize(600, 320);
        Label note = new Label("Restores files only. The project is not opened automatically; automatic extension loading stays disabled for restored projects. Review scope, session rules and extensions before use."); note.setWrapText(true);
        preview.getDialogPane().setContent(new VBox(8, files, note));
        if (preview.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) { background(owner, prepared::close); return; }
        DirectoryChooser chooser = new DirectoryChooser(); chooser.setTitle("Restore into an inactive project folder"); var destination = chooser.showDialog(owner);
        if (destination == null) { background(owner, prepared::close); return; }
        Path dest = destination.toPath();
        background(owner, () -> {
            try {
                Path canonical = dest.toRealPath();
                if (active != null) {
                    Path current = active.projectDir().toRealPath();
                    if (canonical.startsWith(current) || current.startsWith(canonical)) throw new IllegalArgumentException("Choose a folder outside the currently open project.");
                }
                boolean nonEmpty;
                try (var children = Files.list(dest)) { nonEmpty = children.findAny().isPresent(); }
                Platform.runLater(() -> {
                    boolean replace = false;
                    if (nonEmpty) {
                        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION,
                                "Replace this non-empty destination? It will be backed up first. Its original folder is also retained alongside it under .harpoon-replaced-…", ButtonType.OK, ButtonType.CANCEL);
                        confirmation.initOwner(owner); confirmation.setHeaderText("Replace destination project");
                        if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) { background(owner, prepared::close); return; }
                        replace = true;
                    }
                    boolean confirmed = replace;
                    background(owner, () -> {
                        try (prepared) {
                            prepared.restore(dest, confirmed);
                            Platform.runLater(() -> HarDialogs.message(owner, "Project restored", "Restore complete. Review the files, then open the folder from Select Project."));
                        }
                    });
                });
            } catch (Exception ex) { prepared.close(); throw ex; }
        });
    }
    static void retention(Window owner, Engine engine) {
        Dialog<Integer> dialog = new Dialog<>(); dialog.initOwner(owner); dialog.setTitle("Backup retention");
        Spinner<Integer> keep = new Spinner<>(1, 50, engine.backups.keepLast());
        dialog.getDialogPane().setContent(Ui.labeled("Keep last backups:", keep));
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(b -> b == ButtonType.OK ? keep.getValue() : null);
        dialog.showAndWait().ifPresent(number -> background(owner, () -> engine.backups.setKeepLast(number)));
    }
}
