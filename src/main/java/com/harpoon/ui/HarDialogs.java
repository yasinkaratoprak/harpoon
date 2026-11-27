package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.interop.HarExporter;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.Callable;

final class HarDialogs {
    private HarDialogs() { }
    static FileChooser chooser() {
        FileChooser c = new FileChooser();
        c.getExtensionFilters().add(new FileChooser.ExtensionFilter("HTTP Archive (*.har)", "*.har")); return c;
    }
    static MenuItem exportItem(Node anchor, String label, java.util.function.Supplier<Callable<List<Entry>>> source) {
        MenuItem item = new MenuItem(label);
        item.setOnAction(ev -> {
            Callable<List<Entry>> work = source.get();
            if (work != null) export(anchor.getScene() == null ? null : anchor.getScene().getWindow(), work);
        });
        return item;
    }
    /**
     * "Export all" for a whole History: nothing is read until the user has chosen the options and the file, then the
     * store is read in id order, page by page, on the background thread and written out entry by entry.
     */
    static MenuItem exportAllItem(Node anchor, String label, java.util.function.Supplier<com.harpoon.core.HistoryStore> store) {
        MenuItem item = new MenuItem(label);
        item.setOnAction(ev -> {
            com.harpoon.core.HistoryStore history = store.get();
            if (history != null) exportStreaming(anchor.getScene() == null ? null : anchor.getScene().getWindow(),
                    () -> history.iterateFull(EXPORT_PAGE_ROWS, EXPORT_PAGE_BYTES));
        });
        return item;
    }
    static final int EXPORT_PAGE_ROWS = 250;
    static final long EXPORT_PAGE_BYTES = 8L * 1024 * 1024;

    /** Same dialogs as {@link #export}; {@code source} is opened and drained on the background thread. */
    static void exportStreaming(Window owner, Callable<java.util.Iterator<Entry>> source) {
        Alert options = new Alert(Alert.AlertType.CONFIRMATION);
        options.initOwner(owner); options.setTitle("Export as HAR");
        options.setHeaderText("Choose archive contents");
        CheckBox redact = new CheckBox("Mask secrets; omit bodies and query values"); redact.setSelected(true);
        options.getDialogPane().setContent(redact);
        if (options.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
        var chooser = chooser(); chooser.setInitialFileName("harpoon.har");
        var file = chooser.showSaveDialog(owner); if (file == null) return;
        boolean mask = redact.isSelected();
        background(() -> {
            int count = writeStreaming(file.toPath(), source.call(), mask);
            long size = Files.size(file.toPath());
            String note = size > com.harpoon.core.Json.MAX_BYTES
                    ? "\nThe archive is " + (size / (1024 * 1024)) + " MiB: other tools can read it, but Harpoon's own HAR import is limited to 8 MiB."
                    : "";
            Platform.runLater(() -> message(owner, "HAR export", "Exported " + count + " entries." + note));
        }, owner);
    }

    /**
     * Writes the archive to a temporary file beside {@code file} and moves it into place only when it is complete.
     * The archive may be of any size: it is written entry by entry and never held in memory. (Harpoon's own HAR
     * import still reads at most {@link com.harpoon.core.Json#MAX_BYTES}; the export says so when it is larger.)
     * Never on the FX thread.
     */
    static int writeStreaming(java.nio.file.Path file, java.util.Iterator<Entry> entries, boolean mask) throws Exception {
        var target = file.toAbsolutePath();
        var temp = Files.createTempFile(target.getParent(), ".harpoon-", ".har");
        try {
            int count;
            try (var writer = new java.io.OutputStreamWriter(new java.io.BufferedOutputStream(Files.newOutputStream(temp)),
                    java.nio.charset.StandardCharsets.UTF_8)) {
                count = HarExporter.write(writer, entries, mask, false);
            }
            if (count == 0) throw new IllegalArgumentException("No entries selected");
            Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            return count;
        } finally { Files.deleteIfExists(temp); }
    }
    static void export(Window owner, Callable<List<Entry>> source) {
        Alert options = new Alert(Alert.AlertType.CONFIRMATION);
        options.initOwner(owner); options.setTitle("Export as HAR");
        options.setHeaderText("Choose archive contents");
        CheckBox redact = new CheckBox("Mask secrets; omit bodies and query values"); redact.setSelected(true);
        options.getDialogPane().setContent(redact);
        if (options.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
        var chooser = chooser(); chooser.setInitialFileName("harpoon.har");
        var file = chooser.showSaveDialog(owner); if (file == null) return;
        boolean mask = redact.isSelected();
        background(() -> {
            List<Entry> entries = source.call();
            if (entries.isEmpty()) throw new IllegalArgumentException("No entries selected");
            String json = HarExporter.export(entries, mask);
            // Ensure an exported archive is readable under the shared JSON limits before writing.
            com.harpoon.core.Json.parse(json);
            var target = file.toPath().toAbsolutePath();
            var temp = Files.createTempFile(target.getParent(), ".harpoon-", ".har");
            try {
                Files.writeString(temp, json);
                Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } finally { Files.deleteIfExists(temp); }
            Platform.runLater(() -> message(owner, "HAR export", "Exported " + entries.size() + " entries."));
        }, owner);
    }
    interface Work { void run() throws Exception; }
    static void background(Work work, Window owner) {
        Thread.ofVirtual().name("har-interop").start(() -> {
            try { work.run(); }
            catch (Exception ex) { Platform.runLater(() -> message(owner, "HAR operation failed",
                    ex instanceof IllegalArgumentException ? ex.getMessage() : "Unable to read or write the archive.")); }
        });
    }
    static void message(Window owner, String title, String text) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION); alert.initOwner(owner);
        alert.setTitle(title); alert.setHeaderText(text); alert.show();
    }
}
