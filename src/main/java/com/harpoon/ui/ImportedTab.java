package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import com.harpoon.interop.HarImporter;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.scene.control.*;
import javafx.scene.layout.BorderPane;
import javafx.stage.Window;
import java.util.*;

/** Session-local archives are kept separate from live capture and passive scanners. */
final class ImportedTab extends Tab {
    private final TableView<Entry> table = new TableView<>();
    ImportedTab() {
        super("Imported"); setClosable(false);
        for (String name : List.of("Method", "Host", "Path", "Status")) {
            TableColumn<Entry, String> c = new TableColumn<>(name);
            c.setCellValueFactory(v -> new SimpleStringProperty(switch (name) {
                case "Method" -> v.getValue().method(); case "Host" -> v.getValue().host();
                case "Path" -> v.getValue().path(); default -> Integer.toString(v.getValue().status());
            })); c.setPrefWidth(name.equals("Path") ? 360 : 120); table.getColumns().add(c);
            if (name.equals("Status")) {
                Ui.numeric(c);
            }
        }
        table.setPlaceholder(Ui.placeholder("Import a HAR from the File menu. Entries stay in this session; export to keep them."));
        BodyPane request = new BodyPane(false), response = new BodyPane(false);
        table.getSelectionModel().selectedItemProperty().addListener((o, before, e) -> {
            if (e == null) return;
            var req = RawHttp.toView(e.request(), false); var res = RawHttp.toView(e.response(), true);
            request.showHeadAndBody(req.text(), req.bodyCharset()); response.showView(res);
        });
        table.setContextMenu(new ContextMenu(HarDialogs.exportItem(table, "Export as HAR (all)…", () -> {
            List<Entry> copy = List.copyOf(table.getItems()); return () -> copy;
        })));
        SplitPane details = new SplitPane(Ui.titled("Request", request), Ui.titled("Response", response));
        SplitPane split = new SplitPane(table, details); split.setOrientation(javafx.geometry.Orientation.VERTICAL);
        setContent(new BorderPane(split));
    }
    void importHar(Window owner, Runnable showTab) {
        var file = HarDialogs.chooser().showOpenDialog(owner); if (file == null) return;
        HarDialogs.background(() -> {
            List<Entry> entries = HarImporter.read(file.toPath());
            String hosts = String.join(", ", entries.stream().map(Entry::host).distinct().sorted().limit(20).toList());
            Platform.runLater(() -> {
                Alert preview = new Alert(Alert.AlertType.CONFIRMATION); preview.initOwner(owner);
                preview.setTitle("Import HAR"); preview.setHeaderText(entries.size() + " entries — hosts: " + hosts);
                CheckBox dedupe = new CheckBox("Skip duplicate entries (SHA-256)"); dedupe.setSelected(true);
                preview.getDialogPane().setContent(dedupe);
                if (preview.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
                boolean skip = dedupe.isSelected(); List<Entry> existing = List.copyOf(table.getItems());
                HarDialogs.background(() -> {
                    List<Entry> accepted = skip ? HarImporter.deduplicate(entries, existing) : entries;
                    Platform.runLater(() -> {
                        table.getItems().addAll(accepted); showTab.run();
                        HarDialogs.message(owner, "HAR import", "Imported " + accepted.size() + "; skipped " + (entries.size() - accepted.size()) + ".");
                    });
                }, owner);
            });
        }, owner);
    }
}
