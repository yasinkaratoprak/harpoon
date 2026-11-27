package com.harpoon.ui;

import com.harpoon.core.Finding;
import com.harpoon.report.ReportMapper;
import javafx.scene.control.*;
import javafx.scene.layout.VBox;
import java.time.LocalDate;
import java.util.List;

/** Only collects choices; report rendering and file I/O belong on a background thread. */
final class ReportDialog extends Dialog<ReportDialog.Options> {
    record Options(boolean selectedOnly, boolean html, String title, LocalDate asOf, boolean includeSecrets) { }
    ReportDialog(List<Finding> selected, List<Finding> all) {
        setTitle("Generate report");
        getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        ComboBox<String> scope = new ComboBox<>();
        String selectedLabel = "Selected findings (" + selected.size() + ")";
        String allLabel = "All project findings (" + all.size() + ")";
        if (!selected.isEmpty()) scope.getItems().add(selectedLabel);
        scope.getItems().add(allLabel); scope.getSelectionModel().selectFirst();
        ComboBox<String> format = new ComboBox<>(); format.getItems().addAll("HTML", "Markdown"); format.setValue("HTML");
        TextField title = new TextField(ReportMapper.DEFAULT_TITLE);
        DatePicker date = new DatePicker(ReportMapper.defaultDate(selected.isEmpty() ? all : selected));
        date.setEditable(false);
        date.setTooltip(new Tooltip("Defaults to the latest finding update date (UTC)."));
        CheckBox secrets = new CheckBox("Include secrets and body excerpts (sensitive)");
        Label note = new Label("For PDF, open the HTML report in your browser and use Print → Save as PDF."); note.setWrapText(true);
        Label privacy = new Label("By default, credentials and query values are masked and evidence bodies are omitted."); privacy.setWrapText(true);
        VBox content = new VBox(8, Ui.labeled("Findings:", scope), Ui.labeled("Format:", format),
                Ui.labeled("Title:", title), Ui.labeled("As of:", date), secrets, privacy, note);
        content.setPrefWidth(480); getDialogPane().setContent(content);
        getDialogPane().lookupButton(ButtonType.OK).disableProperty().bind(date.valueProperty().isNull());
        setResultConverter(button -> button == ButtonType.OK
                ? new Options(scope.getValue().equals(selectedLabel), format.getValue().equals("HTML"), title.getText(), date.getValue(), secrets.isSelected()) : null);
    }
}
