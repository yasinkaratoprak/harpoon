package com.harpoon.ui;

import com.harpoon.core.DecodeOp;
import com.harpoon.core.Decoder;
import com.harpoon.core.EncodingPreset;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Metni elle veya otomatik ("Magic") olarak
 * sırayla kodla/çöz, her adımı ayrı bir aşama olarak göster. Ağ/engine bağımlılığı yok.
 */
final class DecoderTab extends Tab {

    private final TextArea input = Ui.mono(true);
    private final ComboBox<DecodeOp> op = new ComboBox<>(FXCollections.observableArrayList(DecodeOp.values()));
    private final Button apply = new Button("Apply");
    private final Button magic = new Button("Magic (auto-decode)");
    private final Button undo = new Button("Undo");
    private final Button clear = new Button("Clear");
    private final Label status = new Label();
    private final VBox stageStack = new VBox(8);
    private final List<TextArea> stages = new ArrayList<>();
    /** Her aşamanın ham bayt çıktısı: UTF-8 metin alanına yazılırken bozulabilen ikili verileri
     *  (ör. Base64 Decode -> Gzip Decompress zincirindeki ara gzip baytlarını) ve Ui.clip ile
     *  kırpılan >400K girdileri kayıpsız korumak için. */
    private final List<byte[]> stageBytes = new ArrayList<>();
    private boolean suppressInputListener;

    DecoderTab() {
        super("Decoder");
        setClosable(false);

        input.setPrefRowCount(8);
        stages.add(input);
        stageBytes.add(new byte[0]);
        input.textProperty().addListener((obs, old, now) -> {
            if (!suppressInputListener && !stageBytes.isEmpty()) {
                stageBytes.set(0, (now == null ? "" : now).getBytes(StandardCharsets.UTF_8));
            }
        });
        stageStack.getChildren().add(titled("Stage 0 (input)", input));
        stageStack.setPadding(new Insets(6));

        op.setCellFactory(cb -> labelCell());
        op.setButtonCell(labelCell());
        op.getItems().setAll(DecodeOp.values());
        op.getSelectionModel().selectFirst();

        apply.setOnAction(a -> applyOp());
        magic.setOnAction(a -> applyMagic());
        undo.setOnAction(a -> undoLast());
        clear.setOnAction(a -> setInput(""));

        HBox bar = new HBox(8, new Label("Operation:"), op, apply, magic, undo, clear, status);
        bar.setPadding(new Insets(6));
        bar.setAlignment(Pos.CENTER_LEFT);

        FlowPane presetBar = new FlowPane(6, 4);
        presetBar.setPadding(new Insets(0, 6, 6, 6));
        presetBar.setAlignment(Pos.CENTER_LEFT);
        presetBar.getChildren().add(new Label("Presets:"));
        for (EncodingPreset preset : EncodingPreset.values()) {
            Button button = new Button(preset.label());
            button.setOnAction(a -> applyPreset(preset));
            presetBar.getChildren().add(button);
        }

        ScrollPane scroll = new ScrollPane(stageStack);
        scroll.setFitToWidth(true);

        BorderPane root = new BorderPane(scroll);
        root.setTop(new VBox(bar, presetBar));
        setContent(root);
    }

    /** Başka bir sekmeden gelen metni sıfır aşamasına koyar; türetilmiş aşamaları temizler. */
    void setInput(String text) {
        clearStages();
        String safe = text == null ? "" : text;
        suppressInputListener = true;
        input.setText(Ui.clip(safe));
        suppressInputListener = false;
        stageBytes.set(0, safe.getBytes(StandardCharsets.UTF_8));
        status.setText("");
    }

    private void applyOp() {
        DecodeOp selected = op.getValue();
        if (selected == null) {
            return;
        }
        byte[] current = currentBytes();
        byte[] result;
        try {
            result = Decoder.apply(selected, current);
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
            return;
        }
        status.setText("");
        addStage(selected.label(), result);
    }

    private void applyMagic() {
        byte[] current = currentBytes();
        List<DecodeOp> chain = Decoder.guessChain(current);
        if (chain.isEmpty()) {
            status.setText("Nothing found that could be auto-decoded.");
            return;
        }
        status.setText("");
        byte[] data = current;
        int skipped = 0;
        for (DecodeOp step : chain) {
            byte[] next;
            try {
                next = Decoder.apply(step, data);
            } catch (RuntimeException e) {
                // Başarısız adım atlanır, zincir kalan adımlarla devam eder.
                skipped++;
                continue;
            }
            data = next;
            addStage(step.label(), data);
        }
        if (skipped > 0) {
            status.setText(skipped + " auto-decode step(s) failed and were skipped.");
        }
    }

    private void applyPreset(EncodingPreset preset) {
        byte[] result;
        try {
            result = Decoder.apply(preset, currentBytes());
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
            return;
        }
        status.setText("");
        addStage(preset.label(), result);
    }

    private void undoLast() {
        if (stages.size() <= 1) {
            return;
        }
        stages.remove(stages.size() - 1);
        stageBytes.remove(stageBytes.size() - 1);
        stageStack.getChildren().remove(stageStack.getChildren().size() - 1);
        status.setText("");
    }

    /** Removes the derived stages; the input stays. */
    private void clearStages() {
        while (stages.size() > 1) {
            stages.remove(stages.size() - 1);
            stageBytes.remove(stageBytes.size() - 1);
            stageStack.getChildren().remove(stageStack.getChildren().size() - 1);
        }
        status.setText("");
    }

    private byte[] currentBytes() {
        return stageBytes.get(stageBytes.size() - 1);
    }

    private void addStage(String opLabel, byte[] result) {
        TextArea area = Ui.mono(false);
        area.setPrefRowCount(8);
        area.setText(Ui.clip(new String(result, StandardCharsets.UTF_8)));
        stages.add(area);
        stageBytes.add(result);
        stageStack.getChildren().add(titled("Stage " + (stages.size() - 1) + " — " + opLabel, area));
    }

    private static ListCell<DecodeOp> labelCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(DecodeOp item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static VBox titled(String title, TextArea area) {
        VBox box = new VBox(2, new Label(title), area);
        box.setPadding(new Insets(4));
        return box;
    }
}
