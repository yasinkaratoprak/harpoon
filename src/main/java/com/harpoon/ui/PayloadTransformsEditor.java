package com.harpoon.ui;

import com.harpoon.core.DecodeOp;
import com.harpoon.core.EncodingPreset;
import com.harpoon.core.PayloadTransform;
import com.harpoon.core.PayloadTransforms;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/**
 * Bir payload'ın istek şablonuna yerleştirilmeden önce sırayla hangi dönüştürmelerden
 * geçeceğini düzenleyen küçük, gömülebilir kontrol.
 * Bir Tab değildir; FuzzerTab'ın payload editör kutusuna gömülmek
 * üzere tasarlanmıştır.
 */
final class PayloadTransformsEditor extends VBox {

    private final PayloadTransforms rules = new PayloadTransforms();
    private final VBox ruleList = new VBox(2);
    private final ComboBox<PayloadTransform.Type> typeCombo =
            new ComboBox<>(FXCollections.observableArrayList(PayloadTransform.Type.values()));
    private final ComboBox<DecodeOp> opCombo = new ComboBox<>(FXCollections.observableArrayList(DecodeOp.values()));
    private final ComboBox<EncodingPreset> presetCombo =
            new ComboBox<>(FXCollections.observableArrayList(EncodingPreset.values()));
    private final TextField paramField = new TextField();
    private final StackPane extra = new StackPane();

    PayloadTransformsEditor() {
        super(4);
        setPadding(new Insets(4, 0, 4, 0));

        typeCombo.setCellFactory(cb -> typeCell());
        typeCombo.setButtonCell(typeCell());
        typeCombo.valueProperty().addListener((o, old, v) -> updateExtra(v));

        opCombo.setCellFactory(cb -> opCell());
        opCombo.setButtonCell(opCell());
        opCombo.getSelectionModel().selectFirst();
        presetCombo.setCellFactory(cb -> presetCell());
        presetCombo.setButtonCell(presetCell());
        presetCombo.getSelectionModel().selectFirst();

        paramField.setPromptText("text");
        paramField.setPrefColumnCount(10);

        typeCombo.getSelectionModel().selectFirst(); // ilk seçim: updateExtra tetiklenir

        Button add = new Button("Add");
        add.setOnAction(a -> addRule());
        paramField.setOnAction(a -> addRule());

        FlowPane addBar = new FlowPane(4, 4, typeCombo, extra, add);
        addBar.setAlignment(Pos.CENTER_LEFT);
        addBar.setRowValignment(VPos.CENTER);

        Label title = new Label("Payload transforms rules");
        title.getStyleClass().add("section-title");

        getChildren().addAll(title, addBar, ruleList);
    }

    /** FuzzerTab'ın applyAll çağırmak için kullanacağı erişim noktası. */
    PayloadTransforms rules() {
        return rules;
    }

    void setRules(java.util.List<PayloadTransform> replacement) {
        rules.clear();
        if (replacement != null) {
            for (PayloadTransform rule : replacement) {
                rules.add(rule);
            }
        }
        refreshList();
    }

    private void updateExtra(PayloadTransform.Type type) {
        if (type == PayloadTransform.Type.DECODE_OP) {
            extra.getChildren().setAll(opCombo);
        } else if (type == PayloadTransform.Type.ENCODING_PRESET) {
            extra.getChildren().setAll(presetCombo);
        } else if (type == PayloadTransform.Type.ADD_PREFIX || type == PayloadTransform.Type.ADD_SUFFIX) {
            extra.getChildren().setAll(paramField);
        } else {
            extra.getChildren().clear();
        }
    }

    private void addRule() {
        PayloadTransform.Type type = typeCombo.getValue();
        if (type == null) {
            return;
        }
        String param = switch (type) {
            case DECODE_OP -> opCombo.getValue() == null ? "" : opCombo.getValue().name();
            case ENCODING_PRESET -> presetCombo.getValue() == null ? "" : presetCombo.getValue().name();
            case ADD_PREFIX, ADD_SUFFIX -> paramField.getText();
            case UPPERCASE, LOWERCASE -> "";
        };
        rules.add(new PayloadTransform(type, param));
        paramField.clear();
        refreshList();
    }

    private void refreshList() {
        ruleList.getChildren().clear();
        var list = rules.rules();
        for (int i = 0; i < list.size(); i++) {
            int idx = i;
            PayloadTransform r = list.get(i);
            Label summary = new Label((i + 1) + ". " + summarize(r));
            HBox.setHgrow(summary, Priority.ALWAYS);

            Button up = new Button("▲");
            up.setTooltip(new Tooltip("Move rule up"));
            up.setDisable(i == 0);
            up.setOnAction(a -> {
                rules.moveUp(idx);
                refreshList();
            });

            Button down = new Button("▼");
            down.setTooltip(new Tooltip("Move rule down"));
            down.setDisable(i == list.size() - 1);
            down.setOnAction(a -> {
                rules.moveDown(idx);
                refreshList();
            });

            Button remove = new Button("Remove");
            remove.setOnAction(a -> {
                rules.remove(r);
                refreshList();
            });
            HBox row = new HBox(4, summary, up, down, remove);
            row.setAlignment(Pos.CENTER_LEFT);
            ruleList.getChildren().add(row);
        }
    }

    /** Listede gösterilecek kısa özet, ör. "Base64 Encode" ya da "Ön ek ekle: 'test'". */
    private static String summarize(PayloadTransform r) {
        return switch (r.type()) {
            case DECODE_OP -> decodeOpLabel(r.param());
            case ENCODING_PRESET -> encodingPresetLabel(r.param());
            case ADD_PREFIX -> "Add prefix: '" + r.param() + "'";
            case ADD_SUFFIX -> "Add suffix: '" + r.param() + "'";
            case UPPERCASE -> "Convert to uppercase";
            case LOWERCASE -> "Convert to lowercase";
        };
    }

    private static String decodeOpLabel(String opName) {
        try {
            return DecodeOp.valueOf(opName).label();
        } catch (RuntimeException e) {
            return "Decode/Encode operation";
        }
    }

    private static String encodingPresetLabel(String presetName) {
        try {
            return EncodingPreset.valueOf(presetName).label();
        } catch (RuntimeException e) {
            return "Encoding/normalization preset";
        }
    }

    private static ListCell<PayloadTransform.Type> typeCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(PayloadTransform.Type item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : typeLabel(item));
            }
        };
    }

    private static String typeLabel(PayloadTransform.Type type) {
        return switch (type) {
            case DECODE_OP -> "Decode/Encode operation";
            case ENCODING_PRESET -> "Encoding/normalization preset";
            case ADD_PREFIX -> "Add prefix";
            case ADD_SUFFIX -> "Add suffix";
            case UPPERCASE -> "Convert to uppercase";
            case LOWERCASE -> "Convert to lowercase";
        };
    }

    private static ListCell<DecodeOp> opCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(DecodeOp item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }

    private static ListCell<EncodingPreset> presetCell() {
        return new ListCell<>() {
            @Override
            protected void updateItem(EncodingPreset item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.label());
            }
        };
    }
}
