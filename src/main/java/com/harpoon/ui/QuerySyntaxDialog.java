package com.harpoon.ui;

import com.harpoon.query.HttpQuery;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.TextArea;
import javafx.stage.Window;

/** Help > Filter query syntax: the cheat sheet of the History/Logger filter language. */
final class QuerySyntaxDialog {

    private QuerySyntaxDialog() {
    }

    static void show(Window owner) {
        Dialog<Void> dialog = create();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        dialog.showAndWait();
    }

    static Dialog<Void> create() {
        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Filter query syntax");
        dialog.setHeaderText("History and Logger filters");
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        TextArea sheet = Ui.mono(false);
        sheet.setText(HttpQuery.CHEAT_SHEET);
        sheet.setPrefColumnCount(92);
        sheet.setPrefRowCount(30);
        dialog.getDialogPane().setContent(sheet);
        dialog.setResizable(true);
        Ui.styleDialog(dialog);
        dialog.setResultConverter(button -> null);
        return dialog;
    }
}
