package com.harpoon.ui;

import com.harpoon.core.ScopeGuard;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;

/**
 * The one-shot scope override: the user confirms that exactly one blocked request may go out and must say why.
 * The reason is written to the audit trail with the request's source, host and port.
 */
final class ScopeOverrideDialog {

    static final ButtonType OVERRIDE = new ButtonType("Send once anyway", ButtonBar.ButtonData.OK_DONE);

    private ScopeOverrideDialog() {
    }

    /** Whether {@code err} (or its cause) is a scope block. */
    static ScopeGuard.BlockedException blocked(Throwable err) {
        for (Throwable t = err; t != null; t = t.getCause()) {
            if (t instanceof ScopeGuard.BlockedException b) {
                return b;
            }
        }
        return null;
    }

    /** @return the trimmed reason, or {@code null} when the user cancels or gives none */
    static String ask(ScopeGuard.Decision d) {
        TextArea reason = new TextArea();
        reason.setPromptText("Why may this out-of-scope request go out? (required, kept in the audit trail)");
        reason.setPrefRowCount(3);
        reason.setWrapText(true);
        Alert a = Ui.alert(Alert.AlertType.WARNING, null, OVERRIDE, ButtonType.CANCEL);
        a.setHeaderText("Blocked: host is out of scope");
        Label what = new Label(d.host() + ":" + d.port() + " is not in Scope and the scope guard is in Block mode. "
                + "Override sends this one request only.");
        what.setWrapText(true);
        a.getDialogPane().setContent(new VBox(8, what, reason));
        a.getDialogPane().lookupButton(OVERRIDE).disableProperty()
                .bind(reason.textProperty().map(t -> t == null || t.isBlank()).orElse(true));
        if (a.showAndWait().orElse(ButtonType.CANCEL) != OVERRIDE) {
            return null;
        }
        String r = reason.getText() == null ? "" : reason.getText().strip();
        return r.isEmpty() ? null : r;
    }
}
