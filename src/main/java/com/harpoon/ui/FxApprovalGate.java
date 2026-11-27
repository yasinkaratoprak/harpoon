package com.harpoon.ui;

import com.harpoon.core.action.ActionRequest;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.ApprovalGate;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;

import java.util.concurrent.CompletableFuture;

/**
 * The JavaFX {@link ApprovalGate}: a modal that shows the action's rendered preview and asks the user to Approve or
 * Deny. For {@link ActionType#ADD_NOTE} — and only for it — it also offers "Approve for session", so a stream of
 * harmless note additions does not nag; anything that could send traffic always asks again.
 *
 * <p>{@link #review} is called from the dispatcher's worker thread; it marshals the dialog onto the JavaFX thread and
 * blocks the worker (never the UI) until the user decides. If the window is closed without a choice, that is a Deny.
 */
public final class FxApprovalGate implements ApprovalGate {

    @Override
    public Outcome review(ActionRequest request) {
        CompletableFuture<Outcome> decided = new CompletableFuture<>();
        Runnable show = () -> {
            try {
                decided.complete(buildDialog(request).showAndWait().orElse(Outcome.DENY));
            } catch (RuntimeException e) {
                decided.complete(Outcome.DENY);
            }
        };
        if (Platform.isFxApplicationThread()) {
            show.run();
        } else {
            Platform.runLater(show);
        }
        try {
            return decided.get();
        } catch (Exception e) {
            return Outcome.DENY;
        }
    }

    /** Builds the approval dialog. Package-visible so a headless UI test can drive it without showing a window. */
    Dialog<Outcome> buildDialog(ActionRequest request) {
        // The active theme, like every other dialog: an unstyled (light) dialog over the dark window looks foreign.
        Dialog<Outcome> dialog = Ui.styleDialog(new Dialog<>());
        dialog.setTitle("Approve action?");
        dialog.setHeaderText(request.type().label() + "  —  requested by " + request.actor());

        TextArea preview = new TextArea(previewText(request));
        preview.setEditable(false);
        preview.setWrapText(true);
        preview.setPrefRowCount(10);
        preview.setPrefColumnCount(48);
        Label hint = new Label("Approving runs this action once. An action can never change scope, policy or approval "
                + "settings.");
        hint.setWrapText(true);
        VBox box = new VBox(8, new Label("This action will:"), preview, hint);
        box.setPadding(new Insets(4));
        dialog.getDialogPane().setContent(box);

        ButtonType approve = new ButtonType("Approve", ButtonBar.ButtonData.OK_DONE);
        ButtonType deny = new ButtonType("Deny", ButtonBar.ButtonData.CANCEL_CLOSE);
        dialog.getDialogPane().getButtonTypes().addAll(deny, approve);
        final ButtonType session = request.type() == ActionType.ADD_NOTE
                ? new ButtonType("Approve for session", ButtonBar.ButtonData.OTHER) : null;
        if (session != null) {
            dialog.getDialogPane().getButtonTypes().add(session);
        }

        dialog.setResultConverter(button -> {
            if (button == approve) {
                return Outcome.APPROVE;
            }
            if (session != null && button == session) {
                return Outcome.APPROVE_FOR_SESSION;
            }
            return Outcome.DENY;
        });
        return dialog;
    }

    /**
     * What the dialog shows. The first block is rendered by {@link ActionRequest#describe()} from the request's own
     * fields — the exchange and parameters the handler will really get — and the requester's own description comes
     * after it, labelled as such, so a description cannot stand in for what is executed.
     */
    static String previewText(ActionRequest request) {
        StringBuilder sb = new StringBuilder(request.describe());
        if (!request.preview().isBlank()) {
            String said = request.preview();
            sb.append("\n\nDescription given by ").append(request.actor()).append(" (not verified):\n")
                    .append(said.length() <= ActionRequest.DESCRIBE_VALUE_LIMIT ? said
                            : said.substring(0, ActionRequest.DESCRIBE_VALUE_LIMIT) + "…");
        }
        return sb.toString();
    }
}
