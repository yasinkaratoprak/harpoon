package com.harpoon.ui;

import com.harpoon.core.action.ActionRequest;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.Actor;
import com.harpoon.core.action.ApprovalGate;
import javafx.application.Platform;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The JavaFX approval dialog (real JavaFX, headless platform): the right buttons per action type and their mapping. */
@Tag("ui")
class FxApprovalGateTest {

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
    }

    @Test
    void addNoteOffersApproveDenyAndApproveForSession() throws Exception {
        FxApprovalGate gate = new FxApprovalGate();
        ActionRequest req = ActionRequest.of(Actor.AI, ActionType.ADD_NOTE, "Add a note to request #5", null,
                Map.of("text", "looks interesting"));
        Dialog<ApprovalGate.Outcome> dialog = fx(() -> gate.buildDialog(req));

        List<String> buttons = fx(() -> dialog.getDialogPane().getButtonTypes().stream().map(ButtonType::getText)
                .toList());
        assertTrue(buttons.contains("Approve"), buttons.toString());
        assertTrue(buttons.contains("Deny"), buttons.toString());
        assertTrue(buttons.contains("Approve for session"), "ADD_NOTE offers session approval: " + buttons);

        assertEquals(ApprovalGate.Outcome.APPROVE, convert(dialog, "Approve"));
        assertEquals(ApprovalGate.Outcome.APPROVE_FOR_SESSION, convert(dialog, "Approve for session"));
        assertEquals(ApprovalGate.Outcome.DENY, convert(dialog, "Deny"));
        assertTrue(fx(dialog::getHeaderText).contains("AI"), "the header names the requesting actor");
    }

    @Test
    void trafficActionOffersOnlyApproveAndDeny() throws Exception {
        FxApprovalGate gate = new FxApprovalGate();
        ActionRequest req = ActionRequest.of(Actor.AI, ActionType.START_SCAN, "Scan example.com", null, Map.of());
        Dialog<ApprovalGate.Outcome> dialog = fx(() -> gate.buildDialog(req));

        List<String> buttons = fx(() -> dialog.getDialogPane().getButtonTypes().stream().map(ButtonType::getText)
                .toList());
        assertTrue(buttons.contains("Approve") && buttons.contains("Deny"), buttons.toString());
        assertFalse(buttons.contains("Approve for session"),
                "only ADD_NOTE may be approved for a whole session: " + buttons);
        assertEquals(ApprovalGate.Outcome.APPROVE, convert(dialog, "Approve"));
        assertEquals(ApprovalGate.Outcome.DENY, convert(dialog, "Deny"));
    }

    // ---- helpers ----

    private static ApprovalGate.Outcome convert(Dialog<ApprovalGate.Outcome> dialog, String buttonText)
            throws Exception {
        return fx(() -> {
            ButtonType bt = dialog.getDialogPane().getButtonTypes().stream()
                    .filter(b -> b.getText().equals(buttonText)).findFirst().orElseThrow();
            return dialog.getResultConverter().call(bt);
        });
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        if (Platform.isFxApplicationThread()) {
            f.run();
        } else {
            Platform.runLater(f);
        }
        return f.get(30, TimeUnit.SECONDS);
    }
}
