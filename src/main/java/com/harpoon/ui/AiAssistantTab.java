package com.harpoon.ui;

import com.harpoon.ai.*;
import com.harpoon.core.*;
import com.harpoon.core.action.ActionDispatcher;
import com.harpoon.core.action.ActionRequest;
import com.harpoon.core.action.ActionResult;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.Actor;
import com.harpoon.core.action.NoteAction;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Plain-text suggestions. A reply may also propose "add a note to entry N" / "open entry N in Requester"; the panel
 * shows such a proposal as a button and does nothing else with it. Only the user's click submits it — as the AI actor,
 * to the action dispatcher — so it still has to pass policy (off by default, see the setting in Settings), caps, the
 * approval dialog and the actions.db audit. Model output never reaches a handler directly, and no adapter has a
 * dispatcher or a target sender.
 */
final class AiAssistantTab extends Tab {
    /** The Settings checkbox that grants the AI actor notes:write and requester:write for the session. */
    static final String ALLOW_SETTING = "Allow the assistant to propose notes and Requester tabs";
    private final Engine engine;
    private final Supplier<List<Long>> selection;
    private final ActionDispatcher dispatcher;
    private final VBox suggestions = new VBox(6);
    private final VBox suggestionBox;
    private final FlowPane actions = new FlowPane(8, 6);
    private final TextArea output = new TextArea();
    private final Label status = new Label("Select traffic in History, then choose an action. Configure the provider in Settings.");
    private final Button cancel = new Button("Cancel request");
    private static final String CANCELLED_UNSENT = "Cancelled; no request sent.";
    private static final String CANCELLED_SENT = "Cancelled; the provider may already have received the request.";
    private volatile Thread worker;
    private boolean closed;
    private long lastSend;
    private long generation;
    AiAssistantTab(Engine engine, Supplier<List<Long>> selection, ActionDispatcher dispatcher) {
        super("AI Assistant"); setClosable(false);
        this.engine = engine; this.selection = selection; this.dispatcher = dispatcher;
        for (var action : AiPrompt.Action.values()) {
            Button button = new Button(action.label); button.setMinWidth(Region.USE_PREF_SIZE);
            button.setOnAction(e -> prepare(action)); actions.getChildren().add(button);
        }
        cancel.setDisable(true); cancel.setOnAction(e -> shutdownRequest());
        output.setEditable(false); output.setWrapText(true); output.setPromptText("Untrusted suggestions appear here. Review evidence before using them.");
        status.setWrapText(true);
        ScrollPane suggestionScroll = new ScrollPane(suggestions);
        suggestionScroll.setFitToWidth(true); suggestionScroll.setMaxHeight(170); suggestionScroll.setMinHeight(60);
        suggestionBox = new VBox(4, Ui.hint("Proposed by the assistant (untrusted). Nothing runs until you click a proposal and approve it; "
                + "every attempt is recorded in actions.db."), suggestionScroll);
        suggestionBox.setVisible(false); suggestionBox.setManaged(false);
        VBox root = new VBox(8, actions, cancel, Ui.hint("No tools or autonomous actions. Target content and AI output are untrusted. "
                + "Redaction is defence in depth, not a guarantee; inspect the complete payload before sending."), status, suggestionBox, output);
        root.setPadding(new Insets(8)); VBox.setVgrow(output, Priority.ALWAYS); setContent(root);
    }
    /** Replaces the proposal buttons. Showing them does nothing; only a click submits one to the dispatcher. */
    void showSuggestions(List<AiSuggestion> proposals) {
        suggestions.getChildren().clear();
        for (AiSuggestion proposal : dispatcher == null ? List.<AiSuggestion>of() : proposals) {
            Button button = new Button(proposal.label()); button.setMinWidth(Region.USE_PREF_SIZE);
            Label result = new Label("Not submitted."); result.setWrapText(true);
            button.setOnAction(e -> submit(proposal, button, result));
            VBox row = new VBox(2, button);
            if (!proposal.text().isEmpty()) { Label note = new Label(proposal.text()); note.setWrapText(true); row.getChildren().add(note); }
            row.getChildren().add(result);
            suggestions.getChildren().add(row);
        }
        boolean any = !suggestions.getChildren().isEmpty();
        suggestionBox.setVisible(any); suggestionBox.setManaged(any);
    }
    /** The user's click: load the entry off-thread, then ask the dispatcher as the AI actor and show what it decided. */
    private void submit(AiSuggestion proposal, Button button, Label result) {
        if (closed) return;
        button.setDisable(true); result.setText("Submitted; waiting for the decision…");
        engine.history.getFull(proposal.entryId()).thenCompose(entry -> {
            if (entry == null) throw new IllegalStateException("History entry #" + proposal.entryId() + " no longer exists.");
            ActionRequest request = proposal.kind() == AiSuggestion.Kind.NOTE
                    ? ActionRequest.of(Actor.AI, ActionType.ADD_NOTE, "Assistant proposal: add a note to entry #" + proposal.entryId(), entry,
                            Map.of("text", proposal.text(), "mode", NoteAction.MODE_APPEND))
                    : ActionRequest.of(Actor.AI, ActionType.CREATE_REQUESTER_TAB, "Assistant proposal: open entry #" + proposal.entryId() + " in Requester", entry, Map.of());
            return dispatcher.submit(request);
        }).whenComplete((outcome, error) -> Platform.runLater(() -> {
            result.setText(error != null ? "Not submitted: the history entry could not be loaded, or the session is closing." : describe(outcome));
            // An executed proposal stays disabled so a second click cannot repeat it; a refused one may be retried.
            button.setDisable(error == null && outcome.executed());
        }));
    }
    static String describe(ActionResult outcome) {
        String what = switch (outcome.status()) {
            case EXECUTED -> "Executed: " + outcome.message();
            case DENIED_POLICY -> "Denied by policy (" + outcome.message() + "). Turn on \"" + ALLOW_SETTING + "\" in Settings to allow it for this session.";
            case DENIED_APPROVAL -> "Denied: you declined it in the approval dialog. Nothing was executed.";
            case DENIED_SCOPE -> "Denied by scope: " + outcome.message();
            case DENIED_CAP -> "Denied by a cap: " + outcome.message();
            case NOT_WIRED -> "Not executed: " + outcome.message();
            case FAILED -> "Failed: " + outcome.message();
        };
        return what + " (actions.db request " + outcome.id() + ")";
    }
    /** The checks before the preview say themselves what to change; anything else may quote project content and is not shown. */
    static String previewFailure(Throwable error) {
        Throwable cause = cause(error);
        return "Preview unavailable: " + (cause.getClass() == IllegalArgumentException.class && cause.getMessage() != null ? cause.getMessage()
                : "could not read the selected entries or the AI settings (" + cause.getClass().getSimpleName() + ").");
    }
    /** Shows only what AiRequest worded itself: a parser or HTTP client message can quote the response. */
    static String sendFailure(Throwable error) {
        Throwable cause = cause(error);
        String message = cause.getMessage() == null ? "" : cause.getMessage();
        String reason = message.startsWith("Provider ") || cause instanceof IllegalStateException ? message
                : cause instanceof java.util.concurrent.TimeoutException || cause instanceof java.net.http.HttpTimeoutException
                        ? "The provider did not answer within the timeout in Settings."
                : cause instanceof java.net.ConnectException ? "Could not connect to the provider; check the base URL in Settings and that it is running."
                : cause instanceof javax.net.ssl.SSLException ? "The TLS connection to the provider failed."
                : cause instanceof IllegalArgumentException || cause instanceof com.fasterxml.jackson.core.JsonProcessingException
                        ? "The provider's response was not in the expected format."
                : "The request failed (" + cause.getClass().getSimpleName() + ").";
        return reason + " No automatic retry.";
    }
    private static Throwable cause(Throwable error) {
        while ((error instanceof java.util.concurrent.ExecutionException || error instanceof java.util.concurrent.CompletionException)
                && error.getCause() != null) error = error.getCause();
        return error;
    }
    private void busy(boolean value) { actions.setDisable(value); cancel.setDisable(!value); }
    private void prepare(AiPrompt.Action action) {
        if (worker != null || closed) return;
        List<Long> ids = List.copyOf(selection.get());
        long current = ++generation;
        busy(true); status.setText("Preparing redacted payload…");
        worker = Thread.ofVirtual().name("ai-preview").unstarted(() -> {
            try {
                AiSettings settings = AiSettingsStore.load(Engine.defaultDataDir());
                String key = AiSettingsStore.key(Engine.defaultDataDir());
                var regex = engine.projectDir().resolve("ai-redaction.txt");
                var patterns = new java.util.ArrayList<>(Files.exists(regex) ? Files.readAllLines(regex) : List.<String>of());
                var redactor = new AiRedactor(patterns, key);
                StringBuilder source = new StringBuilder();
                var sourceIds = new java.util.LinkedHashSet<>(ids);
                if (ids.size() > 100) throw new IllegalArgumentException("Select at most 100 entries.");
                for (long id : ids) {
                    Entry entry = engine.history.getFull(id).get();
                    if (entry == null) continue;
                    source.append("\nEntry ").append(id).append("\n");
                    append(source, entry.request(), settings.maxInputBytes());
                    append(source, entry.response(), settings.maxInputBytes());
                }
                if (action == AiPrompt.Action.SUMMARIZE || action == AiPrompt.Action.REPORT) {
                    for (var finding : engine.findings.all()) {
                        source.append(Json.write(FindingView.of(finding))).append('\n');
                        for (var instance : finding.instances()) if (instance.entryId() > 0) sourceIds.add(instance.entryId());
                        if (source.length() > settings.maxInputBytes()) throw new IllegalArgumentException("Too many findings for input cap.");
                    }
                }
                if (source.isEmpty()) throw new IllegalArgumentException("Select History entries or add findings first.");
                AiRequest request = new AiRequest(settings, AiPrompt.prepare(action, source.toString(), List.copyOf(sourceIds), redactor));
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                Platform.runLater(() -> {
                    worker = null; busy(false);
                    if (closed) return;
                    if (current == generation) preview(request, key); else status.setText(CANCELLED_UNSENT);
                });
            } catch (Exception e) {
                Platform.runLater(() -> { worker = null; busy(false); status.setText(current == generation ? previewFailure(e) : CANCELLED_UNSENT); });
            }
        });
        worker.start();
    }
    private static void append(StringBuilder out, byte[] bytes, int cap) {
        if (bytes == null) return;
        if (bytes.length + out.length() > cap) throw new IllegalArgumentException("Input cap exceeded.");
        out.append(new String(bytes, StandardCharsets.ISO_8859_1)).append('\n');
    }
    private void preview(AiRequest request, String key) {
        busy(false);
        Dialog<ButtonType> dialog = Ui.styleDialog(new Dialog<>());
        dialog.setTitle("Review AI payload");
        dialog.setHeaderText("Redaction is not a guarantee. Send this exact JSON body to " + request.endpoint() + "?");
        TextArea payload = new TextArea(request.body()); payload.setEditable(false); payload.setWrapText(true);
        payload.setPrefRowCount(20); payload.setPrefColumnCount(70);
        Label info = new Label("Source entry ids: " + request.prompt().entryIds() + "\n" + request.byteCount()
                + " UTF-8 bytes; " + request.prompt().redactions() + " redactions. Provider credential is sent separately as authentication.");
        info.setWrapText(true);
        dialog.getDialogPane().setContent(new VBox(8, info, payload));
        ButtonType send = new ButtonType("Send", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().setAll(send, ButtonType.CANCEL);
        if (dialog.showAndWait().orElse(ButtonType.CANCEL) != send || closed) { status.setText(CANCELLED_UNSENT); return; }
        if (System.nanoTime() - lastSend < 1_000_000_000L) { status.setText("Wait a second before sending again."); return; }
        long current = ++generation;
        lastSend = System.nanoTime(); busy(true); status.setText("Waiting for provider…");
        worker = Thread.ofVirtual().name("ai-send").unstarted(() -> {
            try {
                String result = request.send(key, engine.projectDir());
                Platform.runLater(() -> {
                    if (!closed && current == generation) {
                        output.setText("UNTRUSTED SUGGESTIONS — source entry ids: " + request.prompt().entryIds() + "\n\n" + result);
                        showSuggestions(AiSuggestion.parse(result, request.prompt().entryIds()));
                        status.setText("Complete. Verify suggestions against the source evidence.");
                    } else status.setText(CANCELLED_SENT);
                });
            } catch (Exception e) { Platform.runLater(() -> status.setText(current == generation ? sendFailure(e) : CANCELLED_SENT)); }
            finally { Platform.runLater(() -> { worker = null; busy(false); }); }
        });
        worker.start();
    }
    private void shutdownRequest() { generation++; Thread active = worker; if (active != null) active.interrupt(); status.setText("Cancelling…"); }
    void shutdown() { closed = true; shutdownRequest(); }
}
