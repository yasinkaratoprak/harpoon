package com.harpoon.ui;

import com.harpoon.ai.AiSettings;
import com.harpoon.core.AiSettingsStore;
import com.harpoon.core.Engine;
import com.harpoon.core.action.ActionDispatcher;
import javafx.application.Platform;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import java.nio.file.Files;
import java.util.List;

final class AiSettingsPane extends VBox {
    /** @param dispatcher the session's action dispatcher, or {@code null} when there is none (the opt-in is then disabled) */
    AiSettingsPane(Engine engine, ActionDispatcher dispatcher) {
        super(8);
        // Session-only and off at every start: the choice lives in the dispatcher, never in a file the AI could reach.
        CheckBox allowProposals = new CheckBox(AiAssistantTab.ALLOW_SETTING);
        allowProposals.setSelected(dispatcher != null && dispatcher.aiSuggestionsAllowed());
        allowProposals.setDisable(dispatcher == null);
        allowProposals.selectedProperty().addListener((o, was, on) -> { if (dispatcher != null) dispatcher.allowAiSuggestions(on); });
        ComboBox<AiSettings.Provider> provider = new ComboBox<>();
        provider.getItems().setAll(AiSettings.Provider.values());
        TextField url = new TextField(), model = new TextField(), timeout = new TextField(), bytes = new TextField(), tokens = new TextField();
        PasswordField key = new PasswordField();
        CheckBox local = new CheckBox("Offline / local-only (literal loopback addresses only)");
        TextArea regex = new TextArea(); regex.setPrefRowCount(3); regex.setPromptText("One project redaction regex per line");
        Button save = new Button("Save AI settings");
        Label status = new Label(); status.setWrapText(true);
        Runnable defaults = () -> {
            var s = AiSettings.defaults(); provider.setValue(s.provider()); url.setText(s.baseUrl()); model.setText(s.model());
            timeout.setText("60"); bytes.setText("65536"); tokens.setText("32768"); local.setSelected(true);
        };
        defaults.run();
        getChildren().addAll(new Label("AI assistant (explicit preview and Send for every request)"),
                Ui.labeled("Provider:", provider), Ui.labeled("Base URL (include /v1 for Anthropic/OpenAI):", url),
                Ui.labeled("Model ID:", model), Ui.labeled("API key (global owner-only file):", key), local,
                new FlowPane(8, 6, Ui.labeled("Timeout seconds:", timeout), Ui.labeled("Max input bytes:", bytes), Ui.labeled("Max input tokens:", tokens)),
                Ui.hint("Token cap uses a conservative UTF-8 byte upper bound plus framing reserve. No tokenizer or background calls. "
                        + "Local Ollama must use a locally installed model; a cloud-backed model may forward data. Provider pricing and retention are not known."),
                Ui.labeled("Additional project redaction expressions:", regex), save, status, allowProposals,
                Ui.hint("Off by default and for this session only. While on, the AI actor holds notes:write and requester:write, so a proposal "
                        + "you click in the AI Assistant can reach the approval dialog; you still approve each one, and it is recorded in actions.db. "
                        + "The assistant can never send traffic or change scope, policy or settings."));
        for (var f : List.of(timeout, bytes, tokens)) f.setPrefColumnCount(7);
        setDisable(true);
        Thread.ofVirtual().name("ai-settings-load").start(() -> {
            try {
                var s = AiSettingsStore.load(Engine.defaultDataDir());
                String secret = AiSettingsStore.key(Engine.defaultDataDir());
                var file = engine.projectDir().resolve("ai-redaction.txt");
                String patterns = Files.exists(file) ? Files.readString(file) : "";
                Platform.runLater(() -> {
                    provider.setValue(s.provider()); url.setText(s.baseUrl()); model.setText(s.model()); key.setText(secret);
                    timeout.setText("" + s.timeoutSeconds()); bytes.setText("" + s.maxInputBytes()); tokens.setText("" + s.maxInputTokens());
                    local.setSelected(s.localOnly()); regex.setText(patterns);
                });
            } catch (Exception e) { Platform.runLater(() -> status.setText("Unable to load AI settings; review and save the defaults.")); }
            finally { Platform.runLater(() -> setDisable(false)); }
        });
        save.setOnAction(e -> {
            try {
                var s = new AiSettings(provider.getValue(), url.getText().strip(), model.getText().strip(), Integer.parseInt(timeout.getText()),
                        Integer.parseInt(bytes.getText()), Integer.parseInt(tokens.getText()), local.isSelected());
                String secret = key.getText().strip(),expressions = regex.getText();
                new com.harpoon.ai.AiRedactor(expressions.lines().toList());
                setDisable(true);
                Thread.ofVirtual().name("ai-settings-save").start(() -> {
                    try {
                        AiSettingsStore.save(Engine.defaultDataDir(), s, secret);
                        Files.writeString(engine.projectDir().resolve("ai-redaction.txt"), expressions);
                        Platform.runLater(() -> status.setText("AI settings saved. No request sent."));
                    } catch (Exception ex) { Platform.runLater(() -> status.setText("Unable to save AI settings.")); }
                    finally { Platform.runLater(() -> setDisable(false)); }
                });
            } catch (Exception ex) { status.setText("Invalid settings. Check URL, model, numeric limits and redaction expressions."); }
        });
    }
}
