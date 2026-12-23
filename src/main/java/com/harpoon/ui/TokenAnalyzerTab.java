package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.RawHttp;
import com.harpoon.core.TokenAnalysis;
import com.harpoon.core.TokenAnalyzerEngine;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Aynı isteği tekrar tekrar göndererek toplanan token örneklerini (session cookie, CSRF token
 * vb.) {@link TokenAnalyzerEngine} ile analiz eder ve kaba bir Shannon entropi göstergesi sunar.
 * Kriptografik bir ispat değildir; yalnızca istatistiksel bir ön izlenim sağlar.
 */
final class TokenAnalyzerTab extends Tab {

    private final Engine engine;
    private final TextField host = new TextField();
    private final TextField port = new TextField("443");
    private final CheckBox tls = new CheckBox("HTTPS");
    private final TextArea requestArea = Ui.mono(true);
    private final TextField regexField = new TextField();
    private final TextField sampleCountField = new TextField("100");
    private final Button analyzeButton = new Button("Analyze");
    private final Button stopButton = new Button("Stop");
    private final Label progress = new Label();
    private TokenAnalyzerEngine.Handle running;
    private javafx.animation.Timeline progressTimer;
    private final Label verdictLabel = new Label();
    private final Label statsLabel = new Label();
    private final Label fipsLabel = new Label();
    private final ObservableList<TokenAnalysis.PositionStat> rows = FXCollections.observableArrayList();
    private final TableView<TokenAnalysis.PositionStat> table = new TableView<>(rows);

    TokenAnalyzerTab(Engine engine) {
        super("Token Analyzer");
        this.engine = engine;
        setClosable(false);

        host.setPrefColumnCount(20);
        port.setPrefColumnCount(5);
        tls.setSelected(true);
        regexField.setPromptText("e.g. Set-Cookie: session=([a-zA-Z0-9]+)");
        regexField.setPrefColumnCount(32);
        sampleCountField.setPrefColumnCount(5);
        verdictLabel.getStyleClass().add("verdict-label");
        analyzeButton.getStyleClass().add("button-primary");
        analyzeButton.setOnAction(a -> runAnalysis());
        stopButton.setDisable(true);
        stopButton.setOnAction(a -> {
            if (running != null) {
                running.cancel();
                stopButton.setDisable(true);
                progress.setText("Stopping…");
            }
        });

        table.getColumns().add(Ui.numeric(column("Position", 80, s -> Integer.toString(s.position()))));
        table.getColumns().add(Ui.numeric(column("Distinct Character Count", 190, s -> Integer.toString(s.distinctChars()))));
        table.getColumns().add(Ui.numeric(column("Entropy (bits/char)", 140,
                s -> String.format(Locale.ROOT, "%.3f", s.entropyBitsPerChar()))));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No entropy analysis results yet. Configure request & regex, then click Analyze."));

        HBox topBar = new HBox(8, new Label("Host:"), host, new Label("Port:"), port, tls);
        topBar.setPadding(new Insets(6));
        topBar.setAlignment(Pos.CENTER_LEFT);

        Label hint = new Label("Paste a full HTTP request; this exact request is resent for every sample "
                + "(e.g. a login endpoint that returns a new session/CSRF token each time).");
        hint.setWrapText(true);
        VBox requestBox = new VBox(6, hint, requestArea);
        VBox.setVgrow(requestArea, Priority.ALWAYS);
        requestBox.setPadding(new Insets(6));

        Label regexLabel = new Label("Token extraction regex:");
        regexLabel.setMinWidth(Region.USE_PREF_SIZE);
        regexField.setMinWidth(0);
        HBox.setHgrow(regexField, Priority.ALWAYS);
        HBox regexRow = new HBox(8, regexLabel, regexField);
        regexRow.setAlignment(Pos.CENTER_LEFT);
        HBox sampleRow = new HBox(8, new Label("Sample count:"), sampleCountField, analyzeButton, stopButton, progress);
        sampleRow.setAlignment(Pos.CENTER_LEFT);

        fipsLabel.setWrapText(true);
        VBox resultBox = new VBox(6, verdictLabel, statsLabel, fipsLabel, table);
        VBox.setVgrow(table, Priority.ALWAYS);
        VBox.setVgrow(resultBox, Priority.ALWAYS);

        VBox configBox = new VBox(10, regexRow, sampleRow, resultBox);
        configBox.setPadding(new Insets(6));

        SplitPane main = new SplitPane(requestBox, configBox);
        main.setOrientation(Orientation.HORIZONTAL);
        main.setDividerPositions(0.45);

        BorderPane root = new BorderPane(main);
        root.setTop(topBar);
        setContent(root);
    }

    private void runAnalysis() {
        int p;
        try {
            p = Integer.parseInt(port.getText().trim());
        } catch (NumberFormatException e) {
            Ui.showAlert(Alert.AlertType.ERROR, "Invalid port");
            return;
        }
        Pattern regex;
        try {
            regex = Pattern.compile(regexField.getText());
        } catch (PatternSyntaxException e) {
            Ui.showAlert(Alert.AlertType.ERROR, "Invalid regex: " + e.getMessage());
            return;
        }
        int sampleCount;
        try {
            sampleCount = Integer.parseInt(sampleCountField.getText().trim());
        } catch (NumberFormatException e) {
            sampleCount = 100;
        }
        byte[] wire;
        try {
            wire = RawHttp.fromView(requestArea.getText(), StandardCharsets.ISO_8859_1);
        } catch (RuntimeException e) {
            Ui.showAlert(Alert.AlertType.ERROR, "Failed to parse request: " + e.getMessage());
            return;
        }

        clearResult();
        analyzeButton.setDisable(true);
        stopButton.setDisable(false);
        progress.setText("Analyzing…");

        TokenAnalyzerEngine.Handle handle = TokenAnalyzerEngine.start(engine.upstreamFor(com.harpoon.core.ScopeGuard.Source.TOKEN_ANALYZER), engine.scope,
                host.getText().trim(), p, tls.isSelected(), wire, regex, sampleCount);
        running = handle;
        if (progressTimer != null) {
            progressTimer.stop();
        }
        progressTimer = new javafx.animation.Timeline(new javafx.animation.KeyFrame(
                javafx.util.Duration.millis(250),
                ev -> {
                    if (!handle.isCancelled()) {
                        progress.setText("Collected: " + handle.sent() + "/" + handle.total());
                    }
                }));
        progressTimer.setCycleCount(javafx.animation.Animation.INDEFINITE);
        progressTimer.play();

        handle.future()
                .whenComplete((result, err) -> Platform.runLater(() -> {
                    progressTimer.stop();
                    running = null;
                    analyzeButton.setDisable(false);
                    stopButton.setDisable(true);
                    progress.setText("");
                    if (err != null) {
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        if (cause instanceof java.util.concurrent.CancellationException) {
                            progress.setText("Stopped");
                            return;
                        }
                        Ui.showAlert(Alert.AlertType.ERROR, cause.getMessage());
                        return;
                    }
                    showResult(result);
                }));
    }

    private void showResult(TokenAnalysis.Result r) {
        verdictLabel.setText(verdictText(r.verdict()));
        verdictLabel.getStyleClass().removeAll("verdict-high", "verdict-medium", "verdict-low");
        verdictLabel.getStyleClass().add(verdictClass(r.verdict()));
        statsLabel.setText(String.format(Locale.ROOT,
                "Average entropy: %.3f bits/char   |   Estimated total entropy: %.1f bits   |   "
                        + "Sample count: %d   |   Token length: %d",
                r.overallEntropyBitsPerChar(), r.estimatedTotalBits(), r.sampleCount(), r.tokenLength()));
        fipsLabel.setText(fipsText(r.fips()));
        rows.setAll(r.perPosition());
    }

    /** FIPS 140-2 test summary shown under the entropy figures: one line per test, or why they did not run. */
    static String fipsText(com.harpoon.core.FipsTests.Report f) {
        if (f == null) {
            return "";
        }
        if (!f.ran()) {
            return "FIPS 140-2 tests not run: " + f.note();
        }
        StringBuilder sb = new StringBuilder(String.format(Locale.ROOT,
                "FIPS 140-2 tests (%s alphabet, first %,d of %,d bits): %s",
                f.alphabet(), com.harpoon.core.FipsTests.BLOCK_BITS, f.bitsAvailable(),
                f.allPassed() ? "all passed" : "FAILED"));
        for (com.harpoon.core.FipsTests.TestResult t : f.results()) {
            sb.append('\n').append(t.passed() ? "PASS  " : "FAIL  ").append(t.name()).append(": ").append(t.detail());
        }
        return sb.toString();
    }

    private void clearResult() {
        verdictLabel.setText("");
        verdictLabel.getStyleClass().removeAll("verdict-high", "verdict-medium", "verdict-low");
        statsLabel.setText("");
        fipsLabel.setText("");
        rows.clear();
    }

    /** Verdict metni (büyük etikette gösterilir); kriptografik bir kanıt değildir, yalnızca bir göstergedir. */
    private static String verdictText(TokenAnalysis.Verdict v) {
        return switch (v) {
            case HIGH -> "HIGH — likely random (rough indicator)";
            case MEDIUM -> "MEDIUM (rough indicator)";
            case LOW -> "LOW — may be predictable (rough indicator)";
        };
    }

    private static String verdictClass(TokenAnalysis.Verdict v) {
        return switch (v) {
            case HIGH -> "verdict-high";
            case MEDIUM -> "verdict-medium";
            case LOW -> "verdict-low";
        };
    }

    private static TableColumn<TokenAnalysis.PositionStat, String> column(
            String title, double width, Function<TokenAnalysis.PositionStat, String> f) {
        TableColumn<TokenAnalysis.PositionStat, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
