package com.harpoon.ui;

import com.harpoon.core.CapturePolicy;
import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TitledPane;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Kayıt modu göstergesi ve Settings'teki kayıt modu denetimi (gerçek JavaFX, başsız platform). */
@Tag("ui")
class CaptureIndicatorUiTest {

    @TempDir
    static Path tmp;

    private static Engine engine;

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
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterAll
    static void shutdown() throws Exception {
        engine.close();
    }

    @Test
    void indicatorReflectsTheCurrentCaptureModeAndScope() throws Exception {
        CapturePolicy policy = new CapturePolicy();
        com.harpoon.core.Scope scope = new com.harpoon.core.Scope();
        CaptureIndicator indicator = fx(() -> new CaptureIndicator(policy, scope));
        Label label = (Label) indicator.getChildren().get(0);

        assertEquals("Recording: all traffic", fx(label::getText));
        assertTrue(fx(() -> label.getStyleClass().contains("status-ok")));
        assertFalse(fx(() -> label.getStyleClass().contains("status-warn")));

        // The mode is changed off the FX thread (as a background caller would); the label still follows.
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        fx(() -> null);
        assertTrue(fx(label::getText).startsWith("Recording: in-scope traffic only"), fx(label::getText));
        assertTrue(fx(label::getText).contains("scope is empty"), "an empty scope must be called out");
        assertTrue(fx(() -> label.getStyleClass().contains("status-warn")));
        assertFalse(fx(() -> label.getStyleClass().contains("status-ok")));

        scope.add("example.com");
        fx(() -> {
            indicator.refresh();
            return null;
        });
        assertTrue(fx(label::getText).contains("out-of-scope requests are not saved"), fx(label::getText));
        assertFalse(fx(label::getText).contains("scope is empty"));

        policy.setMode(CapturePolicy.Mode.ALL);
        fx(() -> null);
        assertEquals("Recording: all traffic", fx(label::getText));
        assertTrue(fx(() -> label.getStyleClass().contains("status-ok")));
    }

    @Test
    void indicatorTextIsNotTruncatedAtTheMinimumWindowWidthInBothThemes() throws Exception {
        CapturePolicy policy = new CapturePolicy();
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        CaptureIndicator indicator = fx(() -> new CaptureIndicator(policy, new com.harpoon.core.Scope()));
        Label label = (Label) indicator.getChildren().get(0);
        Stage stage = fx(() -> {
            Stage s = new Stage();
            s.setScene(new Scene(indicator, 960, 40));
            s.show();
            return s;
        });
        try {
            for (Theme theme : Theme.values()) {
                fx(() -> {
                    theme.applyTo(stage.getScene());
                    indicator.applyCss();
                    indicator.layout();
                    return null;
                });
                Thread.sleep(80);
                // The longest text (restricted mode with an empty scope) has to fit the narrowest window.
                double width = fx(label::getWidth);
                double needed = fx(() -> label.prefWidth(-1));
                assertTrue(width + 2 >= needed, theme + ": indicator is truncated: width=" + width + " needs=" + needed);
            }
        } finally {
            fx(() -> {
                stage.hide();
                return null;
            });
        }
    }

    @Test
    void settingsControlShowsAndChangesTheCaptureMode() throws Exception {
        engine.capture.setMode(CapturePolicy.Mode.ALL);
        SettingsTab tab = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        ComboBox<?> combo = captureCombo(tab);
        assertEquals(CapturePolicy.Mode.ALL, fx(combo::getValue));

        fx(() -> {
            combo.getSelectionModel().select(CapturePolicy.Mode.IN_SCOPE_ONLY.ordinal());
            return null;
        });
        assertEquals(CapturePolicy.Mode.IN_SCOPE_ONLY, engine.capture.mode(), "the setting applies immediately");

        // A tab built later (e.g. after reopening the project) starts on the persisted mode.
        SettingsTab again = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        assertEquals(CapturePolicy.Mode.IN_SCOPE_ONLY, fx(captureCombo(again)::getValue));
        @SuppressWarnings("unchecked")
        var converter = (javafx.util.StringConverter<Object>) captureCombo(again).getConverter();
        assertEquals("Record all traffic", converter.toString(CapturePolicy.Mode.ALL));
        assertEquals("Record in-scope traffic only", converter.toString(CapturePolicy.Mode.IN_SCOPE_ONLY));

        engine.capture.setMode(CapturePolicy.Mode.ALL);
    }

    // ---- yardımcılar ----

    private static ComboBox<?> captureCombo(SettingsTab tab) throws Exception {
        return fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof ComboBox<?> c && c.getItems().contains(CapturePolicy.Mode.ALL))
                .map(n -> (ComboBox<?>) n).findFirst()
                .orElseThrow(() -> new AssertionError("no capture mode combo")));
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(20, TimeUnit.SECONDS);
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(Node n, List<Node> out) {
        out.add(n);
        // ScrollPane/SplitPane/TitledPane içerikleri skin oluşmadan alt düğüm olarak görünmez; ayrıca gezilir.
        if (n instanceof SplitPane sp) {
            sp.getItems().forEach(c -> collect(c, out));
        } else if (n instanceof ScrollPane sc && sc.getContent() != null) {
            collect(sc.getContent(), out);
        } else if (n instanceof TitledPane tp && tp.getContent() != null) {
            collect(tp.getContent(), out);
        }
        if (n instanceof Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collect(c, out);
            }
        }
    }
}
