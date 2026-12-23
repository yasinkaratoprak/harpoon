package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.scan.ScanJob;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.stage.Window;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** The "Name (optional)" prompt is the last chance to back out of an active scan. */
@Tag("ui")
class ScanNamePromptTest {

    @TempDir
    Path tmp;

    private Engine engine;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        engine.scope.add("127.0.0.1");
        engine.scans.ready().get(30, TimeUnit.SECONDS);     // from here on a submitted job is listed at once
    }

    @AfterEach
    void close() throws Exception {
        for (ScanJob job : engine.scans.jobs()) {
            engine.scans.cancel(job.id());
        }
        engine.close();
    }

    @Test
    void cancelInTheNamePromptQueuesNothing() throws Exception {
        answerNamePrompt(prompt -> ((Button) prompt.lookupButton(ButtonType.CANCEL)).fire());
        assertEquals(List.of(), engine.scans.jobs());
    }

    @Test
    void closingTheNamePromptQueuesNothing() throws Exception {
        answerNamePrompt(prompt -> prompt.getScene().getWindow().hide());
        assertEquals(List.of(), engine.scans.jobs());
    }

    @Test
    void anEmptyNameWithOkStillQueuesTheScan() throws Exception {
        answerNamePrompt(prompt -> ((Button) prompt.lookupButton(ButtonType.OK)).fire());
        assertEquals(1, engine.scans.jobs().size());
    }

    /** Accepts the profile, then gives {@code answer} to the name prompt; returns when the whole action has ended. */
    private void answerNamePrompt(Consumer<DialogPane> answer) throws Exception {
        ScansTab scans = fx(() -> {
            ScansTab tab = new ScansTab(engine.scans);
            MainApp.groupTab("Analysis", "#d6a622", tab);
            return tab;
        });
        // Nothing listens on port 1: the scan ends with an error, which is of no interest here.
        Entry entry = new Entry(0, 0, false, "127.0.0.1", 1, "GET", "/", 200,
                "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), null, 0);
        CompletableFuture<Void> ended = new CompletableFuture<>();
        Platform.runLater(() -> {
            scans.promptAndScan(List.of(entry));
            ended.complete(null);
        });
        await("the profile dialog", () -> dialog() != null);
        fx(() -> {
            ((Button) dialog().lookupButton(ButtonType.OK)).fire();
            return null;
        });
        await("the name prompt", () -> dialog() != null && "Name (optional):".equals(dialog().getContentText()));
        fx(() -> {
            answer.accept(dialog());
            return null;
        });
        ended.get(20, TimeUnit.SECONDS);
    }

    private static DialogPane dialog() {
        for (Window w : List.copyOf(Window.getWindows())) {
            if (w.isShowing() && w.getScene() != null && w.getScene().getRoot() instanceof DialogPane d) {
                return d;
            }
        }
        return null;
    }
}
