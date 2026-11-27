package com.harpoon.ui;

import com.harpoon.core.Engine;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Exercises the review and launch flow with a disposable fake executable, never a real browser. */
@Tag("ui")
class BrowserLauncherPaneUiTest {
    @Test
    void editedCommandCannotReplaceProtectedFlagsAndTrackedProfileIsCleaned(@TempDir Path tmp) throws Exception {
        assumeTrue(Files.getFileStore(tmp).supportsFileAttributeView("posix"));
        CountDownLatch up = new CountDownLatch(1);
        try { Platform.startup(up::countDown); } catch (IllegalStateException alreadyStarted) { up.countDown(); }
        assertTrue(up.await(30, TimeUnit.SECONDS));
        Platform.setImplicitExit(false);
        Path executable = tmp.resolve("fake browser");
        Files.writeString(executable, "#!/bin/sh\nexec sleep 30\n");
        Files.setPosixFilePermissions(executable, Set.of(PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE));
        int port;
        try (ServerSocket socket = new ServerSocket(0)) { port = socket.getLocalPort(); }
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            engine.startProxy("127.0.0.1", port);
            BrowserLauncherPane pane = fx(() -> new BrowserLauncherPane(engine));
            try {
                TextField path = field(pane, "executable");
                TextArea preview = field(pane, "preview");
                Label status = field(pane, "status");
                Button launch = field(pane, "launch"), close = field(pane, "close");
                fx(() -> { path.setText(executable.toString()); pane.opened(); return null; });
                waitFor(() -> fx(() -> !launch.isDisable()));
                String command = fx(preview::getText);
                assertTrue(command.startsWith(executable.toString() + "\n"));
                assertTrue(command.contains("--proxy-server=127.0.0.1:" + port));
                String profileArg = command.lines().filter(s -> s.startsWith("--user-data-dir=")).findFirst().orElseThrow();
                Path profile = Path.of(profileArg.substring("--user-data-dir=".length()));
                assertTrue(Files.isDirectory(profile));

                fx(() -> { preview.setText(command.replace("--proxy-server=127.0.0.1:" + port,
                        "--proxy-server=127.0.0.1:1")); launch.fire(); return null; });
                waitFor(() -> fx(() -> status.getText().startsWith("Launch failed:")));
                assertTrue(Files.isDirectory(profile), "failed validation keeps the plan for editing");

                fx(() -> { preview.setText(command + "\n--start-maximized"); launch.fire(); return null; });
                waitFor(() -> fx(() -> status.getText().startsWith("Browser launched")));
                assertTrue(Files.isDirectory(profile));
                fx(() -> { close.fire(); return null; });
                waitFor(() -> fx(() -> status.getText().startsWith("Tracked browsers closed.")));
                assertFalse(Files.exists(profile), "closing the tracked process removes its profile");
                assertTrue(fx(launch::isDisabled), "a consumed command cannot be launched again");
            } finally {
                fx(() -> { pane.shutdown(); return null; });
            }
        }
    }

    private static void waitFor(Callable<Boolean> condition) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.call() && System.nanoTime() < deadline) Thread.sleep(25);
        assertTrue(condition.call(), "condition was not reached in time");
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> result = new FutureTask<>(task);
        Platform.runLater(result);
        return result.get(20, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object object, String name) throws Exception {
        var f = object.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(object);
    }
}
