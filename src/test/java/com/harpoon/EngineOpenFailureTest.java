package com.harpoon;

import com.harpoon.core.DiagnosticsLogger;
import com.harpoon.core.Engine;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** An engine whose constructor throws cannot be closed by anyone, so it must give back what it had opened. */
class EngineOpenFailureTest {
    @TempDir
    Path dir;

    @BeforeEach
    void closeTheSharedLog() {
        DiagnosticsLogger.close();
    }

    @Test
    void aCorruptHistoryDatabaseLeavesNoLogOpen() throws Exception {
        Path project = Files.createDirectories(dir.resolve("project"));
        Files.writeString(project.resolve("history.db"), "this is not a database, it only has the right name\n".repeat(50));

        assertThrows(Exception.class, () -> new Engine(dir.resolve("global"), project, e -> { }));

        assertLogClosed();
        // the user sets the broken file aside and opens the project again
        Files.move(project.resolve("history.db"), project.resolve("history.db.broken"));
        assertDoesNotThrow(() -> new Engine(dir.resolve("global"), project, e -> { }).close());
        assertLogClosed();
    }

    @Test
    void aFailureInTheLastStepClosesTheHistoryAndTheLog() throws Exception {
        Path project = Files.createDirectories(dir.resolve("project"));
        Files.writeString(project.resolve("backup.properties"), "keepLast=\\u00zz\n"); // a malformed escape: load() throws
        Set<Thread> before = historyWriters();

        assertThrows(IllegalArgumentException.class, () -> new Engine(dir.resolve("global"), project, e -> { }));

        Set<Thread> left = historyWriters();
        left.removeAll(before);
        for (Thread t : left) {
            t.join(5_000);
        }
        left.removeIf(t -> !t.isAlive());
        assertEquals(Set.of(), left, "the history writer of the failed engine still runs");
        assertLogClosed();
    }

    private static Set<Thread> historyWriters() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().equals("history-writer")).collect(Collectors.toSet());
    }

    private void assertLogClosed() {
        assertFalse(Files.exists(dir.resolve("global/logs/harpoon.log.0.lck")), "the diagnostics log is still open");
    }
}
