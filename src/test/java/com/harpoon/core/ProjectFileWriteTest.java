package com.harpoon.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Project files are replaced in one step, so a crash or a full disk cannot leave half a file behind. */
class ProjectFileWriteTest {
    @TempDir
    Path dir;

    private interface Write {
        void to(Path file) throws Exception;
    }

    /** A second hard link shows whether the old file was rewritten in place or replaced by a finished new one. */
    private void assertReplaced(String name, Write write) throws Exception {
        Path file = dir.resolve(name);
        Files.writeString(file, "old content");
        Path link = Files.createLink(dir.resolve(name + ".link"), file);
        write.to(file);
        assertEquals("old content", Files.readString(link), name + " was overwritten in place");
        assertTrue(Files.size(file) > 0);
        try (var files = Files.list(dir)) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().endsWith(".tmp")), "no temp file may stay behind");
        }
    }

    @Test
    void linesAndJsonReplaceTheOldFile() throws Exception {
        assertReplaced("scope.txt", f -> TextLines.write(f, List.of("app.test")));
        assertEquals("app.test\n", Files.readString(dir.resolve("scope.txt")));
        assertReplaced("wstg.json", f -> Json.writePretty(f, Map.of("a", 1)));
        assertReplaced("capture.txt", f -> CapturePolicy.loadOrCreate(f).setMode(CapturePolicy.Mode.IN_SCOPE_ONLY));
        assertReplaced(InterceptManager.FILE_NAME, f -> {
            InterceptManager intercept = new InterceptManager();
            intercept.save(f);
            intercept.shutdown();
        });
        assertReplaced(EnvironmentStore.JSON_FILE, f -> {
            EnvironmentStore store = EnvironmentStore.open(dir);
            store.put(new EnvironmentStore.Environment("dev", List.of()));
            store.flush();
        });
    }

    @Test
    void aFailedSaveIsLogged() throws Exception {
        Path notAFolder = Files.writeString(dir.resolve("file"), "x");
        Path target = notAFolder.resolve("project.txt");
        List<String> logged = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord r) {
                logged.add(r.getLoggerName());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger("com.harpoon.core");
        logger.addHandler(handler);
        try {
            new Scope().save(target);   // nothing to save and no file: stays quiet
            Scope scope = new Scope();
            scope.add("app.test");
            scope.save(target);
            Annotations.loadOrCreate(null).save(target);
            Notebook.loadOrCreate(null).save(target);
            SavedFilters.loadOrCreate(null).save(target);
            new RewriteRules().save(target);
            new SessionRules().save(target);
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(List.of("Scope", "Annotations", "Notebook", "SavedFilters", "RewriteRules", "SessionRules"),
                logged.stream().map(n -> n.substring(n.lastIndexOf('.') + 1)).toList());
    }
}
