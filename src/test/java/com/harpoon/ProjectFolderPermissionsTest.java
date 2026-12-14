package com.harpoon;

import com.harpoon.core.HistoryStore;
import com.harpoon.core.RewriteRule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A project folder is readable by its owner only. */
class ProjectFolderPermissionsTest {

    /** SR-07: the project folder holds captured credentials in plain text. */
    @Test
    void aProjectFolderIsOwnerOnly(@TempDir Path dir) throws Exception {
        if (!dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return;
        }
        Path fresh = dir.resolve("new-project");
        new HistoryStore(fresh.resolve("history.db")).close();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(fresh)));

        Path existing = Files.createDirectory(dir.resolve("old-project"), PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwxr-xr-x")));
        new HistoryStore(existing.resolve("history.db")).close();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(existing)),
                "an existing project is tightened when it is opened");
    }
}
