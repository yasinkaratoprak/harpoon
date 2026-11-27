package com.harpoon;

import com.harpoon.core.UpstreamProxySecretStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpstreamProxySecretStoreTest {

    @Test
    void loadReturnsEmptyStringWhenNoPasswordFileExists(@TempDir Path dir) {
        assertEquals("", UpstreamProxySecretStore.load(dir));
    }

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) {
        UpstreamProxySecretStore.save(dir, "s3cr3t-proxy-pass");
        assertEquals("s3cr3t-proxy-pass", UpstreamProxySecretStore.load(dir));
    }

    @Test
    void saveWritesFileWithOwnerOnlyPermissionsOnPosixFileSystem(@TempDir Path dir) throws Exception {
        UpstreamProxySecretStore.save(dir, "hunter2");
        Path file = UpstreamProxySecretStore.file(dir);
        assertTrue(Files.exists(file));

        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (view == null) {
            // POSIX desteklemeyen dosya sistemi (örn. Windows); izin kontrolü anlamsız, atla.
            return;
        }
        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(file);
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms);
    }

    @Test
    void savingEmptyPasswordDeletesAnyExistingFile(@TempDir Path dir) {
        UpstreamProxySecretStore.save(dir, "will-be-removed");
        assertTrue(Files.exists(UpstreamProxySecretStore.file(dir)));

        UpstreamProxySecretStore.save(dir, "");
        assertFalse(Files.exists(UpstreamProxySecretStore.file(dir)));
        assertEquals("", UpstreamProxySecretStore.load(dir));
    }

    @Test
    void savingNullPasswordDoesNotCreateFile(@TempDir Path dir) {
        UpstreamProxySecretStore.save(dir, null);
        assertFalse(Files.exists(UpstreamProxySecretStore.file(dir)));
    }

    @Test
    void saveOverwritesPreviousPassword(@TempDir Path dir) {
        UpstreamProxySecretStore.save(dir, "first-pass");
        UpstreamProxySecretStore.save(dir, "second-pass");
        assertEquals("second-pass", UpstreamProxySecretStore.load(dir));
    }

    @Test
    void saveCreatesGlobalDirIfMissing(@TempDir Path dir) {
        Path nested = dir.resolve("harpoon-global");
        assertFalse(Files.exists(nested));
        UpstreamProxySecretStore.save(nested, "pass");
        assertTrue(Files.isDirectory(nested));
        assertEquals("pass", UpstreamProxySecretStore.load(nested));
    }
}
