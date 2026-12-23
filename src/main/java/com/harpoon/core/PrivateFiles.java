package com.harpoon.core;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/**
 * Owner-only files and directories for secrets (keys, passwords, history). Kept free of Netty and
 * JavaFX so that the standalone OOB collector can use it too.
 */
final class PrivateFiles {

    private static final Set<PosixFilePermission> OWNER_FILE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OWNER_DIR = PosixFilePermissions.fromString("rwx------");
    /** Windows has no POSIX permissions; there the user profile's own ACLs are relied on. */
    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    private PrivateFiles() {
    }

    /**
     * Writes a file that only its owner can read, atomically: a 600 temp file in the same
     * directory is written in full and then moved over the target. The file is never readable by
     * others, not even briefly, and a full disk or an interrupted write leaves the old file intact.
     */
    static void writePrivate(Path file, byte[] data) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            createPrivateDir(parent);
        }
        replace(file, data);
    }

    /** The write of {@link #writePrivate} without touching the folder, which must exist. */
    static void replace(Path file, byte[] data) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        Path tmp = createTempPrivateFile(parent != null ? parent : Path.of("."), file.getFileName().toString());
        boolean moved = false;
        try {
            restrict(tmp, OWNER_FILE);
            Files.write(tmp, data);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            restrict(file, OWNER_FILE);
        } finally {
            if (!moved) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // best effort: the temp file is owner-only anyway
                }
            }
        }
    }

    private static Path createTempPrivateFile(Path dir, String prefix) throws IOException {
        if (POSIX) {
            try {
                return Files.createTempFile(dir, prefix + ".", ".tmp", PosixFilePermissions.asFileAttribute(OWNER_FILE));
            } catch (UnsupportedOperationException ignored) {
                // file system without POSIX attributes: fall back to a plain temp file
            }
        }
        return Files.createTempFile(dir, prefix + ".", ".tmp");
    }

    /** Creates the directory with 700 permissions, or tightens an existing one to 700. */
    static void createPrivateDir(Path dir) throws IOException {
        if (Files.isDirectory(dir)) {
            restrict(dir, OWNER_DIR);
            return;
        }
        if (POSIX) {
            try {
                Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(OWNER_DIR));
                restrict(dir, OWNER_DIR);
                return;
            } catch (UnsupportedOperationException ignored) {
                // POSIX not supported after all; use the plain path below
            }
        }
        Files.createDirectories(dir);
    }

    /** Owner read/write only (600) where POSIX permissions exist; e.g. re-tightens a secret file before reading it. */
    static void restrictToOwner(Path file) {
        restrict(file, OWNER_FILE);
    }

    /** Applies the permissions on POSIX file systems; skipped silently elsewhere. */
    private static void restrict(Path path, Set<PosixFilePermission> perms) {
        if (!POSIX) {
            return;
        }
        try {
            PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
            if (view != null) {
                view.setPermissions(perms);
            }
        } catch (UnsupportedOperationException | IOException ignored) {
            // an exotic file system that refuses permissions is not worth stopping the app for
        }
    }

    /** Renames a file whose content is damaged, because the next save would write a new one in its place. */
    static void keepDamaged(Path file, org.slf4j.Logger log) {
        Path aside = file.resolveSibling(file.getFileName() + ".corrupt-" + System.currentTimeMillis());
        try {
            Files.move(file, aside);
            log.warn("{} is damaged; it was kept as {}", file, aside.getFileName());
        } catch (IOException e) {
            log.warn("{} is damaged and could not be moved aside", file, e);
        }
    }
}
