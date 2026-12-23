package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Which extension source files the owner of <em>this computer</em> approved, as (path, SHA-256) pairs kept outside
 * every project: an owner-only file in the Harpoon data folder ({@value #FILE_NAME}).
 *
 * <p>A project's {@code extensions.json} travels with the project folder (handed over, restored from an archive,
 * opened from a shared drive), so the hash it stores only proves that the manifest matches the file, not that
 * anyone here agreed to run it. {@link ExtensionManager#restore()} therefore compiles an entry only when this
 * store has the same path and hash; an approval is recorded when the user loads or re-approves a file.
 */
public final class ExtensionApprovals {

    public static final String FILE_NAME = "extension-approvals.txt";

    /** Approvals that last as long as this process (no data folder: tests, tools). */
    private static final ExtensionApprovals PROCESS = new ExtensionApprovals(null);

    private final Path file;
    private final Set<String> approved = ConcurrentHashMap.newKeySet();

    private ExtensionApprovals(Path file) {
        this.file = file;
    }

    /** Reads {@code file} (missing or unreadable = nothing approved) and saves new approvals back to it. */
    public static ExtensionApprovals at(Path file) {
        ExtensionApprovals a = new ExtensionApprovals(file);
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (!line.isBlank()) {
                        a.approved.add(line.strip());
                    }
                }
            } catch (IOException | RuntimeException e) {
                // unreadable: nothing is approved, the user is asked again
            }
        }
        return a;
    }

    public static ExtensionApprovals inMemory() {
        return new ExtensionApprovals(null);
    }

    /** Shared by every manager that was not given a store; forgotten when the process ends. */
    static ExtensionApprovals processWide() {
        return PROCESS;
    }

    public boolean isApproved(Path source, String sha256) {
        String k = key(source, sha256);
        return k != null && approved.contains(k);
    }

    public synchronized void approve(Path source, String sha256) {
        String k = key(source, sha256);
        if (k == null || !approved.add(k) || file == null) {
            return;
        }
        try {
            String text = String.join("\n", new TreeSet<>(approved)) + "\n";
            CertAuthority.writePrivate(file, text.getBytes(StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            // not saved: the approval still holds for this session and is asked for again next time
        }
    }

    private static String key(Path source, String sha256) {
        if (source == null || sha256 == null || sha256.isBlank()) {
            return null;
        }
        String path = source.toAbsolutePath().normalize().toString();
        if (path.indexOf('\n') >= 0 || path.indexOf('\r') >= 0) {
            return null;    // one approval per line; such a path is never approved
        }
        return sha256 + " " + path;
    }
}
