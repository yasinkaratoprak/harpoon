package com.harpoon.archive;

import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.*;

/** Project-local rotation. Only archives created by this manager are eligible for pruning. */
public final class ProjectBackups {
    private final Path project;
    private volatile int keep;
    public ProjectBackups(Path project) throws IOException {
        this.project = project;
        Properties properties = new Properties(); Path config = project.resolve("backup.properties");
        if (Files.isRegularFile(config, LinkOption.NOFOLLOW_LINKS)) try (var in = Files.newInputStream(config)) { properties.load(in); }
        try { keep = Integer.parseInt(properties.getProperty("keepLast", "5")); } catch (NumberFormatException ex) { keep = 5; }
        if (keep < 1 || keep > 50) keep = 5;
    }
    public int keepLast() { return keep; }
    public synchronized void setKeepLast(int number) throws IOException {
        if (number < 1 || number > 50) throw new IllegalArgumentException("Keep 1–50 backups");
        Path temp = Files.createTempFile(project, ".backup-settings-", ".tmp");
        try {
            Files.writeString(temp, "keepLast=" + number + "\n");
            Files.move(temp, project.resolve("backup.properties"), StandardCopyOption.REPLACE_EXISTING); keep = number;
        } finally { Files.deleteIfExists(temp); }
    }
    public synchronized Path create() throws IOException {
        Path directory = project.resolve("backups");
        if (Files.isSymbolicLink(directory)) throw new IOException("Backup folder cannot be a symlink");
        Files.createDirectories(directory);
        try { Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------")); } catch (UnsupportedOperationException ignored) { }
        String name = "backup-" + new java.time.format.DateTimeFormatterBuilder().appendInstant(9).toFormatter().format(Instant.now()).replace(':', '-') + "-" + UUID.randomUUID() + ".harpoonproj";
        Path output = directory.resolve(name); ProjectArchiver.export(project, output, null);
        List<Path> ours;
        try (var files = Files.list(directory)) {
            ours = files.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) && p.getFileName().toString()
                    .matches("backup-\\d{4}-\\d{2}-\\d{2}T.*-[0-9a-f-]{36}\\.harpoonproj")).sorted(Comparator.comparing(p -> p.getFileName().toString(), Comparator.reverseOrder())).toList();
        }
        for (int i = keep; i < ours.size(); i++) Files.delete(ours.get(i));
        return output;
    }
}
