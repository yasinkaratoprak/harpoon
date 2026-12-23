package com.harpoon.archive;

import com.harpoon.core.Json;
import com.fasterxml.jackson.databind.JsonNode;
import org.sqlite.SQLiteConnection;
import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.*;
import java.sql.*;
import java.time.Instant;
import java.util.*;
import java.util.zip.*;

/** Portable snapshots. Files are discovered, symlinks are refused, and restore is staged before publication. */
public final class ProjectArchiver {
    public static final String RESTORED_MARKER = ".harpoon-restored";
    public static final int MAX_FILES = 10000;
    public static final long MAX_TOTAL = 2L * 1024 * 1024 * 1024;
    public static final long MAX_FILE = 1024L * 1024 * 1024;
    public static final long MAX_ARCHIVE = 1024L * 1024 * 1024;
    public record FileInfo(String path, long size, String sha256, Integer sqliteUserVersion) { }
    public record Preview(boolean encrypted, String createdAt, List<FileInfo> files) {
        public Preview { files = List.copyOf(files); }
        public long totalSize() { return files.stream().mapToLong(FileInfo::size).sum(); }
    }
    private ProjectArchiver() { }
    public static void export(Path project, Path archive, char[] password) throws IOException {
        project = project.toRealPath(); archive = archive.toAbsolutePath().normalize();
        Files.createDirectories(archive.getParent());
        archive = archive.getParent().toRealPath().resolve(archive.getFileName());
        if (archive.startsWith(project) && !archive.startsWith(project.resolve("backups")))
            throw new IOException("Export outside the project folder (automatic backups use backups/)");
        Files.createDirectories(archive.getParent());
        Path stage = Files.createTempDirectory("harpoon-snapshot-");
        Path zip = Files.createTempFile(archive.getParent(), ".harpoon-", ".tmp");
        Path output = Files.createTempFile(archive.getParent(), ".harpoon-", ".tmp");
        char[] secret = password == null ? null : password.clone();
        try {
            List<Path> discovered = discover(project, secret != null && secret.length > 0);
            refuseCaseOnlyDuplicates(project, discovered);
            Set<Path> databases = new HashSet<>();
            for (Path p : discovered) if (sqlite(p)) databases.add(p);
            discovered.removeIf(p -> sidecar(p, databases));
            requireWithinLimits(discovered, databases);
            List<FileInfo> files = new ArrayList<>(); long total = 0;
            for (Path source : discovered) {
                String name = project.relativize(source).toString().replace(File.separatorChar, '/'); validatePath(name);
                Path dest = stage.resolve(name); Files.createDirectories(dest.getParent());
                Integer schema = null;
                if (databases.contains(source)) schema = snapshotDatabase(source, dest);
                else {
                    long size = Files.size(source); if (size > MAX_FILE) throw new IOException("Project file exceeds archive size limit");
                    try (var in = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS); var out = Files.newOutputStream(dest)) { copy(in, out, MAX_FILE); }
                }
                long size = Files.size(dest); if (size > MAX_FILE) throw new IOException("Project file exceeds archive size limit"); total += size;
                if (total > MAX_TOTAL || files.size() >= MAX_FILES) throw new IOException("Project exceeds archive limits");
                files.add(new FileInfo(name, size, hash(dest), schema));
            }
            Map<String, Object> manifest = new LinkedHashMap<>();
            manifest.put("format", "harpoonproj"); manifest.put("formatVersion", 1); manifest.put("harpoonVersion", com.harpoon.HarpoonVersion.get());
            manifest.put("createdAt", Instant.now().toString()); manifest.put("files", files);
            byte[] metadata = Json.writePretty(manifest).getBytes(java.nio.charset.StandardCharsets.UTF_8); Json.parse(metadata);
            try (var out = new ZipOutputStream(Files.newOutputStream(zip))) {
                out.putNextEntry(new ZipEntry("manifest.json")); out.write(metadata); out.closeEntry();
                for (FileInfo f : files) { out.putNextEntry(new ZipEntry("project/" + f.path())); Files.copy(stage.resolve(f.path()), out); out.closeEntry(); }
            }
            if (Files.size(zip) > MAX_ARCHIVE) throw new IOException("Archive exceeds 1 GiB limit");
            if (secret != null && secret.length > 0) ArchiveCrypto.encrypt(zip, output, secret);
            else Files.copy(zip, output, StandardCopyOption.REPLACE_EXISTING);
            Files.move(output, archive, StandardCopyOption.REPLACE_EXISTING);
        } finally { if (secret != null) Arrays.fill(secret, '\0'); removeTree(stage); Files.deleteIfExists(zip); Files.deleteIfExists(output); }
    }
    private static boolean sidecar(Path file, Set<Path> databases) {
        String filename = file.getFileName().toString();
        for (String suffix : List.of("-wal", "-shm", "-journal")) if (filename.endsWith(suffix)
                && databases.contains(file.resolveSibling(filename.substring(0, filename.length() - suffix.length())))) return true;
        return false;
    }
    /** Refuses a project above the limits before gigabytes of it are copied; the copies are checked again. */
    private static void requireWithinLimits(List<Path> sources, Set<Path> databases) throws IOException {
        if (sources.size() > MAX_FILES) throw new IOException("Project exceeds archive limits");
        long total = 0;
        for (Path source : sources) {
            long size = databases.contains(source) ? databaseSize(source) : Files.size(source);
            if (size > MAX_FILE) throw new IOException("Project file exceeds archive size limit");
            total += size;
            if (total > MAX_TOTAL) throw new IOException("Project exceeds archive limits");
        }
    }
    /** The size of a snapshot of {@code source}: its pages, those still in the WAL included. */
    private static long databaseSize(Path source) throws IOException {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + source); Statement s = connection.createStatement()) {
            s.execute("PRAGMA busy_timeout=10000");
            long pages;
            try (ResultSet r = s.executeQuery("PRAGMA page_count")) { pages = r.next() ? r.getLong(1) : 0; }
            try (ResultSet r = s.executeQuery("PRAGMA page_size")) { return r.next() ? pages * r.getLong(1) : 0; }
        } catch (SQLException ex) { throw new IOException("Unable to snapshot project SQLite database", ex); }
    }
    /** Top-level folder of browser session snapshots: session secrets, left out of unencrypted exports. */
    public static final String SENSITIVE_DIR = "browser-state";

    private static List<Path> discover(Path project, boolean includeSensitive) throws IOException {
        List<Path> files = new ArrayList<>();
        Files.walkFileTree(project, new SimpleFileVisitor<>() {
            @Override public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (dir.equals(project) || !dir.getParent().equals(project)) return FileVisitResult.CONTINUE;
                String name = dir.getFileName().toString();
                if (name.equalsIgnoreCase("backups")) return FileVisitResult.SKIP_SUBTREE;
                return !includeSensitive && name.equalsIgnoreCase(SENSITIVE_DIR) ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult visitFile(Path path, BasicFileAttributes attrs) throws IOException {
                if (!attrs.isRegularFile() || attrs.isSymbolicLink()) throw new IOException("Project contains a symlink or special file");
                files.add(path); if (files.size() > MAX_FILES * 2) throw new IOException("Too many project files"); return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.comparing(Path::toString)); return files;
    }
    /** Restore refuses such names (Windows and macOS would merge the files), so an archive of them would be useless. */
    private static void refuseCaseOnlyDuplicates(Path project, List<Path> files) throws IOException {
        Map<String, String> seen = new HashMap<>();
        for (Path file : files) {
            String name = project.relativize(file).toString().replace(File.separatorChar, '/');
            String other = seen.put(name.toLowerCase(Locale.ROOT), name);
            if (other != null) throw new IOException("Project files differ only in upper/lower case and could not be restored; rename one: " + other + ", " + name);
        }
    }
    private static boolean sqlite(Path file) throws IOException {
        try (var in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            return Arrays.equals(in.readNBytes(16), "SQLite format 3\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }
    }
    private static int snapshotDatabase(Path source, Path dest) throws IOException {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + source); Statement s = connection.createStatement()) {
            s.execute("PRAGMA busy_timeout=10000");
            // One read transaction for the whole copy: without it every commit of the running project starts the backup
            // over, so under steady traffic it would never finish. In WAL mode it does not hold up the project's writes
            // (a checkpoint would, and is not needed: the transaction reads the WAL too).
            s.execute("BEGIN");
            try (ResultSet r = s.executeQuery("SELECT COUNT(*) FROM sqlite_master")) { r.next(); }
            int code = ((SQLiteConnection) connection).getDatabase().backup("main", dest.toString(), null, 100, 100, 256);
            if (code != 0) throw new SQLException("SQLite backup failed");
            try (Connection snapshot = DriverManager.getConnection("jdbc:sqlite:" + dest); Statement check = snapshot.createStatement()) {
                try (ResultSet r = check.executeQuery("PRAGMA quick_check")) { if (!r.next() || !"ok".equals(r.getString(1))) throw new SQLException("Snapshot integrity failed"); }
                try (ResultSet r = check.executeQuery("PRAGMA user_version")) { return r.next() ? r.getInt(1) : 0; }
            }
        } catch (SQLException ex) { throw new IOException("Unable to snapshot project SQLite database", ex); }
    }
    /** Owns verified temporary files; the preview and publication use the same immutable staged content. */
    public static final class PreparedRestore implements AutoCloseable {
        private Path stage;
        private final Preview preview;
        private PreparedRestore(Path stage, Preview preview) { this.stage = stage; this.preview = preview; }
        public Preview preview() { return preview; }
        public synchronized void restore(Path destination, boolean replaceConfirmed) throws IOException {
            if (stage == null) throw new IOException("Restore already closed or completed");
            Path dest = destination.toAbsolutePath().normalize();
            if (dest.getParent() == null) throw new IOException("Cannot restore to filesystem root");
            if (Files.isSymbolicLink(dest)) throw new IOException("Symlink destination is not allowed");
            Files.createDirectories(dest.getParent());
            dest = dest.getParent().toRealPath().resolve(dest.getFileName());
            if (Files.exists(dest) && !Files.isDirectory(dest, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Destination is not a directory");
            if (Files.exists(dest) && nonEmpty(dest)) {
                if (!replaceConfirmed) throw new IOException("Destination is not empty; explicit replacement confirmation required");
                new ProjectBackups(dest).create();
            }
            Files.createDirectories(dest.getParent());
            Path ready = Files.createTempDirectory(dest.getParent(), ".harpoon-restore-");
            Path previous = null;
            try {
                for (FileInfo f : preview.files()) {
                    Path source = stage.resolve(f.path());
                    if (!hash(source).equals(f.sha256())) throw new IOException("Staged archive changed");
                    Path output = ready.resolve(f.path()); Files.createDirectories(output.getParent()); Files.copy(source, output);
                }
                Files.writeString(ready.resolve(RESTORED_MARKER), "Restored archive: automatic extension loading is disabled. Review project settings before use.\n");
                if (Files.exists(dest)) {
                    previous = dest.resolveSibling(".harpoon-replaced-" + UUID.randomUUID());
                    Files.move(dest, previous);
                }
                try { Files.move(ready, dest); }
                catch (IOException ex) { if (previous != null) Files.move(previous, dest); throw ex; }
                // Keep the old destination for explicit recovery instead of silently deleting its files.
                removeTree(stage); stage = null;
            } finally { removeTree(ready); }
        }
        @Override public synchronized void close() throws IOException { if (stage != null) { removeTree(stage); stage = null; } }
    }
    public static PreparedRestore prepareRestore(Path archive, char[] password) throws IOException {
        if (Files.size(archive) > MAX_ARCHIVE) throw new IOException("Archive exceeds 1 GiB limit");
        Path stage = Files.createTempDirectory("harpoon-import-"); Path zip = archive;
        Path decoded = null; boolean success = false;
        char[] secret = password == null ? null : password.clone();
        try {
            boolean encrypted = ArchiveCrypto.encrypted(archive);
            if (encrypted) { decoded = Files.createTempFile("harpoon-decrypted-", ".zip"); ArchiveCrypto.decrypt(archive, decoded, secret); zip = decoded; }
            Map<String, Path> extracted = new TreeMap<>(); long total = 0; byte[] manifest = null;
            Set<String> seen = new HashSet<>();
            try (var input = new ZipInputStream(Files.newInputStream(zip))) {
                ZipEntry entry;
                while ((entry = input.getNextEntry()) != null) {
                    String name = entry.getName(); validatePath(name);
                    if (!seen.add(name.toLowerCase(Locale.ROOT))) throw new IOException("Duplicate archive path");
                    if (entry.isDirectory()) throw new IOException("Unexpected directory entry");
                    if (name.equals("manifest.json")) {
                        var out = new ByteArrayOutputStream(); copy(input, out, Json.MAX_BYTES); manifest = out.toByteArray();
                    } else {
                        if (!name.startsWith("project/")) throw new IOException("Unexpected archive entry");
                        String relative = name.substring(8); validatePath(relative);
                        Path output = stage.resolve(relative).normalize();
                        if (!output.startsWith(stage)) throw new IOException("Unsafe archive path");
                        Files.createDirectories(output.getParent());
                        long size;
                        try (var out = Files.newOutputStream(output, StandardOpenOption.CREATE_NEW)) { size = copy(input, out, Math.min(MAX_FILE, MAX_TOTAL - total)); }
                        total += size; extracted.put(relative, output);
                        if (extracted.size() > MAX_FILES) throw new IOException("Too many archive entries");
                    }
                    input.closeEntry();
                }
            }
            if (manifest == null) throw new IOException("Missing manifest.json");
            JsonNode root;
            try { root = Json.parse(manifest); } catch (IllegalArgumentException ex) { throw new IOException("Invalid archive manifest"); }
            if (!root.path("format").asText().equals("harpoonproj") || !root.path("formatVersion").isIntegralNumber()
                    || root.path("formatVersion").intValue() != 1 || !root.path("harpoonVersion").isTextual() || !root.path("files").isArray()) throw new IOException("Unsupported archive manifest");
            String created = root.path("createdAt").asText();
            try { Instant.parse(created); } catch (RuntimeException ex) { throw new IOException("Invalid manifest timestamp"); }
            List<FileInfo> files = new ArrayList<>(); Set<String> listed = new HashSet<>();
            for (JsonNode file : root.path("files")) {
                if (!file.path("path").isTextual() || !file.path("sha256").isTextual() || !file.path("size").isIntegralNumber()
                        || !file.path("size").canConvertToLong()) throw new IOException("Invalid file manifest");
                String name = file.path("path").asText(); validatePath(name); long size = file.path("size").longValue();
                Path extractedFile = extracted.get(name); String sha = file.path("sha256").asText();
                if (!listed.add(name) || extractedFile == null || size < 0 || Files.size(extractedFile) != size
                        || !sha.matches("[0-9a-f]{64}") || !hash(extractedFile).equals(sha)) throw new IOException("Archive file hash, size or manifest mismatch");
                Integer schema = file.path("sqliteUserVersion").isIntegralNumber() ? file.path("sqliteUserVersion").intValue() : null;
                files.add(new FileInfo(name, size, sha, schema));
            }
            if (listed.size() != extracted.size()) throw new IOException("Archive contains unlisted files");
            files.sort(Comparator.comparing(FileInfo::path)); success = true;
            return new PreparedRestore(stage, new Preview(encrypted, created, files));
        } finally {
            if (secret != null) Arrays.fill(secret, '\0'); if (decoded != null) Files.deleteIfExists(decoded); if (!success) removeTree(stage);
        }
    }
    public static Preview restore(Path archive, Path destination, char[] password, boolean replaceConfirmed) throws IOException {
        try (var prepared = prepareRestore(archive, password)) { Preview preview = prepared.preview(); prepared.restore(destination, replaceConfirmed); return preview; }
    }
    public static boolean encrypted(Path archive) throws IOException { return ArchiveCrypto.encrypted(archive); }
    private static void validatePath(String name) throws IOException {
        if (name.isEmpty() || name.length() > 512 || name.startsWith("/") || name.contains("\\") || name.contains(":")
                || name.chars().anyMatch(c -> c < 32) || name.endsWith(".") || name.endsWith(" ")) throw new IOException("Unsafe archive path");
        for (String segment : name.split("/", -1)) if (segment.isEmpty() || segment.equals(".") || segment.equals("..") || segment.endsWith(".") || segment.endsWith(" ")
                || segment.matches("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\..*)?")) throw new IOException("Unsafe archive path");
        if (name.equals("manifest.json") || name.startsWith("project/")) return;
        if (name.equals("backups") || name.startsWith("backups/")) throw new IOException("Nested backups are not allowed");
    }
    private static boolean nonEmpty(Path dir) throws IOException { try (var stream = Files.list(dir)) { return stream.findAny().isPresent(); } }
    private static long copy(InputStream in, OutputStream out, long limit) throws IOException {
        byte[] buffer = new byte[65536]; long total = 0; int n;
        while ((n = in.read(buffer)) >= 0) { total += n; if (total > limit) throw new IOException("Archive exceeds expanded size limits"); out.write(buffer, 0, n); }
        return total;
    }
    public static String hash(Path file) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (var in = new DigestInputStream(Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS), digest)) { in.transferTo(OutputStream.nullOutputStream()); }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException ex) { throw new AssertionError(ex); }
    }
    public static void removeTree(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return;
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override public FileVisitResult visitFile(Path file, BasicFileAttributes a) throws IOException { Files.delete(file); return FileVisitResult.CONTINUE; }
            @Override public FileVisitResult postVisitDirectory(Path dir, IOException ex) throws IOException { if (ex != null) throw ex; Files.delete(dir); return FileVisitResult.CONTINUE; }
        });
    }
}
