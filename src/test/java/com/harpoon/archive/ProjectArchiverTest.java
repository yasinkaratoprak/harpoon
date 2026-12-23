package com.harpoon.archive;

import com.harpoon.core.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class ProjectArchiverTest {
    @TempDir Path temp;
    private Path project(String name) throws Exception { return Files.createDirectories(temp.resolve(name)); }
    @Test void minimalAndMaximalUnknownFilesRoundTripByteIdentically() throws Exception {
        for (boolean maximal : List.of(false, true)) {
            Path project = project(maximal ? "max" : "min");
            Files.writeString(project.resolve("scope.txt"), "example.test\n");
            if (maximal) {
                for (String name : List.of("anything.new", "nested/operations.json", "evidence/screenshot.bin", "sub/unknown-feature.dat", "manifest.json")) {
                    Path f = project.resolve(name); Files.createDirectories(f.getParent()); Files.write(f, new byte[]{0, 1, (byte)255, 10});
                }
                Files.createDirectories(project.resolve("backups")); Files.writeString(project.resolve("backups/old.harpoonproj"), "excluded");
            }
            Path archive = temp.resolve(project.getFileName() + ".harpoonproj");
            ProjectArchiver.export(project, archive, null); Path restored = temp.resolve(project.getFileName() + "-restored");
            var preview = ProjectArchiver.restore(archive, restored, null, false);
            assertFalse(preview.encrypted()); assertEquals(maximal ? 6 : 1, preview.files().size());
            for (var f : preview.files()) {
                assertArrayEquals(Files.readAllBytes(project.resolve(f.path())), Files.readAllBytes(restored.resolve(f.path())), f.path());
                assertEquals(f.sha256(), ProjectArchiver.hash(restored.resolve(f.path())));
            }
            assertTrue(Files.exists(restored.resolve(ProjectArchiver.RESTORED_MARKER))); assertFalse(Files.exists(restored.resolve("backups")));
        }
    }
    @Test void arbitraryLiveSqliteFilesIncludeCommittedWalAndSchemaVersion() throws Exception {
        Path project = project("live"); Path db = project.resolve("unknown-feature.data");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db); var s = connection.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL"); s.execute("PRAGMA wal_autocheckpoint=0");
            s.execute("PRAGMA user_version=17"); s.execute("CREATE TABLE evidence(value BLOB)");
            s.execute("INSERT INTO evidence VALUES(x'00ff01')");
            Path archive = temp.resolve("live.harpoonproj"); ProjectArchiver.export(project, archive, null);
            Path restored = temp.resolve("live-restored"); var preview = ProjectArchiver.restore(archive, restored, null, false);
            assertEquals(1, preview.files().size()); assertEquals(17, preview.files().getFirst().sqliteUserVersion());
            assertEquals(preview.files().getFirst().sha256(), ProjectArchiver.hash(restored.resolve("unknown-feature.data")));
            try (var restoredDb = DriverManager.getConnection("jdbc:sqlite:" + restored.resolve("unknown-feature.data")); var q = restoredDb.createStatement(); var r = q.executeQuery("SELECT value FROM evidence")) {
                assertTrue(r.next()); assertArrayEquals(new byte[]{0, (byte)255, 1}, r.getBytes(1));
            }
        }
    }
    @Test void aProjectThatKeepsRecordingCanBeBackedUp() throws Exception {
        Path project = project("busy"); Path db = project.resolve("history.db");
        try (var pool = Executors.newFixedThreadPool(2)) {
            var stop = new java.util.concurrent.atomic.AtomicBoolean(); var written = new CountDownLatch(20);
            try (var c = DriverManager.getConnection("jdbc:sqlite:" + db); var s = c.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL"); s.execute("PRAGMA synchronous=OFF"); s.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)");
                s.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200) INSERT INTO t(v) SELECT zeroblob(100000) FROM n");
                s.execute("PRAGMA busy_timeout=0");     // the backup must never lock the project's writes out, not even briefly
                Future<Void> traffic = pool.submit(() -> {
                    while (!stop.get()) { s.execute("INSERT INTO t(v) VALUES(zeroblob(10))"); written.countDown(); java.util.concurrent.locks.LockSupport.parkNanos(200_000); }
                    return null;
                });
                Path archive = temp.resolve("busy.harpoonproj");
                try {
                    assertTrue(written.await(20, TimeUnit.SECONDS));
                    pool.submit(() -> { ProjectArchiver.export(project, archive, null); return null; }).get(30, TimeUnit.SECONDS);
                } finally { stop.set(true); traffic.get(20, TimeUnit.SECONDS); }
                Path restored = temp.resolve("busy-restored"); ProjectArchiver.restore(archive, restored, null, false);
                try (var copy = DriverManager.getConnection("jdbc:sqlite:" + restored.resolve("history.db")); var q = copy.createStatement();
                     var r = q.executeQuery("SELECT COUNT(*), MAX(id) FROM t")) {
                    assertTrue(r.next()); assertTrue(r.getLong(1) >= 1220); assertEquals(r.getLong(2), r.getLong(1), "every entry up to one moment");
                }
            }
        }
    }
    @Test void aProjectAboveTheLimitsIsRefusedBeforeAnythingIsCopied() throws Exception {
        Path project = project("large"), damaged = project.resolve("a-damaged.db"), target = temp.resolve("large.harpoonproj");
        try (var c = DriverManager.getConnection("jdbc:sqlite:" + damaged); var s = c.createStatement()) { s.execute("CREATE TABLE t(v)"); }
        // Copying this database fails, so the message shows whether the limit was found before the first copy.
        try (var f = new java.io.RandomAccessFile(damaged.toFile(), "rw")) { f.seek(4096); f.write(new byte[4096]); }
        try (var sparse = new java.io.RandomAccessFile(project.resolve("z-large.bin").toFile(), "rw")) { sparse.setLength(ProjectArchiver.MAX_FILE + 1); }
        var refused = assertThrows(java.io.IOException.class, () -> ProjectArchiver.export(project, target, null));
        assertEquals("Project file exceeds archive size limit", refused.getMessage());
        try (var left = Files.list(temp)) { assertEquals(List.of("large"), left.map(p -> p.getFileName().toString()).toList()); }
    }
    @Test void namesThatDifferOnlyByCaseAreRefusedWhenExportingNotWhenRestoring() throws Exception {
        Path project = project("case"); Files.createDirectories(project.resolve("notes"));
        Files.writeString(project.resolve("notes/Login.txt"), "a");
        org.junit.jupiter.api.Assumptions.assumeFalse(Files.exists(project.resolve("notes/login.txt")), "needs a case-sensitive file system");
        Files.writeString(project.resolve("notes/login.txt"), "b");
        Path archive = temp.resolve("case.harpoonproj");
        IOException refused = assertThrows(IOException.class, () -> ProjectArchiver.export(project, archive, null));
        assertTrue(refused.getMessage().contains("notes/Login.txt") && refused.getMessage().contains("notes/login.txt"), refused.getMessage());
        assertFalse(Files.exists(archive));
        Files.delete(project.resolve("notes/login.txt"));
        ProjectArchiver.export(project, archive, null);
        try (var prepared = ProjectArchiver.prepareRestore(archive, null)) { assertEquals(1, prepared.preview().files().size()); }
    }
    @Test void encryptedArchivesAuthenticatePasswordAndCiphertextBeforeRestore() throws Exception {
        Path project = project("private"); Files.writeString(project.resolve("secret.txt"), "credential-data");
        Path archive = temp.resolve("private.harpoonproj"); char[] password = "long test passphrase".toCharArray();
        ProjectArchiver.export(project, archive, password); assertTrue(ProjectArchiver.encrypted(archive));
        assertThrows(java.io.IOException.class, () -> ProjectArchiver.prepareRestore(archive, "wrong".toCharArray()));
        Path destination = temp.resolve("decrypted");
        var preview = ProjectArchiver.restore(archive, destination, password, false);
        assertTrue(preview.encrypted()); assertEquals("credential-data", Files.readString(destination.resolve("secret.txt")));
        byte[] damaged = Files.readAllBytes(archive); damaged[40] ^= 1; Files.write(archive, damaged);
        assertThrows(java.io.IOException.class, () -> ProjectArchiver.restore(archive, temp.resolve("never-created"), password, false));
        assertFalse(Files.exists(temp.resolve("never-created")));
    }
    @Test void zipSlipAndCrossPlatformAliasesAreRejected() throws Exception {
        int i = 0;
        for (String path : List.of("../outside", "project/../../outside", "/absolute", "project/C:/outside", "project/a\\..\\outside", "project/a/.. /outside", "project/CON")) {
            Path archive = temp.resolve("evil-" + i++ + ".harpoonproj");
            try (var zip = new ZipOutputStream(Files.newOutputStream(archive))) { zip.putNextEntry(new ZipEntry(path)); zip.write(1); zip.closeEntry(); }
            assertThrows(java.io.IOException.class, () -> ProjectArchiver.restore(archive, temp.resolve("target"), null, false), path);
        }
        assertFalse(Files.exists(temp.resolve("outside"))); assertFalse(Files.exists(temp.resolve("target")));
    }
    @Test void modifiedOrUnlistedFilesFailAndPreviewStagesTheExactVerifiedBytes() throws Exception {
        Path project = project("verify"); Files.writeString(project.resolve("test.txt"), "original");
        Path archive = temp.resolve("verify.harpoonproj"); ProjectArchiver.export(project, archive, null);
        try (var prepared = ProjectArchiver.prepareRestore(archive, null)) {
            Path corrupted = temp.resolve("corrupt.harpoonproj");
            try (var in = new ZipInputStream(Files.newInputStream(archive)); var out = new ZipOutputStream(Files.newOutputStream(corrupted))) {
                ZipEntry e; while ((e = in.getNextEntry()) != null) {
                    out.putNextEntry(new ZipEntry(e.getName())); byte[] bytes = in.readAllBytes();
                    out.write(e.getName().equals("project/test.txt") ? "modified".getBytes() : bytes); out.closeEntry();
                }
            }
            assertThrows(java.io.IOException.class, () -> ProjectArchiver.prepareRestore(corrupted, null));
            Files.writeString(archive, "changed after preview");
            Path dest = temp.resolve("verified-restore"); prepared.restore(dest, false);
            assertEquals("original", Files.readString(dest.resolve("test.txt")));
        }
    }
    @Test void nonEmptyDestinationNeedsConfirmationAndRetainsItsBackup() throws Exception {
        Path source = project("replace-source"); Files.writeString(source.resolve("new.txt"), "new");
        Path archive = temp.resolve("replace.harpoonproj"); ProjectArchiver.export(source, archive, null);
        Path dest = project("existing"); Files.writeString(dest.resolve("old.txt"), "old");
        assertThrows(java.io.IOException.class, () -> ProjectArchiver.restore(archive, dest, null, false));
        assertEquals("old", Files.readString(dest.resolve("old.txt")));
        ProjectArchiver.restore(archive, dest, null, true); assertTrue(Files.exists(dest.resolve("new.txt")));
        try (var children = Files.list(temp)) {
            Path old = children.filter(p -> p.getFileName().toString().startsWith(".harpoon-replaced-")).findFirst().orElseThrow();
            assertEquals("old", Files.readString(old.resolve("old.txt")));
            try (var backups = Files.list(old.resolve("backups"))) { assertEquals(1, backups.count()); }
        }
    }
    @Test void rotationKeepsConfiguredNumberAndNeverNestsBackups() throws Exception {
        Path project = project("rotation"); Files.writeString(project.resolve("feature-added-later.txt"), "proof");
        var backups = new ProjectBackups(project); assertEquals(5, backups.keepLast()); backups.setKeepLast(2);
        Path last = null; for (int i = 0; i < 4; i++) last = backups.create();
        try (var files = Files.list(project.resolve("backups"))) { assertEquals(2, files.count()); }
        assertEquals(2, new ProjectBackups(project).keepLast());
        try (var preview = ProjectArchiver.prepareRestore(last, null)) {
            assertTrue(preview.preview().files().stream().noneMatch(f -> f.path().startsWith("backups/")));
            assertTrue(preview.preview().files().stream().anyMatch(f -> f.path().equals("feature-added-later.txt")));
        }
    }
    @Test void engineBacksUpBeforeHistoryClearAndBackupFailurePreventsDeletion() throws Exception {
        Path project = project("engine");
        try (Engine engine = new Engine(temp.resolve("global"), project, e -> { })) {
            Entry entry = new Entry(0, 1, false, "example.test", 80, "GET", "/", 200, "GET / HTTP/1.1\r\n\r\n".getBytes(), null, 1);
            engine.history.add(entry, null); engine.history.barrier().get(5, TimeUnit.SECONDS);
            engine.history.clearAsync().get(15, TimeUnit.SECONDS);
            assertEquals(0, engine.history.count(HistoryStore.Filter.ALL).get());
            Path backup; try (var files = Files.list(project.resolve("backups"))) { backup = files.findFirst().orElseThrow(); }
            Path restored = temp.resolve("before-clear"); ProjectArchiver.restore(backup, restored, null, false);
            try (var connection = DriverManager.getConnection("jdbc:sqlite:" + restored.resolve("history.db")); var s = connection.createStatement(); var r = s.executeQuery("SELECT count(*) FROM messages")) {
                assertTrue(r.next()); assertEquals(1, r.getInt(1));
            }
            engine.history.add(entry, null); engine.history.barrier().get(5, TimeUnit.SECONDS);
            ProjectArchiver.removeTree(project.resolve("backups"));
            Files.createSymbolicLink(project.resolve("backups"), project("external"));
            assertThrows(ExecutionException.class, () -> engine.history.clearAsync().get(15, TimeUnit.SECONDS));
            assertEquals(1, engine.history.count(HistoryStore.Filter.ALL).get());
            Files.delete(project.resolve("backups"));
        }
    }
    @Test void sourceSymlinksAreNotFollowedAndCannotDestroyAnExistingExport() throws Exception {
        Path project = project("links"); Path outside = Files.writeString(temp.resolve("outside.txt"), "private");
        Files.createSymbolicLink(project.resolve("link"), outside); Path output = Files.writeString(temp.resolve("keep.harpoonproj"), "keep");
        assertThrows(java.io.IOException.class, () -> ProjectArchiver.export(project, output, null));
        assertEquals("keep", Files.readString(output));
    }
}
