package com.harpoon.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Two Harpoons (the app and the CLI, say) that open the same old project file at once both get an upgraded store. */
class StoreUpgradeRaceTest {

    private static final int ROUNDS = 10;
    private static final int OPENERS = 6;

    @TempDir
    Path dir;

    private interface Setup {
        void run(Connection db, Statement s) throws Exception;
    }

    private static void create(Path file, Setup setup) throws Exception {
        Files.createDirectories(file.getParent());
        try (Connection db = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = db.createStatement()) {
            s.executeQuery("PRAGMA journal_mode=WAL").close();
            setup.run(db, s);
        }
    }

    private static <T> List<T> together(Callable<T> open) throws Exception {
        CyclicBarrier start = new CyclicBarrier(OPENERS);
        try (var pool = Executors.newFixedThreadPool(OPENERS)) {
            List<Future<T>> running = new ArrayList<>();
            for (int i = 0; i < OPENERS; i++) {
                running.add(pool.submit(() -> {
                    start.await();
                    return open.call();
                }));
            }
            List<T> out = new ArrayList<>();
            for (Future<T> f : running) {
                out.add(f.get());
            }
            return out;
        }
    }

    @Test
    void history() throws Exception {
        for (int round = 0; round < ROUNDS; round++) {
            Path file = dir.resolve("history-" + round).resolve("history.db");
            create(file, (db, s) -> {
                s.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, tls INTEGER NOT NULL,"
                        + " host TEXT NOT NULL, port INTEGER NOT NULL, method TEXT, path TEXT, status INTEGER, request BLOB,"
                        + " response BLOB, duration INTEGER)");
                s.execute("INSERT INTO messages VALUES(7, 1, 0, 'old.test', 80, 'GET', '/', 200, x'41', x'42', 3)");
            });
            for (long count : together(() -> {
                try (HistoryStore store = new HistoryStore(file)) {
                    assertEquals("old.test", store.get(7).join().host());
                    return store.count(null).join();
                }
            })) {
                assertEquals(1, count);
            }
        }
    }

    @Test
    void findings() throws Exception {
        for (int round = 0; round < ROUNDS; round++) {
            Path project = dir.resolve("findings-" + round);
            create(project.resolve(FindingStore.DB_FILE), (db, s) -> {
                FindingStore.createV1(db);
                s.execute("INSERT INTO findings VALUES(1, 'k', 'r', 'Old', 'LOW', 'FIRM', 'OPEN', '', '', 1, 1)");
                s.execute("PRAGMA user_version=1");
            });
            for (FindingStore store : together(() -> FindingStore.open(project))) {
                assertNull(store.storageProblem());
                assertEquals(1, store.all().size());
            }
        }
    }

    @Test
    void newFindings() throws Exception {
        for (int round = 0; round < ROUNDS; round++) {
            Path project = dir.resolve("new-" + round);
            create(project.resolve(FindingStore.DB_FILE), (db, s) -> { });
            for (FindingStore store : together(() -> FindingStore.open(project))) {
                assertNull(store.storageProblem());
            }
        }
    }

    @Test
    void auditTrail() throws Exception {
        for (int round = 0; round < ROUNDS; round++) {
            Path file = dir.resolve("audit-" + round).resolve(AuditLog.FILE_NAME);
            create(file, (db, s) -> {
                s.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, source TEXT NOT NULL,"
                        + " host TEXT NOT NULL, port INTEGER NOT NULL, decision TEXT NOT NULL, mode TEXT NOT NULL,"
                        + " override_reason TEXT, entry_id INTEGER)");
                s.execute("PRAGMA user_version=1");
            });
            together(() -> {
                AuditLog log = AuditLog.open(file);
                log.append(1, "PROXY", "a.test", 80, "ALLOW", "WARN", null, null, 5L);
                log.close();
                return null;
            });
            AuditLog log = AuditLog.open(file);
            assertEquals(OPENERS, log.query(AuditLog.Filter.ALL, 100).get().size(), "no row is lost");
            log.close();
        }
    }
}
