package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Schema v2 (metadata table, indexes), migration from the v1 file, and the page / count / get API. */
class HistoryStorePagingTest {

    @TempDir
    Path tmp;

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Writes a history.db exactly as Harpoon wrote it before schema versioning (no meta table, user_version 0). */
    static void writeV1(Path file, int rows) throws Exception {
        java.nio.file.Files.createDirectories(file.getParent());
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            s.execute("""
                    CREATE TABLE IF NOT EXISTS messages (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      ts INTEGER NOT NULL, tls INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                      method TEXT, path TEXT, status INTEGER, request BLOB, response BLOB, duration INTEGER)""");
            c.setAutoCommit(false);
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO messages(ts,tls,host,port,method,path,status,request,response,duration) VALUES (?,?,?,?,?,?,?,?,?,?)")) {
                for (int i = 1; i <= rows; i++) {
                    String host = (i % 3 == 0 ? "api" : "www") + ".example.com";
                    ps.setLong(1, 1_700_000_000_000L + i);
                    ps.setInt(2, i % 2);
                    ps.setString(3, host);
                    ps.setInt(4, 443);
                    ps.setString(5, i % 5 == 0 ? "POST" : "GET");
                    ps.setString(6, "/item/" + i);
                    ps.setInt(7, 200);
                    ps.setBytes(8, b("GET /item/" + i + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"));
                    ps.setBytes(9, b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
                    ps.setLong(10, i % 100);
                    ps.addBatch();
                    if (i % 5000 == 0) {
                        ps.executeBatch();
                    }
                }
                ps.executeBatch();
            }
            c.commit();
        }
    }

    @Test
    void migratesAV1FileAndPagesWithoutLoadingEverything() throws Exception {
        Path file = tmp.resolve("history.db");
        writeV1(file, 1200);
        try (HistoryStore store = new HistoryStore(file)) {
            assertEquals(1200L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
            assertEquals(HistoryStore.SCHEMA_VERSION, store.schemaVersion());

            List<Entry> newest = store.pageNewest(Long.MAX_VALUE, 10, HistoryStore.Filter.ALL, true).get(10, TimeUnit.SECONDS);
            assertEquals(10, newest.size());
            assertEquals(1200, newest.get(0).id(), "newest first");
            assertEquals("/item/1200", newest.get(0).path());
            assertTrue(new String(newest.get(0).request(), StandardCharsets.ISO_8859_1).startsWith("GET /item/1200"));

            List<Entry> older = store.pageNewest(newest.get(9).id(), 5, HistoryStore.Filter.ALL, false).get(10, TimeUnit.SECONDS);
            assertEquals(1190, older.get(0).id());
            assertNull(older.get(0).request(), "metadata pages never read the bodies");

            List<Entry> asc = store.page(100, 3, HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS);
            assertEquals(List.of(101L, 102L, 103L), asc.stream().map(Entry::id).toList());

            Entry one = store.get(777).get(10, TimeUnit.SECONDS);
            assertEquals("/item/777", one.path());
            assertArrayEquals(b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), one.response());
            assertNull(store.get(999_999).get(10, TimeUnit.SECONDS));

            HistoryStore.Filter api = new HistoryStore.Filter("API.example");
            assertEquals(400L, store.count(api).get(10, TimeUnit.SECONDS), "the substring filter runs in SQL, case-insensitive");
            assertTrue(store.pageNewest(Long.MAX_VALUE, 50, api, false).get(10, TimeUnit.SECONDS).stream()
                    .allMatch(e -> e.host().startsWith("api.")));
            assertEquals(240L, store.count(new HistoryStore.Filter("post")).get(10, TimeUnit.SECONDS), "method matches too");
        }
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement();
             var r = s.executeQuery("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='meta' ORDER BY name")) {
            StringBuilder names = new StringBuilder();
            while (r.next()) {
                names.append(r.getString(1)).append(' ');
            }
            assertTrue(names.toString().contains("meta_ts") && names.toString().contains("meta_host")
                    && names.toString().contains("meta_status"), names.toString());
        }
    }

    @Test
    void newEntriesGoToBothTablesInWriterOrder() throws Exception {
        try (HistoryStore store = new HistoryStore(tmp.resolve("h.db"))) {
            CountDownLatch done = new CountDownLatch(3);
            for (int i = 0; i < 3; i++) {
                store.add(new Entry(0, i, false, "h" + i + ".test", 80, "GET", "/" + i, 200,
                        b("GET /" + i + " HTTP/1.1\r\n\r\n"), b("HTTP/1.1 200 OK\r\n\r\n"), 1), e -> done.countDown());
            }
            // Tek yazıcı kuyruğu: count, kendisinden önce kuyruğa giren üç yazmayı görür.
            assertEquals(3L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
            assertTrue(done.await(5, TimeUnit.SECONDS));
            assertEquals("h2.test", store.pageNewest(Long.MAX_VALUE, 1, HistoryStore.Filter.ALL, false).get().get(0).host());
            assertEquals(3, store.loadAll().size(), "loadAll still works for small projects and old callers");
            store.clear();
            assertEquals(0L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void rowsAnOlderVersionAddedOrClearedAreReconciledOnOpen() throws Exception {
        Path file = tmp.resolve("history.db");
        writeV1(file, 10);
        try (HistoryStore store = new HistoryStore(file)) {
            assertEquals(10L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
        }
        // An older Harpoon only knows "messages": it appends there and can clear it.
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement()) {
            s.execute("INSERT INTO messages(ts,tls,host,port,method,path,status,request,response,duration)"
                    + " VALUES (1,0,'late.test',80,'GET','/late',200,x'00',NULL,1)");
        }
        try (HistoryStore store = new HistoryStore(file)) {
            assertEquals(11L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS));
            assertEquals("late.test", store.pageNewest(Long.MAX_VALUE, 1, HistoryStore.Filter.ALL, false).get().get(0).host());
        }
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement()) {
            s.execute("DELETE FROM messages");
        }
        try (HistoryStore store = new HistoryStore(file)) {
            assertEquals(0L, store.count(HistoryStore.Filter.ALL).get(10, TimeUnit.SECONDS), "a clear by an older version is honoured");
        }
    }
}
