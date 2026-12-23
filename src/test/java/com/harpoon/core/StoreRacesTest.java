package com.harpoon.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Findings, tags and audit rows added while the store is busy, still loading or closing. */
class StoreRacesTest {

    @TempDir
    Path dir;

    private static Entry exchange(String path) {
        return new Entry(1, 1, false, "a.example", 80, "GET", path, 200,
                ("GET " + path + " HTTP/1.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1), new byte[0], 1);
    }

    private static List<String> titles(FindingStore s) {
        return s.all().stream().map(Finding::title).sorted().toList();
    }

    /** Keeps the store's writer busy until the latch opens. */
    private static CountDownLatch block(Object store) throws Exception {
        var field = store.getClass().getDeclaredField("worker");
        field.setAccessible(true);
        CountDownLatch gate = new CountDownLatch(1);
        ((ExecutorService) field.get(store)).submit(() -> gate.await(20, TimeUnit.SECONDS));
        return gate;
    }

    @Test
    void aFindingAddedAfterClearSurvivesABusyWriter() throws Exception {
        FindingStore s = FindingStore.open(dir);
        s.createFromExchange(exchange("/stored"), "stored", null, "");
        s.flush();
        CountDownLatch gate = block(s);
        s.createFromExchange(exchange("/old"), "old", null, "");
        s.clear();
        s.createFromExchange(exchange("/new"), "new", null, "");
        gate.countDown();
        s.flush();
        assertEquals(List.of("new"), titles(FindingStore.open(dir)));
    }

    @Test
    void aFindingCreatedWhileTheProjectLoadsJoinsTheStoredOnes() throws Exception {
        FindingStore first = FindingStore.open(dir);
        first.createFromExchange(exchange("/stored"), "stored", null, "");
        first.flush();
        for (int i = 0; i < 20; i++) {
            FindingStore s = FindingStore.openInBackground(dir);
            s.createFromExchange(exchange("/new" + i), "new" + i, null, "");
            s.flush();
            assertEquals(i + 2, s.all().size());
            assertEquals(i + 2, FindingStore.open(dir).all().size());
        }
    }

    @Test
    void flushWritesFindingsThatCouldNotBeSavedBefore() throws Exception {
        FindingStore s = FindingStore.open(dir);
        s.createFromExchange(exchange("/a"), "a", null, "");
        s.flush();
        Path db = dir.resolve("findings.db"), away = dir.resolve("away");
        Files.move(db, away);
        Files.createDirectory(db);       // a write fails now
        s.createFromExchange(exchange("/b"), "b", null, "");
        s.flush();
        Files.delete(db);
        Files.move(away, db);
        s.flush();
        assertEquals(List.of("a", "b"), titles(FindingStore.open(dir)));
    }

    @Test
    void anAuditLogThatCannotBeWrittenCountsItsLostRows() throws Exception {
        Path file = Files.createDirectory(dir.resolve("audit.db"));
        AuditLog log = AuditLog.open(file);
        log.append(1, "PROXY", "a.example", 80, "ALLOWED", "x", null, null);
        log.flush();
        assertEquals(1, log.droppedCount());
        log.close();
    }

    @Test
    void aQueryQueuedBehindCloseDoesNotOpenTheFileAgain() throws Exception {
        AuditLog log = AuditLog.open(dir.resolve("audit.db"));
        log.append(1, "PROXY", "a.example", 80, "ALLOWED", "x", null, null);
        log.flush();
        CountDownLatch gate = block(log);
        CompletableFuture<Void> closing = CompletableFuture.runAsync(log::close);
        gate.countDown();
        closing.get(20, TimeUnit.SECONDS);
        assertTrue(log.query(null, 10).get(5, TimeUnit.SECONDS).isEmpty());
        log.append(2, "PROXY", "a.example", 80, "ALLOWED", "x", null, null);
        log.linkFlow(1, 1);
        var connection = AuditLog.class.getDeclaredMethod("connection");
        connection.setAccessible(true);
        assertEquals(null, connection.invoke(log), "a late task must not open the file again");
    }

    @Test
    void namesThatCannotBeTagsMatchNothing() {
        TagStore tags = TagStore.inMemory();
        tags.addTag(TagStore.history(1), "auth");
        for (String name : new String[] {null, "", "a,b", "@admin"}) {
            assertFalse(tags.hasTag(TagStore.history(1), name));
            assertTrue(tags.itemsWith(name).isEmpty());
            tags.removeTag(TagStore.history(1), name);
        }
        assertTrue(tags.hasTag(TagStore.history(1), "auth"));
    }

    @Test
    void emptyTextIsNotJson() {
        assertThrows(IllegalArgumentException.class, () -> Json.parse(" \r\n"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse(new byte[0]));
    }
}
