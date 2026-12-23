package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Notebook;
import com.harpoon.core.TagStore;
import com.harpoon.core.TagStore.Key;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TagStoreTest {

    @TempDir
    Path dir;

    private static Entry entry(long id) {
        return new Entry(id, 0, false, "h", 80, "GET", "/" + id, 200, "GET / HTTP/1.1\r\n\r\n".getBytes(), null, 0);
    }

    @Test
    void tagsAndBookmarksSurviveARestart() {
        Path file = dir.resolve("tags.db");
        TagStore store = TagStore.open(file);
        store.define("Auth", "#ff0000");
        store.addTag(TagStore.history(7), "auth");
        store.addTag(TagStore.history(7), "IDOR");          // created on the fly, normalized
        store.addTag(new Key(TagStore.Kind.NOTEBOOK, 3), "later");
        store.setBookmarked(TagStore.history(7), true);
        store.flush();

        TagStore again = TagStore.open(file);
        assertEquals(Set.of("auth", "idor"), again.tagsOf(TagStore.history(7)));
        assertEquals(Set.of("later"), again.tagsOf(new Key(TagStore.Kind.NOTEBOOK, 3)));
        assertTrue(again.isBookmarked(TagStore.history(7)));
        assertFalse(again.isBookmarked(TagStore.history(8)));
        assertEquals("#ff0000", again.colour("auth"));
        assertEquals(TagStore.DEFAULT_COLOUR, again.colour("idor"));
        assertEquals(List.of("auth", "idor", "later"), again.tags().stream().map(TagStore.TagDef::name).toList());
    }

    @Test
    void removingATagDefinitionRemovesEveryUse() {
        TagStore store = TagStore.inMemory();
        store.addTag(TagStore.history(1), "x");
        store.addTag(TagStore.history(2), "x");
        store.addTag(TagStore.history(2), "y");
        assertEquals(2, store.itemsWith("x").size());
        assertTrue(store.deleteTag("X"));
        assertTrue(store.itemsWith("x").isEmpty());
        assertEquals(Set.of(), store.tagsOf(TagStore.history(1)));
        assertEquals(Set.of("y"), store.tagsOf(TagStore.history(2)));
        assertFalse(store.tags().stream().anyMatch(d -> d.name().equals("x")));
        assertFalse(store.deleteTag("x"));
    }

    @Test
    void anNotebookItemFromHistorySharesTheHistoryItemsTags() {
        TagStore store = TagStore.inMemory();
        Notebook notebook = new Notebook();
        Notebook.Saved fromHistory = notebook.add("t", "", entry(42));
        Notebook.Saved manual = notebook.add("m", "", entry(0));
        store.addTag(TagStore.history(42), "auth");                 // tagged in History
        assertEquals(TagStore.history(42), TagStore.keyFor(fromHistory));
        assertEquals(Set.of("auth"), store.tagsOf(TagStore.keyFor(fromHistory)));
        assertEquals(TagStore.Kind.NOTEBOOK, TagStore.keyFor(manual).kind());
        assertEquals(Set.of(), store.tagsOf(TagStore.keyFor(manual)));
    }

    @Test
    void namesAreValidatedAndRemovingIsIdempotent() {
        TagStore store = TagStore.inMemory();
        assertThrows(IllegalArgumentException.class, () -> store.addTag(TagStore.history(1), " "));
        assertThrows(IllegalArgumentException.class, () -> store.addTag(TagStore.history(1), "x".repeat(41)));
        assertThrows(IllegalArgumentException.class, () -> store.define("bad\nname", null));
        assertNull(TagStore.normalize("tab\there"));
        assertEquals("api:v2", TagStore.normalize("  API:v2 "));
        store.removeTag(TagStore.history(1), "missing");
        store.toggleBookmark(TagStore.history(1));
        store.toggleBookmark(TagStore.history(1));
        assertFalse(store.isBookmarked(TagStore.history(1)));
        assertEquals("#8a63d2", store.colour("unknown"));
        store.define("c", "not a colour");
        assertEquals(TagStore.DEFAULT_COLOUR, store.colour("c"));
    }

    @Test
    void backgroundLoadNotifiesAndKeepsWhatWasAddedMeanwhile() throws Exception {
        Path file = dir.resolve("tags.db");
        TagStore seed = TagStore.open(file);
        seed.addTag(TagStore.history(1), "old");
        seed.flush();
        TagStore store = TagStore.openInBackground(file);
        store.addTag(TagStore.history(2), "new");                    // may land before the load finishes
        CountDownLatch done = new CountDownLatch(1);
        store.onChange(done::countDown);
        long deadline = System.currentTimeMillis() + 10_000;
        while (!store.isLoaded() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(store.isLoaded());
        assertEquals(Set.of("old"), store.tagsOf(TagStore.history(1)));
        assertEquals(Set.of("new"), store.tagsOf(TagStore.history(2)));
        store.flush();
        assertEquals(Set.of("new"), TagStore.open(file).tagsOf(TagStore.history(2)));
    }

    @Test
    void anUnreadableFileStartsEmpty() throws Exception {
        Files.writeString(dir.resolve("tags.db"), "garbage");
        TagStore store = TagStore.open(dir.resolve("tags.db"));
        assertTrue(store.isLoaded());
        assertTrue(store.tags().isEmpty());
    }

    // ---- unreadable database ----

    @Test
    void aLockedDatabaseIsNotOverwrittenWithTheEmptySession() throws Exception {
        Path file = dir.resolve("tags.db");
        TagStore store = TagStore.open(file);
        store.setBookmarked(TagStore.history(7), true);
        store.flush();

        TagStore session;
        try (java.sql.Connection other = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file);
             java.sql.Statement s = other.createStatement()) {
            s.execute("PRAGMA locking_mode=EXCLUSIVE");
            s.execute("BEGIN EXCLUSIVE");
            session = TagStore.open(file);
            assertFalse(session.isBookmarked(TagStore.history(7)));
            s.execute("ROLLBACK");
        }
        session.setBookmarked(TagStore.history(8), true);
        session.flush();
        TagStore again = TagStore.open(file);
        assertTrue(again.isBookmarked(TagStore.history(7)));
        assertFalse(again.isBookmarked(TagStore.history(8)));
    }

    @Test
    void aCorruptDatabaseIsMovedAsideSoTheSessionIsSaved() throws Exception {
        Path file = dir.resolve("tags.db");
        java.nio.file.Files.writeString(file, "nope");
        TagStore store = TagStore.open(file);
        store.setBookmarked(TagStore.history(1), true);
        store.flush();
        assertTrue(TagStore.open(file).isBookmarked(TagStore.history(1)));
    }
}
