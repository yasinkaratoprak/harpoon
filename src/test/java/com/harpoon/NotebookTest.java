package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.Notebook;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NotebookTest {

    private Entry createTestEntry() {
        return new Entry(1, System.currentTimeMillis(), true, "example.com", 443,
                "GET", "/api/test", 200, "request".getBytes(), "response".getBytes(), 100);
    }

    @Test
    void addSavesAndReturnsWithId() {
        Notebook org = new Notebook();
        Entry entry = createTestEntry();
        Notebook.Saved saved = org.add("Test Title", "Test Note", entry);

        assertEquals(1, saved.id());
        assertEquals("Test Title", saved.title());
        assertEquals("Test Note", saved.note());
        assertEquals(entry.host(), saved.entry().host());
    }

    @Test
    void multipleAddsIncrementIds() {
        Notebook org = new Notebook();
        Notebook.Saved s1 = org.add("Title1", "Note1", createTestEntry());
        Notebook.Saved s2 = org.add("Title2", "Note2", createTestEntry());
        Notebook.Saved s3 = org.add("Title3", "Note3", createTestEntry());

        assertEquals(1, s1.id());
        assertEquals(2, s2.id());
        assertEquals(3, s3.id());
    }

    @Test
    void allReturnsAllSavedItems() {
        Notebook org = new Notebook();
        org.add("Title1", "Note1", createTestEntry());
        org.add("Title2", "Note2", createTestEntry());
        org.add("Title3", "Note3", createTestEntry());

        List<Notebook.Saved> all = org.all();
        assertEquals(3, all.size());
    }

    @Test
    void removeRemovesItemById() {
        Notebook org = new Notebook();
        Notebook.Saved s1 = org.add("Title1", "Note1", createTestEntry());
        Notebook.Saved s2 = org.add("Title2", "Note2", createTestEntry());

        assertEquals(2, org.all().size());
        org.remove(s1.id());
        assertEquals(1, org.all().size());
        assertEquals(s2.id(), org.all().get(0).id());
    }

    @Test
    void removeNonexistentIdDoesNothing() {
        Notebook org = new Notebook();
        org.add("Title1", "Note1", createTestEntry());
        org.remove(999);
        assertEquals(1, org.all().size());
    }

    @Test
    void updateNoteModifiesNote() {
        Notebook org = new Notebook();
        Notebook.Saved s1 = org.add("Title1", "Old Note", createTestEntry());

        org.updateNote(s1.id(), "New Note");

        Notebook.Saved updated = org.all().stream()
                .filter(s -> s.id() == s1.id())
                .findFirst()
                .orElse(null);
        assertEquals("New Note", updated.note());
        assertEquals("Title1", updated.title());
    }

    @Test
    void updateNoteSilentlyIgnoresNonexistentId() {
        Notebook org = new Notebook();
        org.add("Title1", "Note1", createTestEntry());
        org.updateNote(999, "New Note");
        assertEquals(1, org.all().size());
    }

    @Test
    void onChangeHookFiresOnAdd() {
        Notebook org = new Notebook();
        AtomicInteger calls = new AtomicInteger();
        org.onChange(calls::incrementAndGet);

        org.add("Title1", "Note1", createTestEntry());
        assertEquals(1, calls.get());

        org.add("Title2", "Note2", createTestEntry());
        assertEquals(2, calls.get());
    }

    @Test
    void onChangeHookFiresOnRemove() {
        Notebook org = new Notebook();
        Notebook.Saved s1 = org.add("Title1", "Note1", createTestEntry());
        AtomicInteger calls = new AtomicInteger();
        org.onChange(calls::incrementAndGet);

        org.remove(s1.id());
        assertEquals(1, calls.get());
    }

    @Test
    void onChangeHookFiresOnUpdateNote() {
        Notebook org = new Notebook();
        Notebook.Saved s1 = org.add("Title1", "Note1", createTestEntry());
        AtomicInteger calls = new AtomicInteger();
        org.onChange(calls::incrementAndGet);

        org.updateNote(s1.id(), "New Note");
        assertEquals(1, calls.get());
    }

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();
        Entry entry = createTestEntry();
        org.add("Important Request", "This is important", entry);
        org.add("Failed Request", "Got 404", createTestEntry());
        org.save(file);

        Notebook loaded = Notebook.loadOrCreate(file);
        assertEquals(2, loaded.all().size());
        assertEquals("Important Request", loaded.all().get(0).title());
        assertEquals("This is important", loaded.all().get(0).note());
    }

    @Test
    void loadOrCreateReturnsEmptyWhenFileMissing(@TempDir Path dir) {
        Notebook loaded = Notebook.loadOrCreate(dir.resolve("yok.txt"));
        assertTrue(loaded.all().isEmpty());
    }

    @Test
    void loadOrCreateReturnsEmptyWhenPathIsNull() {
        Notebook loaded = Notebook.loadOrCreate(null);
        assertTrue(loaded.all().isEmpty());
    }

    @Test
    void saveAndLoadPreservesEntryFields(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();

        byte[] reqBytes = {0x01, 0x02, 0x03};
        byte[] respBytes = {(byte) 0xff, (byte) 0xfe};
        Entry entry = new Entry(5, System.currentTimeMillis(), false, "api.test.local", 8080,
                "POST", "/submit", 201, reqBytes, respBytes, 250);

        org.add("New Resource", "Created successfully", entry);
        org.save(file);

        Notebook loaded = Notebook.loadOrCreate(file);
        Notebook.Saved s = loaded.all().get(0);
        Entry restored = s.entry();

        assertEquals("api.test.local", restored.host());
        assertEquals(8080, restored.port());
        assertEquals(false, restored.tls());
        assertEquals("POST", restored.method());
        assertEquals("/submit", restored.path());
        assertEquals(201, restored.status());
        assertEquals(250, restored.durationMillis());
    }

    @Test
    void saveAndLoadPreservesSpecialCharactersInTitleAndNote(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();
        org.add("Title\nWith\nNewlines", "Note\twith\ttabs\nand\nnewlines", createTestEntry());
        org.save(file);

        Notebook loaded = Notebook.loadOrCreate(file);
        assertEquals(1, loaded.all().size());
        assertTrue(loaded.all().get(0).title().contains("\n"));
        assertTrue(loaded.all().get(0).note().contains("\t"));
    }

    @Test
    void onChangeNullHookIgnored() {
        Notebook org = new Notebook();
        org.onChange(null);
        org.add("Title", "Note", createTestEntry());
        assertEquals(1, org.all().size());
    }

    @Test
    void allReturnsImmutableCopy() {
        Notebook org = new Notebook();
        org.add("Title1", "Note1", createTestEntry());
        List<Notebook.Saved> all1 = org.all();
        List<Notebook.Saved> all2 = org.all();
        assertFalse(all1 == all2);
        assertEquals(all1, all2);
    }

    @Test
    void saveAndLoadPreservesEntryWithNullResponse(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();
        Entry entry = new Entry(1, System.currentTimeMillis(), true, "example.com", 443,
                "POST", "/api", 500, "request".getBytes(), null, 100);
        org.add("Failed Request", "No response", entry);
        org.save(file);

        Notebook loaded = Notebook.loadOrCreate(file);
        assertEquals(1, loaded.all().size());
    }

    @Test
    void loadPreservesIdSequenceForNewAdds(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();
        org.add("First", "Note1", createTestEntry());
        org.add("Second", "Note2", createTestEntry());
        org.save(file);

        Notebook loaded = Notebook.loadOrCreate(file);
        Notebook.Saved added = loaded.add("Third", "Note3", createTestEntry());
        assertEquals(3, added.id());
    }

    @Test
    void bindAutoSaveCoalescesRapidEditsAndFlushesCleanly(@TempDir Path dir) {
        Path file = dir.resolve("notebook.txt");
        Notebook org = new Notebook();
        org.bindAutoSave(file);
        Notebook.Saved saved = org.add("Title", "initial", createTestEntry());
        for (int i = 0; i < 40; i++) {
            org.updateNote(saved.id(), "note-" + i);
        }
        org.flushAutoSave();

        Notebook loaded = Notebook.loadOrCreate(file);
        assertEquals(1, loaded.all().size());
        assertEquals("note-39", loaded.all().get(0).note());
    }
}
