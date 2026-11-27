package com.harpoon;

import com.harpoon.core.Annotations;
import com.harpoon.core.Annotations.Note;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnnotationsTest {

    @Test
    void getReturnsEmptyNoteWhenEntryNotFound() {
        Annotations a = new Annotations();
        Note n = a.get(999L);
        assertEquals(999L, n.entryId());
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void setStoresColorAndText() {
        Annotations a = new Annotations();
        a.set(1L, "red", "important");
        Note n = a.get(1L);
        assertEquals(1L, n.entryId());
        assertEquals("red", n.color());
        assertEquals("important", n.text());
    }

    @Test
    void setWithBothEmptyRemovesEntry() {
        Annotations a = new Annotations();
        a.set(1L, "red", "text");
        a.set(1L, "", "");
        Note n = a.get(1L);
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void setWithNullsConvertedToEmpty() {
        Annotations a = new Annotations();
        a.set(1L, null, null);
        Note n = a.get(1L);
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void removeDeletesEntry() {
        Annotations a = new Annotations();
        a.set(1L, "red", "text");
        a.remove(1L);
        Note n = a.get(1L);
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void onChangeHookFiresOnSetAndRemove() {
        Annotations a = new Annotations();
        AtomicInteger calls = new AtomicInteger();
        a.onChange(calls::incrementAndGet);
        a.set(1L, "red", "text");
        assertEquals(1, calls.get());
        a.remove(1L);
        assertEquals(2, calls.get());
    }

    @Test
    void onChangeHookIgnoresNullHooks() {
        Annotations a = new Annotations();
        a.onChange(null);
        a.set(1L, "red", "text");
        // Should not throw
    }

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) {
        Path file = dir.resolve("annotations.txt");
        Annotations a = new Annotations();
        a.set(1L, "red", "important");
        a.set(2L, "blue", "needs review");
        a.save(file);

        Annotations loaded = Annotations.loadOrCreate(file);
        Note n1 = loaded.get(1L);
        assertEquals(1L, n1.entryId());
        assertEquals("red", n1.color());
        assertEquals("important", n1.text());

        Note n2 = loaded.get(2L);
        assertEquals(2L, n2.entryId());
        assertEquals("blue", n2.color());
        assertEquals("needs review", n2.text());
    }

    @Test
    void saveAndLoadPreservesEscapedCharacters(@TempDir Path dir) {
        Path file = dir.resolve("annotations.txt");
        Annotations a = new Annotations();
        a.set(1L, "col\tor", "text\nwith\nnewlines");
        a.set(2L, "back\\slash", "quote\"test");
        a.save(file);

        Annotations loaded = Annotations.loadOrCreate(file);
        Note n1 = loaded.get(1L);
        assertEquals("col\tor", n1.color());
        assertEquals("text\nwith\nnewlines", n1.text());

        Note n2 = loaded.get(2L);
        assertEquals("back\\slash", n2.color());
    }

    @Test
    void loadOrCreateReturnsEmptyWhenFileMissing(@TempDir Path dir) {
        Annotations loaded = Annotations.loadOrCreate(dir.resolve("yok.txt"));
        Note n = loaded.get(123L);
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void loadOrCreateSkipsMalformedLines(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("annotations.txt");
        Annotations a = new Annotations();
        a.set(1L, "red", "good");
        a.set(2L, "blue", "also good");
        a.save(file);

        // Manually append a malformed line
        List<String> lines = new ArrayList<>(Files.readAllLines(file, StandardCharsets.UTF_8));
        lines.add("not-a-number\tcolor\ttext");
        lines.add("3");
        Files.write(file, lines, StandardCharsets.UTF_8);

        Annotations loaded = Annotations.loadOrCreate(file);
        Note n1 = loaded.get(1L);
        assertEquals("red", n1.color());
        Note n2 = loaded.get(2L);
        assertEquals("blue", n2.color());
        Note n3 = loaded.get(3L);
        assertEquals("", n3.color());
    }

    @Test
    void multipleHooksAllFire() {
        Annotations a = new Annotations();
        AtomicInteger calls1 = new AtomicInteger();
        AtomicInteger calls2 = new AtomicInteger();
        a.onChange(calls1::incrementAndGet);
        a.onChange(calls2::incrementAndGet);
        a.set(1L, "red", "text");
        assertEquals(1, calls1.get());
        assertEquals(1, calls2.get());
    }

    @Test
    void loadOrCreateWithNullFilePathReturnsEmpty() {
        Annotations loaded = Annotations.loadOrCreate(null);
        Note n = loaded.get(1L);
        assertEquals("", n.color());
        assertEquals("", n.text());
    }

    @Test
    void bindAutoSaveCoalescesRapidEditsAndFlushesCleanly(@TempDir Path dir) {
        Path file = dir.resolve("annotations.txt");
        Annotations a = new Annotations();
        a.bindAutoSave(file);
        for (int i = 0; i < 50; i++) {
            a.set(1L, "red", "edit-" + i);
        }
        a.flushAutoSave();
        assertTrue(Files.exists(file));
        Annotations loaded = Annotations.loadOrCreate(file);
        assertEquals("edit-49", loaded.get(1L).text());
    }
}
