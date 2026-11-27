package com.harpoon;

import com.harpoon.core.SavedFilters;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SavedFiltersTest {

    @Test
    void putAndGetKeepTheTextAndNamesAreListedAlphabetically() {
        SavedFilters s = new SavedFilters();
        assertTrue(s.put("login", "/login"));
        assertTrue(s.put("API calls", "/api"));
        assertTrue(s.put("admin", "  admin  "));
        assertEquals(List.of("admin", "API calls", "login"), s.names());
        assertEquals("/api", s.get("API calls"));
        assertEquals("admin", s.get("admin"), "the text is trimmed exactly like the History predicate trims it");
        assertNull(s.get("missing"));
    }

    @Test
    void namesAreCaseInsensitiveAndTheLatestSpellingWins() {
        SavedFilters s = new SavedFilters();
        s.put("api", "/api");
        assertEquals("api", s.nameOf("API"));
        assertEquals("/api", s.get("Api"));
        s.put("API", "/api/v2");
        assertEquals(List.of("API"), s.names());
        assertEquals("/api/v2", s.get("api"));
    }

    @Test
    void invalidNamesAndTextsAreRejected() {
        SavedFilters s = new SavedFilters();
        assertFalse(s.put(null, "x"));
        assertFalse(s.put("   ", "x"));
        assertFalse(s.put("tab\tname", "x"));
        assertFalse(s.put("line\nbreak", "x"));
        assertFalse(s.put("n".repeat(SavedFilters.MAX_NAME_LENGTH + 1), "x"));
        assertFalse(s.put("name", null));
        assertFalse(s.put("name", "   "));
        assertFalse(s.put("name", "x".repeat(SavedFilters.MAX_TEXT_LENGTH + 1)));
        assertTrue(s.names().isEmpty());
        assertTrue(s.put("n".repeat(SavedFilters.MAX_NAME_LENGTH), "x".repeat(SavedFilters.MAX_TEXT_LENGTH)));
    }

    @Test
    void removeDeletesAFilterRegardlessOfCase() {
        SavedFilters s = new SavedFilters();
        s.put("Login", "/login");
        assertFalse(s.remove("nope"));
        assertTrue(s.remove("LOGIN"));
        assertTrue(s.names().isEmpty());
        assertNull(s.get("Login"));
    }

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters s = new SavedFilters();
        s.put("API calls", "/api");
        s.put("Login", "post /login");
        s.put("Türkçe ğüşiöç", "örnek ışık");
        s.save(file);

        SavedFilters loaded = SavedFilters.loadOrCreate(file);
        assertEquals(s.names(), loaded.names());
        for (String name : s.names()) {
            assertEquals(s.get(name), loaded.get(name), name);
        }
    }

    @Test
    void saveAndLoadPreservesEscapedCharacters(@TempDir Path dir) {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters s = new SavedFilters();
        s.put("back\\slash", "a\\b\\tc");
        s.put("tabs and lines", "a\tb\nc");
        s.put("quote", "say \"hi\"");
        s.save(file);

        SavedFilters loaded = SavedFilters.loadOrCreate(file);
        assertEquals("a\\b\\tc", loaded.get("back\\slash"));
        assertEquals("a\tb\nc", loaded.get("tabs and lines"));
        assertEquals("say \"hi\"", loaded.get("quote"));
    }

    @Test
    void loadOrCreateReturnsEmptyWhenFileMissingOrNull(@TempDir Path dir) {
        assertTrue(SavedFilters.loadOrCreate(dir.resolve("yok.txt")).names().isEmpty());
        assertTrue(SavedFilters.loadOrCreate(null).names().isEmpty());
    }

    @Test
    void loadOrCreateSkipsMalformedAndInvalidLines(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters s = new SavedFilters();
        s.put("good", "/good");
        s.save(file);

        List<String> lines = new ArrayList<>(Files.readAllLines(file, StandardCharsets.UTF_8));
        lines.add("no-tab-here");
        lines.add("\t/blank-name");
        lines.add("blank-text\t   ");
        lines.add("n".repeat(SavedFilters.MAX_NAME_LENGTH + 1) + "\t/too-long-name");
        lines.add("also good\t/also");
        Files.write(file, lines, StandardCharsets.UTF_8);

        SavedFilters loaded = SavedFilters.loadOrCreate(file);
        assertEquals(List.of("also good", "good"), loaded.names());
        assertEquals("/also", loaded.get("also good"));
    }

    @Test
    void bindAutoSaveCoalescesRapidEditsAndFlushesCleanly(@TempDir Path dir) {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters s = new SavedFilters();
        s.bindAutoSave(file);
        for (int i = 0; i < 50; i++) {
            s.put("api", "edit-" + i);
        }
        s.flushAutoSave();
        assertTrue(Files.exists(file));
        assertEquals("edit-49", SavedFilters.loadOrCreate(file).get("api"));
    }

    @Test
    void autoSaveWritesInTheBackgroundWithoutAFlush(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters s = new SavedFilters();
        s.bindAutoSave(file);
        s.put("api", "/api");
        long deadline = System.currentTimeMillis() + 5_000;
        while (SavedFilters.loadOrCreate(file).get("api") == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertEquals("/api", SavedFilters.loadOrCreate(file).get("api"));
    }

    @Test
    void openInBackgroundLoadsTheFileAndKeepsPersistingChanges(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("savedfilters.txt");
        SavedFilters seed = new SavedFilters();
        seed.put("Login", "/login");
        seed.save(file);

        SavedFilters opened = SavedFilters.openInBackground(file).get(10, TimeUnit.SECONDS);
        assertEquals(List.of("Login"), opened.names());
        assertEquals("/login", opened.get("login"));

        opened.put("API", "/api");
        opened.flushAutoSave();
        assertEquals(List.of("API", "Login"), SavedFilters.loadOrCreate(file).names());
    }

    @Test
    void openInBackgroundOfAMissingFileGivesAnEmptySetThatStillPersists(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("project").resolve("savedfilters.txt");
        SavedFilters opened = SavedFilters.openInBackground(file).get(10, TimeUnit.SECONDS);
        assertTrue(opened.names().isEmpty());

        opened.put("api", "/api");
        opened.flushAutoSave();
        assertEquals("/api", SavedFilters.loadOrCreate(file).get("api"));
    }
}
