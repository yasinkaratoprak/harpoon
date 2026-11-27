package com.harpoon.ui;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class KeyboardShortcutsTest {

    @Test
    void inventoryCoversEveryShortcutHandlerFoundByTheDocumentedUiGrep() {
        Set<String> expectedSources = Set.of(
                "MainApp scene filter (KeyCode.T)",
                "MainApp scene filter (KeyCode.W)",
                "MainApp scene filter (Shift+KeyCode.P)",
                "RequesterTab root filter (KeyCode.ENTER)",
                "BodyPane searchField filter (KeyCode.ENTER)",
                "BodyPane searchField filter (KeyCode.ESCAPE)",
                "BodyPane searchField filter (Shift+KeyCode.ENTER)",
                "BodyPane container filter (KeyCode.F)",
                "HistoryTab table filter (KeyCode.R)",
                "HistoryTab table filter (KeyCode.I)",
                "SiteMapTab tree filter (KeyCode.R)",
                "SiteMapTab tree filter (KeyCode.I)",
                "LoggerTab table filter (KeyCode.R)");

        var shortcuts = KeyboardShortcuts.all();
        assertEquals(expectedSources, shortcuts.stream().map(KeyboardShortcuts.Shortcut::source).collect(java.util.stream.Collectors.toSet()));
        assertEquals(expectedSources.size(), shortcuts.size());
        assertFalse(shortcuts.stream().anyMatch(s -> s.action().isBlank() || s.shortcut().isBlank() || s.context().isBlank()));
    }
}
