package com.harpoon.ui;

import java.util.List;

/**
 * The single documented inventory for the keyboard handlers found by the UI shortcut grep.
 * Keep each source marker next to the matching handler when a shortcut changes.
 */
final class KeyboardShortcuts {

    record Shortcut(String action, String shortcut, String context, String source) {
    }

    private KeyboardShortcuts() {
    }

    static List<Shortcut> all() {
        return List.of(
                // MainApp.java: scene.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.T
                new Shortcut("Open a new request or attack tab", "Ctrl/Cmd+T", "Requester or Fuzzer",
                        "MainApp scene filter (KeyCode.T)"),
                // MainApp.java: scene.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.W
                new Shortcut("Close the active Requester or Fuzzer tab", "Ctrl/Cmd+W", "Requester or Fuzzer",
                        "MainApp scene filter (KeyCode.W)"),
                // MainApp.java: scene.addEventFilter(KeyEvent.KEY_PRESSED), CommandRegistry.byShortcut (Shift+KeyCode.P)
                new Shortcut("Open the command palette", "Ctrl/Cmd+Shift+P", "Anywhere",
                        "MainApp scene filter (Shift+KeyCode.P)"),
                // RequesterTab.java: root.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.ENTER
                new Shortcut("Send the current request", "Ctrl/Cmd+Enter", "Requester",
                        "RequesterTab root filter (KeyCode.ENTER)"),
                // BodyPane.java: searchField.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.ENTER
                new Shortcut("Go to the next search match", "Enter", "Body editor search field",
                        "BodyPane searchField filter (KeyCode.ENTER)"),
                // BodyPane.java: searchField.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.ESCAPE
                new Shortcut("Clear the search and return to the editor", "Escape", "Body editor search field",
                        "BodyPane searchField filter (KeyCode.ESCAPE)"),
                // BodyPane.java: searchField.addEventFilter(KeyEvent.KEY_PRESSED), Shift + KeyCode.ENTER
                new Shortcut("Go to the previous search match", "Shift+Enter", "Body editor search field",
                        "BodyPane searchField filter (Shift+KeyCode.ENTER)"),
                // BodyPane.java: container.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.F
                new Shortcut("Find in the current body editor", "Ctrl/Cmd+F", "Body editor",
                        "BodyPane container filter (KeyCode.F)"),
                // HistoryTab.java: table.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.R
                new Shortcut("Send the selected history entry to Requester", "Ctrl/Cmd+R", "History",
                        "HistoryTab table filter (KeyCode.R)"),
                // HistoryTab.java: table.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.I
                new Shortcut("Send the selected history entry to Fuzzer", "Ctrl/Cmd+I", "History",
                        "HistoryTab table filter (KeyCode.I)"),
                // SiteMapTab.java: tree.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.R
                new Shortcut("Send the selected site-map entry to Requester", "Ctrl/Cmd+R", "Site Map",
                        "SiteMapTab tree filter (KeyCode.R)"),
                // SiteMapTab.java: tree.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.I
                new Shortcut("Send the selected site-map entry to Fuzzer", "Ctrl/Cmd+I", "Site Map",
                        "SiteMapTab tree filter (KeyCode.I)"),
                // LoggerTab.java: table.addEventFilter(KeyEvent.KEY_PRESSED), KeyCode.R
                new Shortcut("Send the selected log entry to Requester", "Ctrl/Cmd+R", "Logger",
                        "LoggerTab table filter (KeyCode.R)"));
    }
}
