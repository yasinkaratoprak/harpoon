package com.harpoon.ui;

import com.harpoon.core.Entry;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyCodeCombination;
import javafx.scene.input.KeyCombination;

import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Registers Harpoon's own commands into a {@link CommandRegistry}. This is the one place to add a new
 * palette entry: put its behaviour behind a field of {@link Hooks} (MainApp supplies the real actions, so a
 * command does exactly what the existing menu, button or context-menu item does) and register it below.
 * Tab-focus commands are not listed by hand: one "Go to ..." command is generated per leaf tab found in the
 * tab groups at registration time, so a new tab shows up in the palette automatically.
 */
final class AppCommands {

    /** Ctrl (Cmd on macOS) + Shift + P. */
    static final KeyCombination PALETTE_SHORTCUT =
            new KeyCodeCombination(KeyCode.P, KeyCombination.SHORTCUT_DOWN, KeyCombination.SHIFT_DOWN);

    /**
     * The behaviours the commands call into. {@code historySelection} returns the History row that is
     * selected right now (or {@code null}); the three consumers are the same ones the History context menu
     * uses, so the commands inherit their behaviour and guards.
     */
    record Hooks(Runnable newRequesterRequest, Runnable newFuzzerAttack, Runnable pasteCurl,
                 Runnable showShortcuts, Runnable openSetupWizard,
                 Runnable openPalette, BooleanSupplier paletteHidden,
                 Supplier<Entry> historySelection, Consumer<Entry> toRequester, Consumer<Entry> toFuzzer,
                 Consumer<Entry> activeScan) {
    }

    private AppCommands() {
    }

    static void register(CommandRegistry registry, TabPane outer, Hooks hooks) {
        registry.register("palette.open", "Open command palette", List.of("search", "run", "find action"),
                PALETTE_SHORTCUT, hooks.paletteHidden()::getAsBoolean, hooks.openPalette());

        for (Tab group : List.copyOf(outer.getTabs())) {
            if (group.getContent() instanceof TabPane inner) {
                for (Tab leaf : List.copyOf(inner.getTabs())) {
                    registerGoTo(registry, outer, group, leaf);
                }
            } else {
                registerGoTo(registry, outer, null, group);
            }
        }

        registry.register("requester.new", "New Requester request", List.of("blank", "tab", "open"),
                hooks.newRequesterRequest());
        registry.register("requester.paste-curl", "Paste as cURL…", List.of("import", "curl", "requester"),
                hooks.pasteCurl());
        registry.register("fuzzer.new", "New Fuzzer attack", List.of("blank", "tab", "fuzz"),
                hooks.newFuzzerAttack());

        BooleanSupplier hasHistorySelection = () -> hooks.historySelection().get() != null;
        registry.register("history.selected.to-requester", "Send selected History entry to Requester",
                List.of("history", "send", "replay"), null, hasHistorySelection,
                () -> withHistorySelection(hooks, hooks.toRequester()));
        registry.register("history.selected.to-fuzzer", "Send selected History entry to Fuzzer",
                List.of("history", "send", "fuzz"), null, hasHistorySelection,
                () -> withHistorySelection(hooks, hooks.toFuzzer()));
        registry.register("history.selected.active-scan", "Active scan selected History entry",
                List.of("history", "scan", "audit"), null, hasHistorySelection,
                () -> withHistorySelection(hooks, hooks.activeScan()));

        registry.register("help.shortcuts", "Show keyboard shortcuts", List.of("help", "keys", "hotkeys"),
                hooks.showShortcuts());
        registry.register("help.setup-wizard", "Open setup wizard", List.of("help", "browser", "proxy", "certificate"),
                hooks.openSetupWizard());
    }

    private static void withHistorySelection(Hooks hooks, Consumer<Entry> target) {
        Entry selected = hooks.historySelection().get();
        if (selected != null) {
            target.accept(selected);
        }
    }

    private static void registerGoTo(CommandRegistry registry, TabPane outer, Tab group, Tab leaf) {
        String title = leaf.getText();
        if (title == null || title.isBlank()) {
            return;
        }
        List<String> keywords = group == null || group.getText() == null
                ? List.of("tab", "open", "show")
                : List.of(group.getText(), "tab", "open", "show");
        String base = slug(title);
        String id = "goto." + base;
        String name = "Go to " + title;
        java.util.Set<String> taken = new java.util.HashSet<>();
        registry.all().forEach(c -> taken.add(c.id()));
        if (taken.contains(id)) {
            // same title twice (or titles differing only in case/punctuation): name the group, then count
            String groupTitle = group == null ? null : group.getText();
            if (groupTitle != null && !groupTitle.isBlank()) {
                id = "goto." + slug(groupTitle) + "." + base;
                name = "Go to " + title + " (" + groupTitle + ")";
            }
            String firstTry = id;
            String firstName = name;
            for (int n = 2; taken.contains(id); n++) {
                id = firstTry + "-" + n;
                name = firstName.equals("Go to " + title) ? firstName + " (" + n + ")"
                        : firstName.substring(0, firstName.length() - 1) + ", " + n + ")";
            }
        }
        registry.register(id, name, keywords, () -> MainApp.focus(outer, leaf));
    }

    /** Lower-case [a-z0-9] slug of a tab title; a title without any such character becomes "tab". */
    private static String slug(String title) {
        String s = title.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-");
        return s.replace("-", "").isEmpty() ? "tab" : s;
    }
}
