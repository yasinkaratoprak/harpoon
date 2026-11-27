package com.harpoon.ui;

import javafx.scene.input.KeyCombination;
import javafx.scene.input.KeyEvent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BooleanSupplier;

/**
 * The one list of things the user can run by name: tab-focus actions, menu/toolbar actions, "send selection
 * to ..." actions. The command palette ({@link CommandPalette}) is the only consumer today.
 *
 * <p><b>How to add a command</b>: call {@link #register} once at startup (see {@link AppCommands#register},
 * where all of Harpoon's own commands live) with a stable id, the name shown in the palette, search keywords,
 * an optional shortcut, an enabled predicate and the action. The predicate must be cheap and must not throw
 * when nothing is selected (a throwing predicate is treated as "disabled"). The action runs on the JavaFX
 * thread; hand slow work to a background thread yourself. A command with a shortcut is also fired by
 * {@link #byShortcut}, so only give a shortcut to a command that is not already wired by a local key handler.
 *
 * <p>Plain Java: no toolkit is needed, so the matching and enabling logic is unit-testable.
 */
final class CommandRegistry {

    /**
     * @param keywords extra words the fuzzy search also looks at (synonyms, tab group names)
     * @param shortcut may be {@code null}; shown next to the name and used by {@link #byShortcut}
     */
    record Command(String id, String name, List<String> keywords, KeyCombination shortcut,
                   BooleanSupplier enabled, Runnable action) {
        Command {
            if (id == null || id.isBlank() || name == null || name.isBlank() || action == null) {
                throw new IllegalArgumentException("a command needs an id, a name and an action");
            }
            keywords = keywords == null ? List.of() : List.copyOf(keywords);
            enabled = enabled == null ? () -> true : enabled;
        }

        /** Never throws: a broken predicate disables the command instead of breaking the palette. */
        boolean isEnabled() {
            try {
                return enabled.getAsBoolean();
            } catch (RuntimeException e) {
                return false;
            }
        }

        String shortcutText() {
            return shortcut == null ? "" : shortcut.getDisplayText();
        }
    }

    private final Map<String, Command> commands = new LinkedHashMap<>();

    /** @throws IllegalArgumentException when the id is already taken */
    Command register(String id, String name, List<String> keywords, KeyCombination shortcut,
                     BooleanSupplier enabled, Runnable action) {
        Command c = new Command(id, name, keywords, shortcut, enabled, action);
        if (commands.putIfAbsent(c.id(), c) != null) {
            throw new IllegalArgumentException("duplicate command id: " + id);
        }
        return c;
    }

    /** Shorthand for an always-enabled command without a shortcut. */
    Command register(String id, String name, List<String> keywords, Runnable action) {
        return register(id, name, keywords, null, null, action);
    }

    /** Every command in registration order, enabled or not. */
    List<Command> all() {
        return List.copyOf(commands.values());
    }

    Command get(String id) {
        return commands.get(id);
    }

    /**
     * The enabled commands matching {@code query}, best match first. An empty query lists every enabled
     * command in registration order. Each whitespace-separated word of the query must fuzzy-match the
     * name or a keyword (see {@link #score}).
     */
    List<Command> search(String query) {
        String[] words = query == null ? new String[0] : query.trim().toLowerCase(Locale.ROOT).split("\\s+");
        List<Command> enabled = new ArrayList<>();
        for (Command c : commands.values()) {
            if (c.isEnabled()) {
                enabled.add(c);
            }
        }
        if (words.length == 0 || words[0].isEmpty()) {
            return enabled;
        }
        record Hit(Command command, int score, int order) {
        }
        List<Hit> hits = new ArrayList<>();
        int order = 0;
        for (Command c : enabled) {
            int total = 0;
            for (String word : words) {
                int best = score(word, c.name().toLowerCase(Locale.ROOT)) * 2;   // name matches outrank keywords
                for (String keyword : c.keywords()) {
                    best = Math.max(best, score(word, keyword.toLowerCase(Locale.ROOT)));
                }
                if (best < 0) {
                    total = -1;
                    break;
                }
                total += best;
            }
            if (total >= 0) {
                hits.add(new Hit(c, total, order));
            }
            order++;
        }
        hits.sort((a, b) -> a.score != b.score ? Integer.compare(b.score, a.score) : Integer.compare(a.order, b.order));
        List<Command> result = new ArrayList<>(hits.size());
        for (Hit h : hits) {
            result.add(h.command);
        }
        return result;
    }

    /** The enabled command whose shortcut matches the key event, or {@code null}. */
    Command byShortcut(KeyEvent event) {
        for (Command c : commands.values()) {
            if (c.shortcut() != null && c.shortcut().match(event) && c.isEnabled()) {
                return c;
            }
        }
        return null;
    }

    /**
     * Fuzzy subsequence score of {@code needle} in {@code hay} (both already lower-case), or -1 when the
     * needle's characters do not all appear in order. Higher is better: a contiguous substring beats a
     * scattered match, and matches at the start of the text or of a word score extra.
     */
    static int score(String needle, String hay) {
        if (needle.isEmpty()) {
            return 0;
        }
        int at = hay.indexOf(needle);
        if (at >= 0) {
            int bonus = at == 0 ? 40 : isWordStart(hay, at) ? 25 : 0;
            return 100 + bonus - Math.min(at, 20);
        }
        int score = 0;
        int from = 0;
        int previous = -2;
        for (int i = 0; i < needle.length(); i++) {
            int found = hay.indexOf(needle.charAt(i), from);
            if (found < 0) {
                return -1;
            }
            score += 4 + (found == previous + 1 ? 6 : 0) + (isWordStart(hay, found) ? 5 : 0);
            previous = found;
            from = found + 1;
        }
        return score;
    }

    private static boolean isWordStart(String text, int index) {
        return index == 0 || !Character.isLetterOrDigit(text.charAt(index - 1));
    }
}
