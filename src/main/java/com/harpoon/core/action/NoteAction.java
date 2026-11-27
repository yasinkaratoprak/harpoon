package com.harpoon.core.action;

import com.harpoon.core.Annotations;
import com.harpoon.core.Entry;

/**
 * What an approved {@link ActionType#ADD_NOTE} does to an {@link Annotations}, shared by every caller's handler (the
 * UI's, the CLI's) so a note means the same thing whoever asked for it.
 *
 * <p>Parameters: {@code text} (the note), {@code color} (a highlight name; without it the entry keeps the colour it
 * has, or gets {@value #DEFAULT_COLOR}) and {@code mode} — {@code replace} (the default) sets the note,
 * {@code append} adds the text on a new line after the note the entry already has, so a proposal cannot silently
 * erase what the user wrote.
 */
public final class NoteAction {

    public static final String DEFAULT_COLOR = "yellow";
    public static final String MODE_APPEND = "append";
    public static final String MODE_REPLACE = "replace";

    private NoteAction() {
    }

    /**
     * Applies the request's note to its target entry and returns the audit note.
     *
     * @throws IllegalArgumentException when the request has no stored target entry or an unknown {@code mode}
     */
    public static String apply(Annotations annotations, ActionRequest request) {
        Entry target = request.target();
        if (target == null) {
            throw new IllegalArgumentException("ADD_NOTE needs a target entry");
        }
        String mode = request.paramOr("mode", MODE_REPLACE).strip().toLowerCase(java.util.Locale.ROOT);
        if (!mode.equals(MODE_REPLACE) && !mode.equals(MODE_APPEND)) {
            throw new IllegalArgumentException("ADD_NOTE mode must be replace or append, got \"" + mode + "\"");
        }
        Annotations.Note existing = annotations.get(target.id());
        String text = request.paramOr("text", "");
        boolean appended = mode.equals(MODE_APPEND) && !existing.text().isEmpty();
        if (appended) {
            text = text.isEmpty() ? existing.text() : existing.text() + "\n" + text;
        }
        String color = request.param("color");
        if (color == null || color.isBlank()) {
            color = existing.color().isEmpty() ? DEFAULT_COLOR : existing.color();
        }
        annotations.set(target.id(), color, text);
        return (appended ? "note appended to #" : "note added to #") + target.id();
    }
}
