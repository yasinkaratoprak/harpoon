package com.harpoon.ui;

import com.harpoon.core.EditedText;
import javafx.scene.control.IndexRange;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;

import java.util.List;

/**
 * Editor of a request that a tool sends. A text area drops CR and all other control characters but tab and LF, so
 * {@link #getText()} is only what is shown; {@link #fullText()} is the request as it was handed over, with the edits.
 */
final class RequestArea extends TextArea {

    /** Fuzzer position marker. */
    private static final String MARKER = "§";

    /** The text as it was handed over last; undo leads back to it. */
    private String loaded = "";
    private String full = "";

    RequestArea() {
        Ui.mono(this, true);
        // The first listener, so the ones that tabs add already read the new full text.
        textProperty().addListener((o, was, now) -> full = edited(now));
    }

    void setFullText(String text) {
        loaded = text;
        full = text;
        setText(text);
    }

    String fullText() {
        return full;
    }

    /** A pasted request was handed over as well. */
    @Override
    public void paste() {
        String pasted = Clipboard.getSystemClipboard().getString();
        IndexRange replaced = getSelection();
        String shown = getText();
        String before = full;
        super.paste();
        if (pasted == null || getLength() == shown.length() - replaced.getLength() + pasted.length()) {
            return;     // the control dropped nothing
        }
        if (replaced.getLength() == shown.length()) {
            loaded = pasted;
            full = pasted;
        } else {
            full = before.substring(0, fullIndex(before, shown, replaced.getStart())) + pasted
                    + before.substring(fullIndex(before, shown, replaced.getEnd()));
        }
    }

    private String edited(String now) {
        String restored = EditedText.restore(full, now);
        // Where only markers differ, the rest is known: wrapping a selection or an undo replaces text with itself.
        String unmarked = now.replace(MARKER, "");
        for (String known : List.of(full, loaded)) {
            String rest = known.replace(MARKER, "");
            if (EditedText.restore(rest, unmarked).equals(rest)) {
                return restored.replace(MARKER, "").equals(rest) ? restored : marked(rest, now);
            }
        }
        return restored;
    }

    /** {@code rest} with the markers where {@code shown} has them; a CR stays with the line break after it. */
    private static String marked(String rest, String shown) {
        StringBuilder out = new StringBuilder(shown.length());
        int at = 0;
        for (int i = 0; i < shown.length(); i++) {
            char c = shown.charAt(i);
            if (MARKER.charAt(0) == c) {
                out.append(c);
            } else {
                int next = rest.indexOf(c, at) + 1;
                out.append(rest, at, next);
                at = next;
            }
        }
        return out.append(rest, at, rest.length()).toString();
    }

    /** Index in {@code full} right after the first {@code count} characters of {@code shown}. */
    private static int fullIndex(String full, String shown, int count) {
        int at = 0;
        for (int i = 0; i < count; i++) {
            at = full.indexOf(shown.charAt(i), at) + 1;     // only dropped characters are in between
        }
        return at;
    }
}
