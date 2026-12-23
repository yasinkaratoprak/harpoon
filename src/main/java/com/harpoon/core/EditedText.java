package com.harpoon.core;

/** Text of a message that is edited in a JavaFX text control, which drops CR and all other control characters but tab and LF. */
public final class EditedText {

    private EditedText() {
    }

    /**
     * {@code edited} with the characters the control dropped put back wherever the text was not edited.
     *
     * @param original the text given to the control
     * @param edited   the text of the control after an edit
     */
    public static String restore(String original, String edited) {
        StringBuilder kept = new StringBuilder(original.length());
        original.chars().filter(c -> !dropped((char) c)).forEach(c -> kept.append((char) c));
        if (kept.length() == original.length()) {
            return edited;
        }
        int max = Math.min(kept.length(), edited.length());
        int prefix = 0;
        while (prefix < max && kept.charAt(prefix) == edited.charAt(prefix)) {
            prefix++;
        }
        if (prefix == kept.length() && prefix == edited.length()) {
            return original;
        }
        int suffix = 0;
        while (suffix < max - prefix
                && kept.charAt(kept.length() - 1 - suffix) == edited.charAt(edited.length() - 1 - suffix)) {
            suffix++;
        }
        int from = 0;
        for (int left = prefix; left > 0; from++) {
            if (!dropped(original.charAt(from))) {
                left--;
            }
        }
        int to = original.length();
        for (int left = suffix; left > 0; ) {
            if (!dropped(original.charAt(--to))) {
                left--;
            }
        }
        while (to > from && dropped(original.charAt(to - 1))) {
            to--;   // a CR stays with the line break after it
        }
        String typed = edited.substring(prefix, edited.length() - suffix);
        int head = original.indexOf("\n\n");
        if (head >= 0 && from >= head + 2 && onlyCrLf(original.substring(head + 2))) {
            typed = typed.replace("\n", "\r\n");
        }
        return original.substring(0, from) + typed + original.substring(to);
    }

    private static boolean dropped(char c) {
        return c == 0x7f || (c < 0x20 && c != '\n' && c != '\t');
    }

    private static boolean onlyCrLf(String body) {
        int first = body.indexOf('\n');
        for (int i = first; i >= 0; i = body.indexOf('\n', i + 1)) {
            if (i == 0 || body.charAt(i - 1) != '\r') {
                return false;
            }
        }
        return first >= 0;
    }
}
