package com.harpoon.core;

import java.util.regex.Pattern;

/**
 * Masks long quoted credential values by scanning them. A regular expression needs a limit on the number of escapes
 * (Java's matcher recurses per repetition), and past that limit only the start of the value would be masked.
 */
public final class LongQuotedValues {

    /** Shorter values are left to the callers' expressions, whose limits they cannot reach. */
    private static final int SHORT = 200;

    private LongQuotedValues() {
    }

    /** @param beforeValue matches a credential's name up to and including the value's opening double quote */
    public static String mask(CharSequence text, Pattern beforeValue, String replacement) {
        var matcher = beforeValue.matcher(text);
        StringBuilder out = new StringBuilder();
        int copied = 0;
        int from = 0;
        while (from <= text.length() && matcher.find(from)) {
            int start = matcher.end();
            int end = end(text, start);
            if (end - start > SHORT) {
                out.append(text, copied, start).append(replacement);
                copied = end;
                from = end;
            } else {
                from = start;
            }
        }
        return out.append(text, copied, text.length()).toString();
    }

    /** The closing quote; without one, the end of the line. */
    private static int end(CharSequence text, int start) {
        int line = -1;
        for (int i = start; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') {
                return i;
            }
            if (c == '\\') {
                i++;
            } else if (line < 0 && (c == '\r' || c == '\n')) {
                line = i;
            }
        }
        return line < 0 ? text.length() : line;
    }
}
