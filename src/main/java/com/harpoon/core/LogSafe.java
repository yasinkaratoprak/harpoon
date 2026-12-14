package com.harpoon.core;

/** Makes a value that came from traffic safe to put in a log line: control characters cannot start a fake entry. */
public final class LogSafe {
    private LogSafe() {
    }

    /** {@code null} stays "null"; CR, LF and other control characters become {@code \r}, {@code \n} or {@code \\uXXXX}. */
    public static String of(Object value) {
        String s = String.valueOf(value);
        StringBuilder out = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean control = Character.isISOControl(c) || c == ' ' || c == ' ';
            if (control && out == null) {
                out = new StringBuilder(s.length() + 8).append(s, 0, i);
            }
            if (out != null) {
                if (!control) {
                    out.append(c);
                } else if (c == '\r') {
                    out.append("\\r");
                } else if (c == '\n') {
                    out.append("\\n");
                } else {
                    out.append(String.format("\\u%04x", (int) c));
                }
            }
        }
        return out == null ? s : out.toString();
    }
}
