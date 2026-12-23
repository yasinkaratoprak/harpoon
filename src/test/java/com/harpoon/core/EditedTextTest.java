package com.harpoon.core;

import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EditedTextTest {

    private static final String HEAD = "POST / HTTP/1.1\nHost: a\n\n";

    private static String shown(String s) {
        return s.replaceAll("[\\x00-\\x08\\x0b-\\x1f\\x7f]", "");
    }

    @Test
    void editsLeaveTheOtherLineBreaksAlone() {
        String m = HEAD + "--X\r\n\r\nold\r\n--X--\r\n";
        assertEquals(m, EditedText.restore(m, shown(m)));
        assertEquals(m.replace("old", "new"), EditedText.restore(m, shown(m).replace("old", "new")));
        assertEquals(m.replace("Host: a", "Host: a\nB: c"), EditedText.restore(m, shown(m).replace("Host: a", "Host: a\nB: c")));
        assertEquals(m.replace("old", "o\r\nld"), EditedText.restore(m, shown(m).replace("old", "o\nld")), "a line typed among CRLF lines");
        assertEquals(HEAD + "--X\r\n\r\nold--X--\r\n", EditedText.restore(m, shown(m).replace("old\n", "old")), "a joined line");
        assertEquals("", EditedText.restore(m, ""));
        assertEquals("x", EditedText.restore(m, "x"));
    }

    @Test
    void whatIsShownIsAlwaysWhatWasTyped() {
        Random r = new Random(7);
        String alphabet = "ab\n\r\t\u0000\u007f";
        for (int i = 0; i < 20_000; i++) {
            String original = random(r, alphabet, 12), visible = shown(original);
            int at = r.nextInt(visible.length() + 1), end = at + r.nextInt(visible.length() - at + 1);
            String edited = visible.substring(0, at) + random(r, "ab\n", 3) + visible.substring(end);
            assertEquals(edited, shown(EditedText.restore(original, edited)));
        }
    }

    private static String random(Random r, String alphabet, int max) {
        StringBuilder out = new StringBuilder();
        for (int n = r.nextInt(max + 1); n > 0; n--) {
            out.append(alphabet.charAt(r.nextInt(alphabet.length())));
        }
        return out.toString();
    }
}
