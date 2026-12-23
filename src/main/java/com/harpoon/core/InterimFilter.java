package com.harpoon.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Drops the interim (1xx) response heads in front of the final response from raw upstream bytes, so a recorded
 * message starts with the response the client received. 101 is final. One instance per connection, one thread at a time.
 */
final class InterimFilter {
    private static final byte[] NOTHING = new byte[0];
    /** "HTTP/1.1 1xx": enough of a head to tell what it is. */
    private static final int STATUS_END = 12;
    private static final int MAX_HEAD = 64 * 1024;

    private ByteArrayOutputStream held = new ByteArrayOutputStream();

    /** The part of {@code bytes} (and of bytes held back before) that belongs to the final response. */
    byte[] accept(byte[] bytes) {
        if (held == null) {
            return bytes;
        }
        held.writeBytes(bytes);
        byte[] all = held.toByteArray();
        int start = 0;
        while (all.length - start >= STATUS_END && interim(all, start)) {
            int end = headEnd(all, start);
            if (end < 0) {
                break;
            }
            start = end;
        }
        int left = all.length - start;
        if (left < STATUS_END || (interim(all, start) && left <= MAX_HEAD)) {
            held.reset();
            held.write(all, start, left);
            return NOTHING;
        }
        held = null;
        return start == 0 ? all : java.util.Arrays.copyOfRange(all, start, all.length);
    }

    private static boolean interim(byte[] b, int at) {
        String s = new String(b, at, STATUS_END, StandardCharsets.ISO_8859_1);
        return s.startsWith("HTTP/1.") && s.charAt(8) == ' ' && s.charAt(9) == '1' && !s.endsWith("101");
    }

    /** The offset after the empty line that ends the head, or -1. */
    private static int headEnd(byte[] b, int from) {
        for (int i = from; i + 1 < b.length; i++) {
            if (b[i] != '\n') {
                continue;
            }
            if (b[i + 1] == '\n') {
                return i + 2;
            }
            if (b[i + 1] == '\r' && i + 2 < b.length && b[i + 2] == '\n') {
                return i + 3;
            }
        }
        return -1;
    }
}
