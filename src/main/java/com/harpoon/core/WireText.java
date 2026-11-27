package com.harpoon.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * A lossless text form of raw wire bytes for the Requester "Raw" editor: every CR and LF is a visible marker, so bare
 * LF, bare CR, a missing final CRLF and obsolete line folding stay exactly as they are on the wire.
 *
 * <ul>
 *   <li>CR is shown as {@value #CR_MARK}, LF as {@value #LF_MARK} followed by a line break that is layout only;</li>
 *   <li>TAB is shown as {@value #TAB_MARK} (a typed tab is a tab too);</li>
 *   <li>other control bytes and every byte from 0x7F are shown as {@code \xHH} (the hex fallback); a backslash is
 *       shown as itself unless it would read as such an escape, then it is {@code \x5C};</li>
 *   <li>{@value #SPLIT_MARK} marks a write boundary (the bytes before and after go out in separate writes) and is
 *       never sent;</li>
 *   <li>a line break without a marker in front is layout and sends nothing; typed or pasted line breaks are turned
 *       into CR LF markers by {@link #adaptInsertion}.</li>
 * </ul>
 *
 * Other non-ASCII characters typed into the editor are sent as UTF-8. For any byte array {@code b},
 * {@code decode(encode(b)).bytes()} equals {@code b}.
 */
public final class WireText {

    public static final char CR_MARK = '␍'; // ␍
    public static final char LF_MARK = '␊'; // ␊
    public static final char TAB_MARK = '⇥'; // ⇥
    public static final char SPLIT_MARK = '‖'; // ‖

    /** The bytes to send and the offsets at which a new write starts (ascending, each in 1..length-1). */
    public record Decoded(byte[] bytes, List<Integer> splits) {
        public Decoded {
            bytes = bytes == null ? new byte[0] : bytes;
            splits = splits == null ? List.of() : List.copyOf(splits);
        }
    }

    /** What the editor inserts instead of the typed or pasted text, and where the caret goes inside it. */
    public record Insertion(String text, int caret) {
    }

    private WireText() {
    }

    public static String encode(byte[] bytes) {
        return encode(bytes, List.of());
    }

    /** Encodes {@code bytes}, putting {@value #SPLIT_MARK} at every offset in {@code splits}. */
    public static String encode(byte[] bytes, List<Integer> splits) {
        byte[] b = bytes == null ? new byte[0] : bytes;
        StringBuilder sb = new StringBuilder(b.length + b.length / 8 + 8);
        int nextSplit = 0;
        List<Integer> s = splits == null ? List.of() : splits;
        for (int i = 0; i < b.length; i++) {
            while (nextSplit < s.size() && s.get(nextSplit) <= i) {
                if (s.get(nextSplit) == i && i > 0) {
                    sb.append(SPLIT_MARK);
                }
                nextSplit++;
            }
            int v = b[i] & 0xFF;
            switch (v) {
                case '\r' -> sb.append(CR_MARK);
                case '\n' -> sb.append(LF_MARK).append('\n');
                case '\t' -> sb.append(TAB_MARK);
                case '\\' -> sb.append(looksLikeEscape(b, i) ? "\\x5C" : "\\");
                default -> {
                    if (v < 0x20 || v >= 0x7F) {
                        hex(sb, v);
                    } else {
                        sb.append((char) v);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static Decoded decode(String text) {
        String t = text == null ? "" : text;
        ByteArrayOutputStream out = new ByteArrayOutputStream(t.length());
        List<Integer> splits = new ArrayList<>();
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            switch (c) {
                case CR_MARK -> out.write('\r');
                case LF_MARK -> out.write('\n');
                case TAB_MARK, '\t' -> out.write('\t');
                case '\n', '\r' -> {
                    // düzen satır sonu: işaretsiz satır sonu kabloya hiçbir şey yazmaz
                }
                case SPLIT_MARK -> {
                    int at = out.size();
                    if (at > 0 && (splits.isEmpty() || splits.get(splits.size() - 1) != at)) {
                        splits.add(at);
                    }
                }
                case '\\' -> {
                    int h = i + 3 < t.length() && t.charAt(i + 1) == 'x' ? hexByte(t, i + 2) : -1;
                    if (h >= 0) {
                        out.write(h);
                        i += 3;
                    } else {
                        out.write('\\');
                    }
                }
                default -> {
                    if (c < 0x80) {
                        out.write(c);
                    } else if (Character.isHighSurrogate(c) && i + 1 < t.length() && Character.isLowSurrogate(t.charAt(i + 1))) {
                        out.writeBytes(t.substring(i, i + 2).getBytes(StandardCharsets.UTF_8));
                        i++;
                    } else {
                        out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
                    }
                }
            }
        }
        int len = out.size();
        // sondaki bir bölme işaretinden sonra yazılacak bayt yoktur
        splits.removeIf(s -> s >= len);
        return new Decoded(out.toByteArray(), splits);
    }

    /**
     * Turns real line breaks in typed or pasted text into marked ones, so what the user sees is what is sent.
     *
     * @param inserted the text being inserted
     * @param previous the character just before the insertion point, or -1 at the start
     * @return the replacement, or {@code null} when {@code inserted} contains no CR or LF (insert it unchanged)
     */
    public static Insertion adaptInsertion(String inserted, int previous) {
        if (inserted == null || (inserted.indexOf('\n') < 0 && inserted.indexOf('\r') < 0)) {
            return null;
        }
        if (inserted.equals("\n")) {
            // Enter: satır sonunda (␊'den sonra) yeni boş bir CRLF satırı açılır, imleç onun başına gider;
            // satırın içinde ise satır CRLF ile bölünür.
            if (previous == LF_MARK) {
                return new Insertion("\n" + CR_MARK + LF_MARK, 1);
            }
            String s = "" + CR_MARK + LF_MARK + '\n';
            return new Insertion(s, s.length());
        }
        StringBuilder sb = new StringBuilder(inserted.length() + 16);
        int last = previous;
        for (int i = 0; i < inserted.length(); i++) {
            char c = inserted.charAt(i);
            if (c == '\r') {
                if (i + 1 < inserted.length() && inserted.charAt(i + 1) == '\n') {
                    continue; // CRLF: the LF below becomes ␍␊
                }
                sb.append(CR_MARK);
                last = CR_MARK;
            } else if (c == '\n') {
                if (last == LF_MARK) {
                    sb.append('\n'); // already marked (copied from this editor)
                } else {
                    sb.append(CR_MARK).append(LF_MARK).append('\n');
                }
                last = '\n';
            } else {
                sb.append(c);
                last = c;
            }
        }
        return new Insertion(sb.toString(), sb.length());
    }

    /** Applies the split offsets to {@code bytes} and, when {@code chunkSize > 0}, cuts every piece further. */
    public static List<byte[]> pieces(byte[] bytes, List<Integer> splits, int chunkSize) {
        List<byte[]> out = new ArrayList<>();
        int start = 0;
        List<Integer> bounds = new ArrayList<>(splits == null ? List.of() : splits);
        bounds.add(bytes.length);
        for (int end : bounds) {
            if (end <= start || end > bytes.length) {
                continue;
            }
            if (chunkSize > 0) {
                for (int p = start; p < end; p += chunkSize) {
                    out.add(java.util.Arrays.copyOfRange(bytes, p, Math.min(end, p + chunkSize)));
                }
            } else {
                out.add(java.util.Arrays.copyOfRange(bytes, start, end));
            }
            start = end;
        }
        if (out.isEmpty()) {
            out.add(new byte[0]);
        }
        return out;
    }

    /**
     * How many writes {@link #pieces} would make for {@code length} bytes, counted without making them (a multi-MiB
     * request cut into 1-byte chunks must not allocate a million arrays just to be refused as too many writes).
     */
    public static int pieceCount(int length, List<Integer> splits, int chunkSize) {
        long count = 0;
        int start = 0;
        List<Integer> bounds = new ArrayList<>(splits == null ? List.of() : splits);
        bounds.add(length);
        for (int end : bounds) {
            if (end <= start || end > length) {
                continue;
            }
            count += chunkSize > 0 ? ((long) end - start + chunkSize - 1) / chunkSize : 1;
            start = end;
        }
        return (int) Math.max(1, Math.min(count, Integer.MAX_VALUE));
    }

    private static boolean looksLikeEscape(byte[] b, int i) {
        return i + 3 < b.length && b[i + 1] == 'x' && isHex(b[i + 2]) && isHex(b[i + 3]);
    }

    private static boolean isHex(int c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int hexByte(String t, int at) {
        if (at + 1 >= t.length() || !isHex(t.charAt(at)) || !isHex(t.charAt(at + 1))) {
            return -1;
        }
        return Integer.parseInt(t.substring(at, at + 2), 16);
    }

    private static void hex(StringBuilder sb, int v) {
        sb.append("\\x").append(Character.toUpperCase(Character.forDigit(v >> 4, 16)))
                .append(Character.toUpperCase(Character.forDigit(v & 0xF, 16)));
    }
}
