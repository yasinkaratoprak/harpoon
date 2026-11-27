package com.harpoon.core;

/** OOB dinleyicisinde bir token için gözlenen tek bir etkileşim (DNS sorgusu ya da HTTP isteği). */
public record OobEvent(String token, String type, String remoteAddress, long timeMillis, String detail) {

    /**
     * Tek satırlık, TAB ile ayrılmış kodlama — {@link RemoteOobClient}'ın uzak bir
     * {@link OobServer}'dan HTTP üzerinden olay çekerken kullandığı tel biçimi
     * ({@code Annotations}/{@code Notebook}'daki satır-tabanlı kalıcılıkla aynı yaklaşım).
     */
    public String toLine() {
        return escape(token) + "\t" + escape(type) + "\t" + escape(remoteAddress) + "\t" + timeMillis + "\t" + escape(detail);
    }

    /** {@link #toLine()}'ın tersi; biçim bozuksa {@code null} döner (çağıran satırı atlamalı). */
    public static OobEvent fromLine(String line) {
        String[] p = line.split("\t", 5);
        if (p.length < 5) {
            return null;
        }
        try {
            return new OobEvent(unescape(p[0]), unescape(p[1]), unescape(p[2]), Long.parseLong(p[3]), unescape(p[4]));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String unescape(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                out.append(switch (next) {
                    case 't' -> '\t';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case '\\' -> '\\';
                    default -> next;
                });
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
