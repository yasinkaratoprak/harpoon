package com.harpoon.core;

/**
 * Ham baytları klasik "offset | onaltılık baytlar | ascii" hex döküm metnine çevirir.
 * Salt-okunur bir gösterim yardımcısıdır; etkileşimli düzenleme desteklemez.
 */
public final class HexDump {

    private static final int BYTES_PER_LINE = 16;

    private HexDump() {
    }

    /** {@code data} için satır satır hex döküm üretir; boş/null girdi için boş dize döner. */
    public static String hex(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (int offset = 0; offset < data.length; offset += BYTES_PER_LINE) {
            if (offset > 0) {
                out.append('\n');
            }
            out.append(String.format("%08x  ", offset));
            int lineLen = Math.min(BYTES_PER_LINE, data.length - offset);
            for (int col = 0; col < BYTES_PER_LINE; col++) {
                if (col < lineLen) {
                    out.append(String.format("%02x ", data[offset + col] & 0xFF));
                } else {
                    out.append("   ");
                }
                if (col == 7) {
                    out.append(' ');
                }
            }
            out.append(" |");
            for (int col = 0; col < lineLen; col++) {
                int b = data[offset + col] & 0xFF;
                out.append(b >= 0x20 && b < 0x7f ? (char) b : '.');
            }
            out.append('|');
        }
        return out.toString();
    }
}
