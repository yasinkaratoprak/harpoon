package com.harpoon.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/** URL/Base64/Hex/HTML/Gzip dönüştürmeleri ve MD5/SHA özetleri; Decoder sekmesinin iş mantığı. */
public final class Decoder {

    private static final int MAX_GZIP_DECOMPRESSED_BYTES = 32 * 1024 * 1024;

    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();
    private static final char[] HEX_UPPER = "0123456789ABCDEF".toCharArray();

    private static final Map<String, String> NAMED_ENTITIES = Map.ofEntries(
            Map.entry("amp", "&"), Map.entry("lt", "<"), Map.entry("gt", ">"),
            Map.entry("quot", "\""), Map.entry("apos", "'"), Map.entry("nbsp", "\u00A0"),
            Map.entry("copy", "\u00A9"), Map.entry("reg", "\u00AE"), Map.entry("euro", "\u20AC"),
            Map.entry("mdash", "\u2014"), Map.entry("ndash", "\u2013"), Map.entry("hellip", "\u2026"),
            Map.entry("laquo", "\u00AB"), Map.entry("raquo", "\u00BB"));

    private static final List<DecodeOp> GUESS_OPS =
            List.of(DecodeOp.GZIP_DECOMPRESS, DecodeOp.BASE64_DECODE, DecodeOp.URL_DECODE, DecodeOp.HEX_DECODE);

    private Decoder() {
    }

    /**
     * Dönüştürür. Geçersiz girişte (bozuk Base64/Hex/URL escape, geçersiz gzip)
     * IllegalArgumentException fırlatır.
     */
    public static byte[] apply(DecodeOp op, byte[] input) {
        byte[] safe = input == null ? new byte[0] : input;
        return switch (op) {
            case URL_ENCODE -> urlEncode(safe);
            case URL_DECODE -> urlDecode(safe);
            case BASE64_ENCODE -> Base64.getEncoder().encode(safe);
            case BASE64_DECODE -> base64Decode(safe);
            case HEX_ENCODE -> hexEncode(safe);
            case HEX_DECODE -> hexDecode(safe);
            case HTML_ENCODE -> htmlEncode(safe);
            case HTML_DECODE -> htmlDecode(safe);
            case GZIP_COMPRESS -> gzipCompress(safe);
            case GZIP_DECOMPRESS -> gzipDecompress(safe);
            case MD5 -> digest("MD5", safe);
            case SHA1 -> digest("SHA-1", safe);
            case SHA256 -> digest("SHA-256", safe);
        };
    }

    /** Applies a named encoding/normalization preset using the same byte-oriented Decoder pipeline. */
    public static byte[] apply(EncodingPreset preset, byte[] input) {
        byte[] safe = input == null ? new byte[0] : input;
        return switch (preset) {
            case PERCENT_ENCODE -> apply(DecodeOp.URL_ENCODE, safe);
            case DOUBLE_PERCENT_ENCODE -> apply(DecodeOp.URL_ENCODE,
                    apply(DecodeOp.URL_ENCODE, safe));
            case PERCENT_DECODE -> apply(DecodeOp.URL_DECODE, safe);
            case DOUBLE_PERCENT_DECODE -> apply(DecodeOp.URL_DECODE,
                    apply(DecodeOp.URL_DECODE, safe));
            case UNICODE_PERCENT_ENCODE -> unicodePercentEncode(safe);
            case UNICODE_PERCENT_DECODE -> unicodePercentDecode(safe);
            case UNICODE_ESCAPE_ENCODE -> unicodeEscapeEncode(safe);
            case UNICODE_ESCAPE_DECODE -> unicodeEscapeDecode(safe);
            case PERCENT_HEX_UPPERCASE -> percentHexCase(safe, true);
            case PERCENT_HEX_LOWERCASE -> percentHexCase(safe, false);
            case PATH_SEPARATOR_FORWARD_SLASH, PATH_SEPARATOR_BACKSLASH,
                    PATH_SEPARATOR_ENCODED_FORWARD_SLASH, PATH_SEPARATOR_ENCODED_BACKSLASH ->
                    pathSeparator(safe, preset);
            case NORMALIZE_CANONICAL -> normalizeCanonical(safe);
        };
    }

    /**
     * Canonicalizes a URL path (or similar text): Unicode NFC, every backslash becomes '/', percent-escapes of
     * unreserved characters are decoded and all other escapes get upper-case hex. Reserved escapes such as
     * {@code %2F} are never decoded, and text that only looks like an escape is left as it is.
     */
    public static byte[] normalizeCanonical(byte[] input) {
        byte[] safe = input == null ? new byte[0] : input;
        String text = strictUtf8(safe);
        text = Normalizer.normalize(text, Normalizer.Form.NFC).replace('\\', '/');
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '%' && i + 2 < text.length()) {
                // Only ASCII hex digits: casting a char like 'İ' (U+0130) to a byte would read it as '0'.
                int hi = asciiHexValue(text.charAt(i + 1));
                int lo = asciiHexValue(text.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    int value = (hi << 4) | lo;
                    if (isCanonicalUnreserved(value)) {
                        out.append((char) value);
                    } else {
                        out.append('%').append(HEX_UPPER[hi]).append(HEX_UPPER[lo]);
                    }
                    i += 2;
                    continue;
                }
            }
            out.append(c);
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * "Akıllı çöz": GZIP_DECOMPRESS, BASE64_DECODE, URL_DECODE, HEX_DECODE arasından uygulanabilen
     * (istisna fırlatmayan, sonucu değiştiren) ve yazdırılabilir-ASCII oranını belirgin biçimde
     * kötüleştirmeyen ilk adımı bu öncelik sırasıyla seçip dizi oluşturur (en fazla 5 adım).
     * Hiçbir adım uygulanamazsa boş liste döner.
     */
    public static List<DecodeOp> guessChain(byte[] input) {
        if (input == null || input.length == 0) {
            return List.of();
        }
        List<DecodeOp> chain = new ArrayList<>();
        byte[] current = input;
        double currentScore = printableRatio(current);
        for (int step = 0; step < 5; step++) {
            DecodeOp chosenOp = null;
            byte[] chosenResult = null;
            double chosenScore = 0;
            for (DecodeOp op : GUESS_OPS) {
                if (op == DecodeOp.URL_DECODE && !hasPercentHex(current)) {
                    // Salt '+' içeren düz metinlerin ("1+1=2" gibi) yanlışlıkla URL-encoded sanılmasını önle.
                    continue;
                }
                byte[] result;
                try {
                    result = apply(op, current);
                } catch (IllegalArgumentException e) {
                    continue;
                }
                if (result.length == 0 || Arrays.equals(result, current)) {
                    continue;
                }
                double score = printableRatio(result);
                // Sonuç mevcut durumdan belirgin biçimde kötüleşmiyorsa ya da geçerli bir GZIP
                // başlığı (0x1f 0x8b) ortaya çıkardıysa (ör. base64(gzip(...)) zinciri) uygulanabilir sayılır.
                if (score >= currentScore - 0.05 || isGzipMagic(result)) {
                    chosenOp = op;
                    chosenResult = result;
                    chosenScore = score;
                    break;
                }
            }
            if (chosenOp == null) {
                break;
            }
            chain.add(chosenOp);
            current = chosenResult;
            currentScore = chosenScore;
        }
        return chain;
    }

    private static boolean hasPercentHex(byte[] b) {
        for (int i = 0; i + 2 < b.length; i++) {
            if (b[i] == '%' && hexValue(b[i + 1]) >= 0 && hexValue(b[i + 2]) >= 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean isGzipMagic(byte[] b) {
        return b != null && b.length >= 2 && (b[0] & 0xFF) == 0x1f && (b[1] & 0xFF) == 0x8b;
    }

    private static double printableRatio(byte[] b) {
        if (b.length == 0) {
            return 0;
        }
        int printable = 0;
        for (byte x : b) {
            int v = x & 0xFF;
            if ((v >= 0x20 && v < 0x7F) || v == '\t' || v == '\n' || v == '\r') {
                printable++;
            }
        }
        return (double) printable / b.length;
    }

    private static byte[] unicodePercentEncode(byte[] input) {
        String text = strictUtf8(input);
        StringBuilder out = new StringBuilder(text.length() * 6);
        for (int i = 0; i < text.length(); i++) {
            appendUnicodeEscape(out, text.charAt(i), '%');
        }
        return out.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] unicodeEscapeEncode(byte[] input) {
        String text = strictUtf8(input);
        StringBuilder out = new StringBuilder(text.length() * 6);
        for (int i = 0; i < text.length(); i++) {
            appendUnicodeEscape(out, text.charAt(i), '\\');
        }
        return out.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void appendUnicodeEscape(StringBuilder out, char c, char prefix) {
        out.append(prefix).append('u')
                .append(HEX_UPPER[(c >>> 12) & 0xF])
                .append(HEX_UPPER[(c >>> 8) & 0xF])
                .append(HEX_UPPER[(c >>> 4) & 0xF])
                .append(HEX_UPPER[c & 0xF]);
    }

    private static byte[] unicodePercentDecode(byte[] input) {
        return decodeUnicodeEscapes(input, '%');
    }

    private static byte[] unicodeEscapeDecode(byte[] input) {
        return decodeUnicodeEscapes(input, '\\');
    }

    /**
     * Decodes {@code <prefix>uXXXX} escapes; only ASCII hex digits count (not, say, full-width or Arabic-Indic
     * digits). A surrogate is decoded only as part of a high+low pair: an unpaired one cannot be written as UTF-8
     * (it would turn into "?"), so its escape stays as written.
     */
    private static byte[] decodeUnicodeEscapes(byte[] input, char prefix) {
        String text = strictUtf8(input);
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); ) {
            int value = unicodeEscapeAt(text, i, prefix);
            if (value >= 0) {
                char c = (char) value;
                if (!Character.isSurrogate(c)) {
                    out.append(c);
                    i += 6;
                    continue;
                }
                int low = Character.isHighSurrogate(c) ? unicodeEscapeAt(text, i + 6, prefix) : -1;
                if (low >= 0 && Character.isLowSurrogate((char) low)) {
                    out.append(c).append((char) low);
                    i += 12;
                    continue;
                }
                // unpaired surrogate: copied below character by character, unchanged
            }
            out.append(text.charAt(i++));
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** The value of a {@code <prefix>uXXXX} escape starting at {@code i}, or -1 when there is none. */
    private static int unicodeEscapeAt(String text, int i, char prefix) {
        if (i + 5 >= text.length() || text.charAt(i) != prefix || text.charAt(i + 1) != 'u') {
            return -1;
        }
        int value = 0;
        for (int j = 2; j < 6; j++) {
            int digit = asciiHexValue(text.charAt(i + j));
            if (digit < 0) {
                return -1;
            }
            value = (value << 4) | digit;
        }
        return value;
    }

    /** {@link #hexValue} for a char; only ASCII hex digits count. */
    private static int asciiHexValue(char c) {
        return c < 0x80 ? hexValue((byte) c) : -1;
    }

    private static byte[] percentHexCase(byte[] input, boolean upper) {
        byte[] out = input.clone();
        for (int i = 0; i + 2 < out.length; i++) {
            if (out[i] != '%') {
                continue;
            }
            if (hexValue(out[i + 1]) >= 0 && hexValue(out[i + 2]) >= 0) {
                out[i + 1] = hexDigit(out[i + 1], upper);
                out[i + 2] = hexDigit(out[i + 2], upper);
                i += 2;
            }
        }
        return out;
    }

    private static byte hexDigit(byte value, boolean upper) {
        int digit = Character.digit(value & 0xFF, 16);
        return (byte) (upper ? HEX_UPPER[digit] : HEX_LOWER[digit]);
    }

    private static byte[] pathSeparator(byte[] input, EncodingPreset preset) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length);
        for (byte value : input) {
            boolean separator = value == '/' || value == '\\';
            switch (preset) {
                case PATH_SEPARATOR_FORWARD_SLASH -> out.write(value == '\\' ? '/' : value);
                case PATH_SEPARATOR_BACKSLASH -> out.write(value == '/' ? '\\' : value);
                case PATH_SEPARATOR_ENCODED_FORWARD_SLASH -> {
                    if (separator) {
                        out.write('%');
                        out.write('2');
                        out.write('F');
                    } else {
                        out.write(value);
                    }
                }
                case PATH_SEPARATOR_ENCODED_BACKSLASH -> {
                    if (separator) {
                        out.write('%');
                        out.write('5');
                        out.write('C');
                    } else {
                        out.write(value);
                    }
                }
                default -> out.write(value);
            }
        }
        return out.toByteArray();
    }

    private static String strictUtf8(byte[] input) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(input)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Preset requires valid UTF-8 text", e);
        }
    }

    // ---- URL ----

    /**
     * application/x-www-form-urlencoded tarzı: unreserved karakterler (harf, rakam, '-' '_' '.' '*')
     * olduğu gibi kalır, boşluk '+' olur, geri kalan her bayt %XX olarak büyük harf hex ile yazılır.
     */
    private static byte[] urlEncode(byte[] input) {
        StringBuilder sb = new StringBuilder();
        for (byte bb : input) {
            int b = bb & 0xFF;
            if (isUnreserved(b)) {
                sb.append((char) b);
            } else if (b == ' ') {
                sb.append('+');
            } else {
                sb.append('%').append(HEX_UPPER[b >>> 4]).append(HEX_UPPER[b & 0xF]);
            }
        }
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static boolean isUnreserved(int b) {
        return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
                || b == '-' || b == '_' || b == '.' || b == '*';
    }

    private static boolean isCanonicalUnreserved(int b) {
        return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
                || b == '-' || b == '_' || b == '.' || b == '~';
    }

    private static byte[] urlDecode(byte[] input) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length);
        for (int i = 0; i < input.length; i++) {
            int b = input[i] & 0xFF;
            if (b == '+') {
                out.write(' ');
            } else if (b == '%') {
                if (i + 2 >= input.length) {
                    throw new IllegalArgumentException(
                            "Invalid URL encoding: expected two hex characters after '%'");
                }
                int hi = hexValue(input[i + 1]);
                int lo = hexValue(input[i + 2]);
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException(
                            "Invalid URL encoding: expected a valid hex character after '%'");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else {
                out.write(b);
            }
        }
        return out.toByteArray();
    }

    // ---- Base64 ----

    private static byte[] base64Decode(byte[] input) {
        // Çevredeki/satır içi ASCII boşlukları temizle, URL-safe (-/_) alfabeyi ve eksik '=' dolgusunu destekle.
        byte[] norm = new byte[input.length + 2];
        int len = 0;
        for (byte b : input) {
            if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                continue;
            }
            if (b == '-') {
                norm[len++] = '+';
            } else if (b == '_') {
                norm[len++] = '/';
            } else {
                norm[len++] = b;
            }
        }
        int rem = len % 4;
        if (rem == 2) {
            norm[len++] = '=';
            norm[len++] = '=';
        } else if (rem == 3) {
            norm[len++] = '=';
        }
        try {
            return Base64.getDecoder().decode(Arrays.copyOf(norm, len));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 input: " + e.getMessage(), e);
        }
    }

    // ---- Hex ----

    private static byte[] hexEncode(byte[] input) {
        StringBuilder sb = new StringBuilder(input.length * 2);
        for (byte bb : input) {
            int v = bb & 0xFF;
            sb.append(HEX_LOWER[v >>> 4]).append(HEX_LOWER[v & 0xF]);
        }
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] hexDecode(byte[] input) {
        if (input.length % 2 != 0) {
            throw new IllegalArgumentException("Invalid hex input: character count is odd, must be even");
        }
        byte[] out = new byte[input.length / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = hexValue(input[i * 2]);
            int lo = hexValue(input[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex input: invalid character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static int hexValue(byte b) {
        return Character.digit(b & 0xFF, 16);
    }

    // ---- HTML ----

    private static byte[] htmlEncode(byte[] input) {
        String s = new String(input, StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] htmlDecode(byte[] input) {
        String s = new String(input, StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c != '&') {
                sb.append(c);
                i++;
                continue;
            }
            int maxSemi = Math.min(s.length(), i + 16);
            int semi = -1;
            for (int j = i + 1; j < maxSemi; j++) {
                char ch = s.charAt(j);
                if (ch == ';') {
                    semi = j;
                    break;
                }
                if (ch == '&') {
                    break;
                }
            }
            String decoded = semi < 0 ? null : decodeEntity(s.substring(i + 1, semi));
            if (decoded == null) {
                sb.append(c);
                i++;
            } else {
                sb.append(decoded);
                i = semi + 1;
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String decodeEntity(String entity) {
        try {
            if (entity.startsWith("#x") || entity.startsWith("#X")) {
                return new String(Character.toChars(Integer.parseInt(entity.substring(2), 16)));
            }
            if (entity.startsWith("#")) {
                return new String(Character.toChars(Integer.parseInt(entity.substring(1))));
            }
        } catch (IllegalArgumentException e) {
            return null;
        }
        return NAMED_ENTITIES.get(entity);
    }

    // ---- Gzip ----

    private static byte[] gzipCompress(byte[] input) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (GZIPOutputStream gz = new GZIPOutputStream(bos)) {
                gz.write(input);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new IllegalArgumentException("Gzip compression failed: " + e.getMessage(), e);
        }
    }

    private static byte[] gzipDecompress(byte[] input) {
        try (GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(input))) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = gz.read(buf)) >= 0) {
                total += n;
                if (total > MAX_GZIP_DECOMPRESSED_BYTES) {
                    throw new IllegalArgumentException("Gzip decompressed size exceeds 32 MB safety limit");
                }
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalArgumentException("Invalid gzip data: " + e.getMessage(), e);
        }
    }

    // ---- Özetler ----

    private static byte[] digest(String algorithm, byte[] input) {
        try {
            byte[] hash = MessageDigest.getInstance(algorithm).digest(input);
            return hexEncode(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Digest algorithm not found: " + algorithm, e);
        }
    }
}
