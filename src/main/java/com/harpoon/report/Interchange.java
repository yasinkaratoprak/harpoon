package com.harpoon.report;

import com.harpoon.core.Finding;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/** Small pieces the SARIF and DefectDojo exporters share, so both describe a finding the same way. */
final class Interchange {
    private Interchange() { }

    /**
     * Stable across exports of the same project: derived from the store's dedupe key (rule, normalised URL,
     * insertion point, proof fingerprint), hashed so the key's URL and parameter text do not leak through it.
     */
    static String stableId(Finding f) {
        String key = f.dedupeKey() == null || f.dedupeKey().isBlank() ? "finding/" + f.id() : f.dedupeKey();
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return "harpoon-" + HexFormat.of().formatHex(d, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** UTC calendar date of a stored timestamp ({@code 1970-01-01} when unknown). */
    static String date(long epochMillis) {
        return Instant.ofEpochMilli(Math.max(0, epochMillis)).atOffset(ZoneOffset.UTC).toLocalDate().toString();
    }

    static String dateTime(long epochMillis) {
        return Instant.ofEpochMilli(Math.max(0, epochMillis)).toString();
    }

    /** {@code CWE-79} → 79; anything else → null. */
    static Integer cweNumber(String id) {
        if (id == null || !id.matches("CWE-[0-9]{1,9}")) return null;
        return Integer.valueOf(id.substring(4));
    }

    /**
     * {@code host/path} as a scheme-less URL ("//host/path"): findings keep host and path but not the scheme, and
     * guessing one would be wrong. Characters a URI cannot carry (spaces, the brackets of "[REDACTED]") are
     * percent-encoded; existing {@code %XX} escapes are kept.
     */
    static String networkPath(String host, String path) {
        String h = host == null ? "" : host;
        if (h.indexOf(':') != h.lastIndexOf(':') && !h.startsWith("[")) h = "[" + h + "]";
        String p = path == null || path.isEmpty() ? "/" : path.startsWith("/") ? path : "/" + path;
        return "//" + encode(h, "-._~!$&'()*+,;=:[]") + encode(p, "-._~!$&'()*+,;=:@/?");
    }

    private static String encode(String s, String allowed) {
        StringBuilder out = new StringBuilder();
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            int b = bytes[i] & 0xff;
            boolean plain = b < 0x80 && (Character.isLetterOrDigit(b) || allowed.indexOf(b) >= 0);
            boolean escape = b == '%' && i + 2 < bytes.length && isHex(bytes[i + 1]) && isHex(bytes[i + 2]);
            if (plain || escape) out.append((char) b);
            else out.append('%').append(Character.toUpperCase(Character.forDigit(b >> 4, 16)))
                    .append(Character.toUpperCase(Character.forDigit(b & 0xf, 16)));
        }
        return out.toString();
    }

    private static boolean isHex(byte b) {
        return Character.digit(b, 16) >= 0;
    }

    /** An insertion-ordered JSON object ({@code Map.of} iteration order changes between JVM runs). */
    static Map<String, Object> object(Object... keysAndValues) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) out.put((String) keysAndValues[i], keysAndValues[i + 1]);
        return out;
    }

    static String truncate(String s, int max) {
        if (s.length() <= max) return s;
        int end = max - 1;
        if (Character.isHighSurrogate(s.charAt(end - 1))) end--;
        return s.substring(0, end) + "…";
    }
}
