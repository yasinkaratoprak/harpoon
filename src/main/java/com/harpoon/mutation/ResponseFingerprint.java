package com.harpoon.mutation;

import com.harpoon.core.RawHttp;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

/** SHA-256 covers the complete stored wire body, without decompression or text normalization. Timing is observational. */
public record ResponseFingerprint(int status, Map<String, List<String>> headers, int bodyLength, String bodySha256, long durationNanos) {
    public ResponseFingerprint {
        Map<String, List<String>> copy = new TreeMap<>(); headers.forEach((k, v) -> copy.put(k, List.copyOf(v)));
        headers = Collections.unmodifiableMap(copy);
    }
    public static final List<String> DEFAULT_HEADERS = List.of("content-type", "location", "etag", "cache-control", "vary", "age", "access-control-allow-origin");
    public static ResponseFingerprint of(byte[] response, Collection<String> selectedHeaders, long durationNanos) {
        int split = -1;
        for (int i = 0; i + 3 < response.length; i++) if (response[i] == 13 && response[i + 1] == 10 && response[i + 2] == 13 && response[i + 3] == 10) { split = i; break; }
        int offset = split < 0 ? response.length : split + 4;
        Set<String> wanted = new HashSet<>(); selectedHeaders.forEach(h -> wanted.add(h.toLowerCase(Locale.ROOT)));
        Map<String, List<String>> headers = new TreeMap<>();
        String head = new String(response, 0, split < 0 ? response.length : split, StandardCharsets.ISO_8859_1);
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':'); if (colon <= 0) continue;
            String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
            if (wanted.contains(name)) headers.computeIfAbsent(name, k -> new ArrayList<>()).add(line.substring(colon + 1).strip());
        }
        try {
            var digest = MessageDigest.getInstance("SHA-256"); digest.update(response, offset, response.length - offset);
            return new ResponseFingerprint(RawHttp.responseStatus(response), headers, response.length - offset,
                    HexFormat.of().formatHex(digest.digest()), Math.max(0, durationNanos));
        } catch (NoSuchAlgorithmException ex) { throw new AssertionError(ex); }
    }
    public Difference differenceFrom(ResponseFingerprint reference) {
        List<String> changed = new ArrayList<>();
        if (status != reference.status) changed.add("status");
        if (!headers.equals(reference.headers)) changed.add("headers");
        if (bodyLength != reference.bodyLength) changed.add("body length");
        if (!bodySha256.equals(reference.bodySha256)) changed.add("body SHA-256");
        return new Difference(changed, durationNanos - reference.durationNanos);
    }
    public record Difference(List<String> changed, long durationDeltaNanos) {
        public Difference { changed = List.copyOf(changed); }
        public boolean sameContent() { return changed.isEmpty(); }
        @Override public String toString() { return (sameContent() ? "Same fingerprint" : "Changed: " + String.join(", ", changed)) + "; delta ns=" + durationDeltaNanos; }
    }
}
