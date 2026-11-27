package com.harpoon.mutation;

import java.nio.charset.StandardCharsets;
import java.util.*;

/** Single, explicit mutations; body/framing bytes are never parsed or repaired. */
public record Mutation(String label, Preset preset, String header, String value, String verb) {
    public enum Preset {
        HEADER_ADD("Header: add"), HEADER_REMOVE("Header: remove"), HEADER_DUPLICATE("Header: duplicate (routing-sensitive)"),
        HEADER_CASE("Header: alternate case"), PERCENT("Path/query: percent bytes"), DOUBLE_PERCENT("Path/query: double-percent bytes"),
        UNICODE("Path/query: Unicode %u00XX"), SLASH_DOUBLE("Path: doubled slashes"), SLASH_ENCODED("Path: encoded slashes"),
        SLASH_BACKSLASH("Path: backslashes"), DOT_SEGMENT("Path: /./ normalization"),
        TRAVERSAL_NORMALIZATION("Path: inert segment/../ normalization"), VERB("Verb substitution (may change state)");
        private final String label;
        Preset(String label) { this.label = label; }
        public String label() { return label; }
        @Override public String toString() { return label; }
    }
    public Mutation {
        Objects.requireNonNull(preset); Objects.requireNonNull(label);
        header = header == null ? "" : header; value = value == null ? "" : value; verb = verb == null ? "" : verb;
        if (preset.name().startsWith("HEADER")) {
            if (!header.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) throw new IllegalArgumentException("Invalid header name");
            if (value.chars().anyMatch(c -> c < 32 && c != 9 || c > 255 || c == 127)) throw new IllegalArgumentException("Invalid header value");
            if (Set.of("content-length", "transfer-encoding").contains(header.toLowerCase(Locale.ROOT)))
                throw new IllegalArgumentException("Framing header mutations belong in the byte-exact raw tool");
        }
        if (preset == Preset.VERB && !verb.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) throw new IllegalArgumentException("Invalid verb");
    }
    public byte[] apply(byte[] baseline) {
        String wire = new String(baseline, StandardCharsets.ISO_8859_1);
        int split = wire.indexOf("\r\n\r\n");
        if (split < 0) throw new IllegalArgumentException("Matrix requires CRLF-delimited HTTP/1 headers");
        List<String> lines = new ArrayList<>(List.of(wire.substring(0, split).split("\r\n", -1)));
        String[] first = lines.getFirst().split(" ", 3);
        if (first.length != 3 || !first[1].startsWith("/") || !first[2].startsWith("HTTP/1."))
            throw new IllegalArgumentException("Matrix requires an origin-form HTTP/1 request");
        if (preset.name().startsWith("HEADER")) {
            List<Integer> matching = new ArrayList<>();
            for (int i = 1; i < lines.size(); i++) {
                int colon = lines.get(i).indexOf(':');
                if (colon > 0 && lines.get(i).substring(0, colon).equalsIgnoreCase(header)) matching.add(i);
                if (lines.get(i).startsWith(" ") || lines.get(i).startsWith("\t")) throw new IllegalArgumentException("Folded headers are not supported by matrix presets");
            }
            switch (preset) {
                case HEADER_ADD -> lines.add(header + ": " + value);
                case HEADER_REMOVE -> { for (int i = matching.size() - 1; i >= 0; i--) lines.remove((int) matching.get(i)); }
                case HEADER_DUPLICATE -> {
                    if (matching.isEmpty()) throw new IllegalArgumentException("Duplicate requires an existing selected header");
                    lines.add(lines.get(matching.getFirst()));
                }
                case HEADER_CASE -> {
                    if (matching.isEmpty()) throw new IllegalArgumentException("Case change requires an existing selected header");
                    StringBuilder name = new StringBuilder();
                    for (int i = 0; i < header.length(); i++) name.append(i % 2 == 0 ? Character.toLowerCase(header.charAt(i)) : Character.toUpperCase(header.charAt(i)));
                    for (int index : matching) lines.set(index, name + lines.get(index).substring(lines.get(index).indexOf(':')));
                }
                default -> throw new AssertionError();
            }
        } else {
            if (preset == Preset.VERB) first[0] = verb;
            else first[1] = target(first[1]);
            lines.set(0, String.join(" ", first));
        }
        byte[] head = (String.join("\r\n", lines) + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] body = Arrays.copyOfRange(baseline, split + 4, baseline.length);
        byte[] result = Arrays.copyOf(head, head.length + body.length);
        System.arraycopy(body, 0, result, head.length, body.length); return result;
    }
    private String target(String target) {
        int question = target.indexOf('?');
        String path = question < 0 ? target : target.substring(0, question), query = question < 0 ? "" : target.substring(question);
        return switch (preset) {
            case SLASH_DOUBLE -> "/" + path.substring(1).replace("/", "//") + query;
            case SLASH_ENCODED -> "/" + path.substring(1).replace("/", "%2F") + query;
            case SLASH_BACKSLASH -> "/" + path.substring(1).replace("/", "\\") + query;
            case DOT_SEGMENT -> "/./" + path.substring(1) + query;
            case TRAVERSAL_NORMALIZATION -> "/harpoon-control/../" + path.substring(1) + query;
            case PERCENT, DOUBLE_PERCENT, UNICODE -> encode(target);
            default -> throw new AssertionError();
        };
    }
    private String encode(String target) {
        StringBuilder encoded = new StringBuilder();
        for (int i = 0; i < target.length(); i++) {
            char c = target.charAt(i);
            if ("/?&=".indexOf(c) >= 0) encoded.append(c);
            else if (preset == Preset.UNICODE) encoded.append(String.format(Locale.ROOT, "%%u%04X", (int) c));
            else encoded.append(preset == Preset.DOUBLE_PERCENT ? "%25" : "%").append(String.format(Locale.ROOT, "%02X", (int) c));
        }
        return encoded.toString();
    }
}
