package com.harpoon.core;

/** Named, reusable encoding/normalization presets shared by Decoder and Fuzzer. */
public enum EncodingPreset {
    PERCENT_ENCODE("Percent encode"),
    DOUBLE_PERCENT_ENCODE("Double percent-encode"),
    PERCENT_DECODE("Percent decode"),
    DOUBLE_PERCENT_DECODE("Double percent-decode"),
    UNICODE_PERCENT_ENCODE("Unicode %uXXXX encode"),
    UNICODE_PERCENT_DECODE("Unicode %uXXXX decode"),
    UNICODE_ESCAPE_ENCODE("Unicode \\uXXXX encode"),
    UNICODE_ESCAPE_DECODE("Unicode \\uXXXX decode"),
    PERCENT_HEX_UPPERCASE("Percent hex uppercase"),
    PERCENT_HEX_LOWERCASE("Percent hex lowercase"),
    PATH_SEPARATOR_FORWARD_SLASH("Path separator: /"),
    PATH_SEPARATOR_BACKSLASH("Path separator: \\"),
    PATH_SEPARATOR_ENCODED_FORWARD_SLASH("Path separator: %2F"),
    PATH_SEPARATOR_ENCODED_BACKSLASH("Path separator: %5C"),
    NORMALIZE_CANONICAL("Normalize canonical");

    private final String label;

    EncodingPreset(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
