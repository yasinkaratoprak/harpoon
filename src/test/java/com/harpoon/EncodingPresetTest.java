package com.harpoon;

import com.harpoon.core.Decoder;
import com.harpoon.core.EncodingPreset;
import com.harpoon.core.PayloadTransform;
import com.harpoon.core.PayloadTransforms;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class EncodingPresetTest {

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] value) {
        return new String(value, StandardCharsets.UTF_8);
    }

    @Test
    void percentPresetsRoundTripAsciiAndNonAscii() {
        byte[] original = bytes("a b/şğü%2f");

        byte[] encoded = Decoder.apply(EncodingPreset.PERCENT_ENCODE, original);
        assertEquals("a+b%2F%C5%9F%C4%9F%C3%BC%252f", text(encoded));
        assertArrayEquals(original, Decoder.apply(EncodingPreset.PERCENT_DECODE, encoded));

        byte[] doubleEncoded = Decoder.apply(EncodingPreset.DOUBLE_PERCENT_ENCODE, original);
        assertArrayEquals(original, Decoder.apply(EncodingPreset.DOUBLE_PERCENT_DECODE, doubleEncoded));
    }

    @Test
    void unicodePercentEscapesRoundTripUtf16CodeUnits() {
        byte[] original = bytes("Aş😀/");

        byte[] encoded = Decoder.apply(EncodingPreset.UNICODE_PERCENT_ENCODE, original);
        assertEquals("%u0041%u015F%uD83D%uDE00%u002F", text(encoded));
        assertArrayEquals(original, Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, encoded));
    }

    @Test
    void unicodeBackslashEscapesRoundTripUtf16CodeUnits() {
        byte[] original = bytes("Aş😀/");

        byte[] encoded = Decoder.apply(EncodingPreset.UNICODE_ESCAPE_ENCODE, original);
        assertEquals("\\u0041\\u015F\\uD83D\\uDE00\\u002F", text(encoded));
        assertArrayEquals(original, Decoder.apply(EncodingPreset.UNICODE_ESCAPE_DECODE, encoded));
    }

    @Test
    void percentHexCasePresetsOnlyChangeEscapeDigits() {
        assertEquals("a%2F%C3%A9%zz", text(Decoder.apply(EncodingPreset.PERCENT_HEX_UPPERCASE,
                bytes("a%2f%c3%a9%zz"))));
        assertEquals("a%2f%c3%a9%zz", text(Decoder.apply(EncodingPreset.PERCENT_HEX_LOWERCASE,
                bytes("a%2F%C3%A9%zz"))));
        assertEquals("ş", text(Decoder.apply(EncodingPreset.PERCENT_HEX_LOWERCASE,
                bytes("ş"))));
    }

    @Test
    void pathSeparatorPresetsCoverLiteralAndEncodedVariants() {
        byte[] original = bytes("../a\\b/c");

        assertEquals("../a/b/c", text(Decoder.apply(EncodingPreset.PATH_SEPARATOR_FORWARD_SLASH, original)));
        assertEquals("..\\a\\b\\c", text(Decoder.apply(EncodingPreset.PATH_SEPARATOR_BACKSLASH, original)));
        assertEquals("..%2Fa%2Fb%2Fc", text(
                Decoder.apply(EncodingPreset.PATH_SEPARATOR_ENCODED_FORWARD_SLASH, original)));
        assertEquals("..%5Ca%5Cb%5Cc", text(
                Decoder.apply(EncodingPreset.PATH_SEPARATOR_ENCODED_BACKSLASH, original)));
    }

    @Test
    void canonicalNormalizationPreservesReservedEscapesAndNfc() {
        assertEquals("/café/%2F/~", text(Decoder.apply(EncodingPreset.NORMALIZE_CANONICAL,
                bytes("\\cafe\u0301/%2f/%7e"))));
    }

    // ---- fixes from the encoding-normalization-presets verification ----

    @Test
    void canonicalNormalizationLeavesNonAsciiAfterAPercentSignAlone() {
        // 'İ' (U+0130) and 'ı' (U+0131) used to be read as the hex digits '0' and '1'.
        assertEquals("a%İıb", text(Decoder.apply(EncodingPreset.NORMALIZE_CANONICAL, bytes("a%İıb"))));
        assertEquals("100%Ł0", text(Decoder.apply(EncodingPreset.NORMALIZE_CANONICAL, bytes("100%Ł0"))));
        assertEquals("İ~%2F", text(Decoder.apply(EncodingPreset.NORMALIZE_CANONICAL, bytes("İ%7e%2f"))));
    }

    @Test
    void unicodeDecodersOnlyAcceptAsciiHexDigits() {
        String fullWidth = "\\u\uFF10\uFF10\uFF14\uFF11";
        String arabicIndic = "%u\u0660\u0660\u0664\u0661";
        assertEquals(fullWidth, text(Decoder.apply(EncodingPreset.UNICODE_ESCAPE_DECODE, bytes(fullWidth))));
        assertEquals(arabicIndic, text(Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, bytes(arabicIndic))));
        assertEquals("Ab", text(Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, bytes("%u0041%u0062"))));
    }

    @Test
    void anUnpairedSurrogateEscapeStaysAsWritten() {
        assertEquals("%uD800x", text(Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, bytes("%uD800x"))));
        assertEquals("a\\uDC00", text(Decoder.apply(EncodingPreset.UNICODE_ESCAPE_DECODE, bytes("a\\uDC00"))));
        assertEquals("%uD800A", text(Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, bytes("%uD800%u0041"))),
                "a high surrogate that is not followed by a low one stays; what follows is still decoded");
        assertEquals("😀", text(Decoder.apply(EncodingPreset.UNICODE_PERCENT_DECODE, bytes("%uD83D%uDE00"))));
    }

    @Test
    void textPresetsRejectInvalidUtf8InsteadOfReplacingBytes() {
        byte[] invalid = {(byte) 0xC3, 0x28};
        assertThrows(IllegalArgumentException.class,
                () -> Decoder.apply(EncodingPreset.UNICODE_ESCAPE_ENCODE, invalid));
        assertThrows(IllegalArgumentException.class,
                () -> Decoder.apply(EncodingPreset.NORMALIZE_CANONICAL, invalid));
    }

    @Test
    void encodingPresetRuleUsesExistingOrderedRuleList() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(PayloadTransform.Type.ENCODING_PRESET,
                EncodingPreset.PERCENT_ENCODE.name()));
        rules.add(new PayloadTransform(PayloadTransform.Type.ENCODING_PRESET,
                EncodingPreset.PERCENT_HEX_LOWERCASE.name()));

        assertEquals("a+b%2f", rules.applyAll("a b/"));
        assertEquals(2, rules.rules().size());
    }

    @Test
    void payloadRuleDoesNotReplaceInvalidDecodedBytes() {
        PayloadTransform rule = new PayloadTransform(PayloadTransform.Type.ENCODING_PRESET,
                EncodingPreset.PERCENT_DECODE.name());

        assertEquals("%FF", rule.apply("%FF"));
    }
}
