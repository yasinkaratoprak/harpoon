package com.harpoon;

import com.harpoon.core.PayloadTransform;
import com.harpoon.core.PayloadTransform.Type;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PayloadTransformTest {

    @Test
    void decodeOpBase64Encode() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE");
        String payload = "hello";
        String expected = Base64.getEncoder().encodeToString("hello".getBytes(StandardCharsets.UTF_8));
        assertEquals(expected, rule.apply(payload));
    }

    @Test
    void decodeOpBase64Decode() {
        String encoded = Base64.getEncoder().encodeToString("hello".getBytes(StandardCharsets.UTF_8));
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE");
        assertEquals("hello", rule.apply(encoded));
    }

    @Test
    void decodeOpUrlEncode() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "URL_ENCODE");
        String result = rule.apply("hello world&test");
        // URL encoding replaces space with + and & with %26
        assertEquals("hello+world%26test", result);
    }

    @Test
    void decodeOpUrlDecode() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "URL_DECODE");
        assertEquals("hello world&test", rule.apply("hello%20world%26test"));
    }

    @Test
    void decodeOpHexEncode() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "HEX_ENCODE");
        String result = rule.apply("abc");
        assertEquals("616263", result);
    }

    @Test
    void decodeOpHexDecode() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "HEX_DECODE");
        assertEquals("abc", rule.apply("616263"));
    }

    @Test
    void addPrefixAddsPrefixToPayload() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_PREFIX, "PREFIX_");
        assertEquals("PREFIX_payload", rule.apply("payload"));
    }

    @Test
    void addPrefixWithEmptyParam() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_PREFIX, "");
        assertEquals("payload", rule.apply("payload"));
    }

    @Test
    void addSuffixAddsSuffixToPayload() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_SUFFIX, "_SUFFIX");
        assertEquals("payload_SUFFIX", rule.apply("payload"));
    }

    @Test
    void addSuffixWithEmptyParam() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_SUFFIX, "");
        assertEquals("payload", rule.apply("payload"));
    }

    @Test
    void uppercaseConvertsPayload() {
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, null);
        assertEquals("PAYLOAD", rule.apply("payload"));
    }

    @Test
    void uppercaseIgnoresParam() {
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, "irrelevant");
        assertEquals("PAYLOAD", rule.apply("payload"));
    }

    @Test
    void lowercaseConvertsPayload() {
        PayloadTransform rule = new PayloadTransform(Type.LOWERCASE, null);
        assertEquals("payload", rule.apply("PAYLOAD"));
    }

    @Test
    void lowercaseIgnoresParam() {
        PayloadTransform rule = new PayloadTransform(Type.LOWERCASE, "irrelevant");
        assertEquals("payload", rule.apply("PAYLOAD"));
    }

    @Test
    void invalidDecodeOpEnumNameReturnsPayloadUnchanged() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "INVALID_OP_NAME");
        assertEquals("payload", rule.apply("payload"));
    }

    @Test
    void decoderExceptionReturnsPayloadUnchanged() {
        PayloadTransform rule = new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE");
        // Invalid base64 should fail, returning payload unchanged
        assertEquals("not-valid-base64!", rule.apply("not-valid-base64!"));
    }

    @Test
    void applyWithNullPayloadReturnsNull() {
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, null);
        assertEquals(null, rule.apply(null));
    }

    @Test
    void applyWithNullTypeReturnsPayloadUnchanged() {
        PayloadTransform rule = new PayloadTransform(null, "ignored");
        assertEquals("payload", rule.apply("payload"));
    }

    @Test
    void constructorWithNullParamConvertsToEmpty() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_PREFIX, null);
        assertEquals("", rule.param());
    }

    @Test
    void typeAndParamAccessors() {
        PayloadTransform rule = new PayloadTransform(Type.ADD_SUFFIX, "test");
        assertEquals(Type.ADD_SUFFIX, rule.type());
        assertEquals("test", rule.param());
    }
}
