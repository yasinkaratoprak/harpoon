package com.harpoon;

import com.harpoon.core.PayloadTransform;
import com.harpoon.core.PayloadTransform.Type;
import com.harpoon.core.PayloadTransforms;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PayloadTransformsTest {

    @Test
    void emptyRulesReturnsPayloadUnchanged() {
        PayloadTransforms rules = new PayloadTransforms();
        String result = rules.applyAll("test payload");
        assertEquals("test payload", result);
    }

    @Test
    void addRule() {
        PayloadTransforms rules = new PayloadTransforms();
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, null);
        rules.add(rule);
        assertEquals(1, rules.rules().size());
        assertTrue(rules.rules().contains(rule));
    }

    @Test
    void removeRule() {
        PayloadTransforms rules = new PayloadTransforms();
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, null);
        rules.add(rule);
        rules.remove(rule);
        assertEquals(0, rules.rules().size());
    }

    @Test
    void addNullRuleIgnored() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(null);
        assertTrue(rules.rules().isEmpty());
    }

    @Test
    void applyAddPrefix() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_PREFIX, "PREFIX_"));
        String result = rules.applyAll("payload");
        assertEquals("PREFIX_payload", result);
    }

    @Test
    void applyAddSuffix() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_SUFFIX, "_SUFFIX"));
        String result = rules.applyAll("payload");
        assertEquals("payload_SUFFIX", result);
    }

    @Test
    void applyUppercase() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.UPPERCASE, null));
        String result = rules.applyAll("test payload");
        assertEquals("TEST PAYLOAD", result);
    }

    @Test
    void applyLowercase() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.LOWERCASE, null));
        String result = rules.applyAll("TEST PAYLOAD");
        assertEquals("test payload", result);
    }

    @Test
    void applyBase64Encode() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        String result = rules.applyAll("hello");
        assertEquals("aGVsbG8=", result);
    }

    @Test
    void applyBase64EncodeThenDecode() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_ENCODE"));
        rules.add(new PayloadTransform(Type.DECODE_OP, "BASE64_DECODE"));
        String result = rules.applyAll("hello world");
        assertEquals("hello world", result);
    }

    @Test
    void applyUrlEncode() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "URL_ENCODE"));
        String result = rules.applyAll("hello world");
        assertTrue(result.contains("hello"));
        assertFalse(result.equals("hello world"));
    }

    @Test
    void multipleRulesApplyInOrder() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_PREFIX, "START_"));
        rules.add(new PayloadTransform(Type.ADD_SUFFIX, "_END"));
        rules.add(new PayloadTransform(Type.UPPERCASE, null));
        String result = rules.applyAll("test");
        assertEquals("START_TEST_END", result);
    }

    @Test
    void invalidDecodeOpReturnsPayloadUnchanged() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "INVALID_OP_NAME"));
        String result = rules.applyAll("payload");
        assertEquals("payload", result);
    }

    @Test
    void rulesReturnCopy() {
        PayloadTransforms rules = new PayloadTransforms();
        PayloadTransform rule = new PayloadTransform(Type.UPPERCASE, null);
        rules.add(rule);

        List<PayloadTransform> list1 = rules.rules();
        List<PayloadTransform> list2 = rules.rules();

        assertFalse(list1 == list2);
        assertEquals(list1, list2);
    }

    @Test
    void addPrefixWithEmptyParam() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_PREFIX, ""));
        String result = rules.applyAll("test");
        assertEquals("test", result);
    }

    @Test
    void addPrefixWithNullParam() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_PREFIX, null));
        String result = rules.applyAll("test");
        assertEquals("test", result);
    }

    @Test
    void combineMultiplePrefixesAndSuffixes() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.ADD_PREFIX, "["));
        rules.add(new PayloadTransform(Type.ADD_SUFFIX, "]"));
        rules.add(new PayloadTransform(Type.ADD_PREFIX, "{"));
        rules.add(new PayloadTransform(Type.ADD_SUFFIX, "}"));
        String result = rules.applyAll("test");
        assertEquals("{[test]}", result);
    }

    @Test
    void applyHexEncode() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "HEX_ENCODE"));
        String result = rules.applyAll("AB");
        assertEquals("4142", result);
    }

    @Test
    void applyHexEncodeThenDecode() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "HEX_ENCODE"));
        rules.add(new PayloadTransform(Type.DECODE_OP, "HEX_DECODE"));
        String result = rules.applyAll("test");
        assertEquals("test", result);
    }

    @Test
    void htmlEncodingRoundTrip() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.DECODE_OP, "HTML_ENCODE"));
        rules.add(new PayloadTransform(Type.DECODE_OP, "HTML_DECODE"));
        String result = rules.applyAll("<tag>");
        assertEquals("<tag>", result);
    }

    @Test
    void caseConversionThenPrefix() {
        PayloadTransforms rules = new PayloadTransforms();
        rules.add(new PayloadTransform(Type.LOWERCASE, null));
        rules.add(new PayloadTransform(Type.ADD_PREFIX, "sqlmap_"));
        String result = rules.applyAll("PAYLOAD");
        assertEquals("sqlmap_payload", result);
    }

    @Test
    void removeRuleFromMiddle() {
        PayloadTransforms rules = new PayloadTransforms();
        PayloadTransform r1 = new PayloadTransform(Type.ADD_PREFIX, "A");
        PayloadTransform r2 = new PayloadTransform(Type.ADD_PREFIX, "B");
        PayloadTransform r3 = new PayloadTransform(Type.ADD_PREFIX, "C");
        rules.add(r1);
        rules.add(r2);
        rules.add(r3);

        rules.remove(r2);
        String result = rules.applyAll("test");
        assertEquals("CAtest", result);
    }
}
