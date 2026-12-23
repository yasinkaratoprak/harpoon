package com.harpoon;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.JsonTree;
import com.harpoon.core.JsonTree.Kind;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** An edit in the JSON tree must leave every number it did not touch exactly as it was written. */
class JsonTreeNumbersTest {

    private static final String NUMBERS = "[0.12345678901234567890,1e400,-1E+400,1e-400,1.0,1e3,1.50,-0.0,-0,0,"
            + "12345678901234567890123456789,-9223372036854775809,3.0E0]";

    @Test
    void untouchedNumbersKeepTheirSpellingAfterEveryKindOfEdit() {
        JsonNode root = JsonTree.parse("{\"n\":" + NUMBERS + ",\"s\":\"old\"}");
        assertEquals("{\"n\":" + NUMBERS + ",\"s\":\"new\"}",
                JsonTree.serialize(JsonTree.setScalar(root, "/s", "new"), false));
        assertEquals("{\"n\":" + NUMBERS + "}", JsonTree.serialize(JsonTree.remove(root, "/s"), false));
        assertEquals("{\"n\":" + NUMBERS + ",\"s\":\"old\",\"k\":0}",
                JsonTree.serialize(JsonTree.addMember(root, "", "k", JsonTree.defaultFor(Kind.NUMBER)), false));
        assertEquals("{\"n\":" + NUMBERS.replace("]", ",\"\"]") + ",\"s\":\"old\"}",
                JsonTree.serialize(JsonTree.addElement(root, "/n", JsonTree.defaultFor(Kind.STRING)), false));
        assertEquals("{\"n\":null,\"s\":\"old\"}",
                JsonTree.serialize(JsonTree.replace(root, "/n", JsonTree.defaultFor(Kind.NULL)), false));
    }

    @Test
    void indentedDocumentsKeepNumberSpellingsToo() {
        String pretty = "{\n  \"a\": 1.50,\n  \"b\": [\n    1e400,\n    -0.0\n  ],\n  \"s\": \"%s\"\n}";
        JsonNode root = JsonTree.parse(pretty.formatted("old"));
        assertEquals(pretty.formatted("new"), JsonTree.serialize(JsonTree.setScalar(root, "/s", "new"), true));
    }

    @Test
    void hugeExponentsAreWrittenAsTheyAreNotExpanded() {
        // The last exponent does not even fit an int, which BigDecimal would refuse.
        String doc = "[1e999999999,-1.5E-999999999,1e99999999999,\"%s\"]";
        JsonNode root = JsonTree.parse(doc.formatted("old"));
        assertEquals("1e999999999", root.get(0).toString());   // what the Value column shows
        assertEquals("1e999999999", root.get(0).asText());
        JsonNode edited = JsonTree.setScalar(root, "/3", "new");
        assertEquals(doc.formatted("new"), JsonTree.serialize(edited, false));
        assertTrue(JsonTree.serialize(edited, true).length() < 100);
    }

    @Test
    void typedNumbersAreTakenAsTypedAndStayNumbers() {
        JsonNode root = JsonTree.parse("{\"a\":1.0,\"b\":2.50}");
        JsonNode edited = JsonTree.setScalar(root, "/a", " 7.10 ");
        assertEquals("{\"a\":7.10,\"b\":2.50}", JsonTree.serialize(edited, false));
        assertEquals(Kind.NUMBER, JsonTree.kind(JsonTree.find(edited, "/a")));
        assertEquals(Kind.NUMBER, JsonTree.kind(JsonTree.find(edited, "/b")));
        assertEquals("{\"a\":\"NaN\",\"b\":2.50}", JsonTree.serialize(JsonTree.setScalar(root, "/a", "NaN"), false));
        assertEquals("{\"a\":1.0,\"b\":2.50}", JsonTree.serialize(root, false), "the original is never mutated");
    }

    @Test
    void theLimitsOfTheSharedCodecStillApply() {
        assertTrue(JsonTree.isJson("[".repeat(64) + "]".repeat(64)));
        for (String bad : new String[] {"{\"a\":1.0,\"a\":2.0}", "[{\"x\":{\"a\":1,\"a\":1}}]", "1.0 2.0", "[1.0]]",
                "\uFEFF", "[1.]", "[01.5]", "[NaN]", "[1.0", "{\"a\":1.0,}", "[".repeat(65) + "]".repeat(65),
                "0." + "1".repeat(1100), "1".repeat(1100), "\"" + "x".repeat(1_000_001) + "\""}) {
            String shown = bad.substring(0, Math.min(40, bad.length()));
            assertFalse(JsonTree.isJson(bad), shown);
            assertThrows(IllegalArgumentException.class, () -> JsonTree.parse(bad), shown);
        }
    }
}
