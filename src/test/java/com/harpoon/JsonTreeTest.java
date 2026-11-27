package com.harpoon;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.JsonTree;
import com.harpoon.core.JsonTree.Kind;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonTreeTest {

    private static final String DOC = "{\"zeta\":1,\"alpha\":{\"list\":[10,{\"deep\":\"x\"},null],\"flag\":true},\"a/b\":\"slash\",\"m~n\":2}";

    @Test
    void parsingAndNoEditSerializationKeepKeyOrderAndValues() {
        JsonNode root = JsonTree.parse(DOC);
        assertEquals(DOC, JsonTree.serialize(root, false));              // compact original round-trips exactly
        assertEquals("zeta", root.fieldNames().next());
        String pretty = "{\n  \"a\": 1,\n  \"b\": [\n    1,\n    2\n  ]\n}";
        assertTrue(JsonTree.looksIndented(pretty));
        assertFalse(JsonTree.looksIndented(DOC));
        assertEquals(pretty, JsonTree.serialize(JsonTree.parse(pretty), true), "indented style is two spaces, key: value");
    }

    @Test
    void invalidJsonIsRejectedGracefully() {
        for (String bad : new String[] {"", "  ", "{", "{\"a\":1,}", "[1,2", "not json", "{\"a\":1}{\"b\":2}", "{\"a\":1,\"a\":2}"}) {
            assertFalse(JsonTree.isJson(bad), bad);
            assertThrows(IllegalArgumentException.class, () -> JsonTree.parse(bad), bad);
        }
        assertTrue(JsonTree.isJson("[]"));
        assertTrue(JsonTree.isJson("\"just a string\""));
        assertTrue(JsonTree.isJson("42"));
    }

    @Test
    void pointersEscapeAndFindNodesAtAnyDepth() {
        JsonNode root = JsonTree.parse(DOC);
        assertEquals("/alpha/list/1/deep", JsonTree.child(JsonTree.child(JsonTree.child(JsonTree.child("", "alpha"), "list"), "1"), "deep"));
        assertEquals("/a~1b", JsonTree.child("", "a/b"));
        assertEquals("/m~0n", JsonTree.child("", "m~n"));
        assertEquals("slash", JsonTree.find(root, "/a~1b").asText());
        assertEquals(2, JsonTree.find(root, "/m~0n").asInt());
        assertEquals("x", JsonTree.find(root, "/alpha/list/1/deep").asText());
        assertTrue(JsonTree.find(root, "/alpha/list/2").isNull());
        assertNull(JsonTree.find(root, "/alpha/list/9"));
        assertNull(JsonTree.find(root, "/nope/deeper"));
        assertSame(root, JsonTree.find(root, ""));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.find(root, "no-slash"));
    }

    private static void assertSame(Object a, Object b) {
        org.junit.jupiter.api.Assertions.assertSame(a, b);
    }

    @Test
    void changingValuesAtVariousDepthsKeepsOrderAndTypes() {
        JsonNode root = JsonTree.parse(DOC);
        JsonNode a = JsonTree.setScalar(root, "/zeta", "99");                       // number stays a number
        assertEquals("{\"zeta\":99,", JsonTree.serialize(a, false).substring(0, 11));
        assertTrue(JsonTree.find(a, "/zeta").isNumber());
        JsonNode b = JsonTree.setScalar(root, "/alpha/list/1/deep", "changed");     // nested in an array element
        assertEquals("changed", JsonTree.find(b, "/alpha/list/1/deep").asText());
        JsonNode c = JsonTree.setScalar(root, "/alpha/flag", "false");              // boolean literal
        assertTrue(JsonTree.find(c, "/alpha/flag").isBoolean() && !JsonTree.find(c, "/alpha/flag").asBoolean());
        JsonNode d = JsonTree.setScalar(root, "/a~1b", "123");                      // a string stays a string
        assertTrue(JsonTree.find(d, "/a~1b").isTextual());
        JsonNode e = JsonTree.setScalar(root, "/alpha/list/0", "not a literal");    // number -> falls back to string
        assertEquals("not a literal", JsonTree.find(e, "/alpha/list/0").asText());
        JsonNode f = JsonTree.setScalar(root, "/alpha/list/2", "5");                // null -> number
        assertEquals(5, JsonTree.find(f, "/alpha/list/2").asInt());
        assertEquals(DOC, JsonTree.serialize(root, false), "the original document is never mutated");
        assertThrows(IllegalArgumentException.class, () -> JsonTree.setScalar(root, "/alpha", "x"));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.setScalar(root, "/missing", "x"));
        // key order is unchanged by edits
        assertEquals("[zeta, alpha, a/b, m~n]", java.util.stream.StreamSupport.stream(
                java.util.Spliterators.spliteratorUnknownSize(a.fieldNames(), 0), false).toList().toString());
    }

    @Test
    void addingMembersAndElementsAtVariousDepths() {
        JsonNode root = JsonTree.parse(DOC);
        JsonNode a = JsonTree.addMember(root, "/alpha", "extra", JsonTree.defaultFor(Kind.NUMBER));
        assertEquals("{\"list\":[10,{\"deep\":\"x\"},null],\"flag\":true,\"extra\":0}", JsonTree.find(a, "/alpha").toString());
        JsonNode b = JsonTree.addElement(root, "/alpha/list", JsonTree.defaultFor(Kind.OBJECT));
        assertEquals(4, JsonTree.find(b, "/alpha/list").size());
        assertTrue(JsonTree.find(b, "/alpha/list/3").isObject());
        JsonNode c = JsonTree.addMember(b, "/alpha/list/3", "k", JsonTree.defaultFor(Kind.ARRAY));
        assertTrue(JsonTree.find(c, "/alpha/list/3/k").isArray());
        JsonNode d = JsonTree.addElement(JsonTree.parse("[]"), "", JsonTree.defaultFor(Kind.STRING));
        assertEquals("[\"\"]", JsonTree.serialize(d, false));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.addMember(root, "/alpha", "flag", JsonTree.defaultFor(Kind.NULL)));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.addMember(root, "/alpha/list", "k", JsonTree.defaultFor(Kind.NULL)));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.addElement(root, "/alpha", JsonTree.defaultFor(Kind.NULL)));
    }

    @Test
    void removingMembersAndElementsAtVariousDepths() {
        JsonNode root = JsonTree.parse(DOC);
        JsonNode a = JsonTree.remove(root, "/zeta");
        assertEquals("alpha", a.fieldNames().next());
        JsonNode b = JsonTree.remove(root, "/alpha/list/1");
        assertEquals("[10,null]", JsonTree.find(b, "/alpha/list").toString());
        JsonNode c = JsonTree.remove(root, "/alpha/list/1/deep");
        assertEquals("{}", JsonTree.find(c, "/alpha/list/1").toString());
        JsonNode d = JsonTree.remove(root, "/a~1b");
        assertFalse(d.has("a/b"));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.remove(root, ""));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.remove(root, "/alpha/list/7"));
        assertThrows(IllegalArgumentException.class, () -> JsonTree.remove(root, "/ghost"));
    }

    @Test
    void replacingNodesChangesTypeAndRoot() {
        JsonNode root = JsonTree.parse(DOC);
        JsonNode a = JsonTree.replace(root, "/alpha", JsonTree.defaultFor(Kind.NULL));
        assertTrue(JsonTree.find(a, "/alpha").isNull());
        assertEquals("[]", JsonTree.serialize(JsonTree.replace(root, "", JsonTree.defaultFor(Kind.ARRAY)), false));
        assertEquals(Kind.OBJECT, JsonTree.kind(root));
        assertEquals(Kind.STRING, JsonTree.kind(JsonTree.find(root, "/a~1b")));
        assertEquals(Kind.NUMBER, JsonTree.kind(JsonTree.find(root, "/zeta")));
        assertEquals(Kind.BOOLEAN, JsonTree.kind(JsonTree.find(root, "/alpha/flag")));
        assertEquals(Kind.NULL, JsonTree.kind(JsonTree.find(root, "/alpha/list/2")));
        assertEquals(Kind.ARRAY, JsonTree.kind(JsonTree.find(root, "/alpha/list")));
    }

    @Test
    void largeIntegersAndUnicodeSurviveARewrite() {
        JsonNode root = JsonTree.parse("{\"big\":12345678901234567890,\"s\":\"çğ😀\"}");
        JsonNode edited = JsonTree.setScalar(root, "/s", "yeni çğ");
        assertEquals("{\"big\":12345678901234567890,\"s\":\"yeni çğ\"}", JsonTree.serialize(edited, false));
    }
}
