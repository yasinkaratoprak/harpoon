package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.List;

/**
 * Structural (tree / JSON-pointer) editing of a JSON document for the body editor's JSON mode. Parsing goes
 * through the shared bounded {@link Json} codec (size, depth, duplicate-key limits), so untrusted bodies are
 * handled safely and invalid input is an {@link IllegalArgumentException}, never a crash.
 *
 * <p>Every edit works on a copy and returns the new root; key order of objects is preserved. A document that is
 * never edited is never re-serialized by the UI, so switching Raw -> JSON -> Raw is byte-identical. After an
 * edit the document is written again by {@link #serialize}: compact when the original had no line breaks,
 * otherwise two-space indented. Insignificant whitespace, number spellings such as {@code 1.50} or {@code 1e3}
 * and escape spellings (for example {@code é}) are not preserved by that rewrite.
 */
public final class JsonTree {

    public enum Kind { OBJECT, ARRAY, STRING, NUMBER, BOOLEAN, NULL }

    private JsonTree() {
    }

    public static Kind kind(JsonNode n) {
        if (n.isObject()) {
            return Kind.OBJECT;
        }
        if (n.isArray()) {
            return Kind.ARRAY;
        }
        if (n.isNumber()) {
            return Kind.NUMBER;
        }
        if (n.isBoolean()) {
            return Kind.BOOLEAN;
        }
        if (n.isNull()) {
            return Kind.NULL;
        }
        return Kind.STRING;
    }

    /** @throws IllegalArgumentException when the text is not one valid JSON document within the limits */
    public static JsonNode parse(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("Empty JSON");
        }
        return Json.parse(text);
    }

    public static boolean isJson(String text) {
        try {
            parse(text);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** True when the text spans several lines, so a re-serialization should be indented too. */
    public static boolean looksIndented(String text) {
        return text != null && text.strip().indexOf('\n') >= 0;
    }

    public static String serialize(JsonNode root, boolean indented) {
        return indented ? Json.writeIndented(root) : Json.write(root);
    }

    // ---- JSON pointer (RFC 6901) ----

    public static String escape(String segment) {
        return segment.replace("~", "~0").replace("/", "~1");
    }

    public static String child(String pointer, String segment) {
        return pointer + "/" + escape(segment);
    }

    static List<String> segments(String pointer) {
        List<String> out = new ArrayList<>();
        if (pointer == null || pointer.isEmpty()) {
            return out;
        }
        if (pointer.charAt(0) != '/') {
            throw new IllegalArgumentException("Not a JSON pointer: " + pointer);
        }
        for (String part : pointer.substring(1).split("/", -1)) {
            out.add(part.replace("~1", "/").replace("~0", "~"));
        }
        return out;
    }

    /** The node a pointer designates, or {@code null} when there is none. */
    public static JsonNode find(JsonNode root, String pointer) {
        JsonNode cur = root;
        for (String seg : segments(pointer)) {
            if (cur.isObject()) {
                cur = cur.get(seg);
            } else if (cur.isArray() && seg.matches("0|[1-9][0-9]*")) {
                cur = cur.get(Integer.parseInt(seg));
            } else {
                return null;
            }
            if (cur == null) {
                return null;
            }
        }
        return cur;
    }

    // ---- edits (copy on write) ----

    /** Replaces the node at {@code pointer} ("" = the whole document). */
    public static JsonNode replace(JsonNode root, String pointer, JsonNode value) {
        if (pointer.isEmpty()) {
            return value;
        }
        JsonNode copy = root.deepCopy();
        List<String> segs = segments(pointer);
        JsonNode parent = find(copy, pointerOf(segs.subList(0, segs.size() - 1)));
        String last = segs.get(segs.size() - 1);
        if (parent instanceof ObjectNode o && o.has(last)) {
            o.set(last, value);          // keeps the member's position
        } else if (parent instanceof ArrayNode a && last.matches("0|[1-9][0-9]*") && Integer.parseInt(last) < a.size()) {
            a.set(Integer.parseInt(last), value);
        } else {
            throw new IllegalArgumentException("No such node: " + pointer);
        }
        return copy;
    }

    /**
     * Sets a scalar from text typed by the user. A string stays a string whatever is typed; a number, boolean or
     * null node takes the typed JSON literal ({@code 12}, {@code true}, {@code null}) and falls back to a string.
     */
    public static JsonNode setScalar(JsonNode root, String pointer, String text) {
        JsonNode current = find(root, pointer);
        if (current == null || current.isContainerNode()) {
            throw new IllegalArgumentException("Not a scalar: " + pointer);
        }
        JsonNode value = JsonNodeFactory.instance.textNode(text);
        if (!current.isTextual()) {
            try {
                JsonNode literal = parse(text.strip());
                if (!literal.isContainerNode()) {
                    value = literal;
                }
            } catch (IllegalArgumentException ignored) {
                // not a literal: keep it as a string
            }
        }
        return replace(root, pointer, value);
    }

    /** Appends member {@code key} to the object at {@code parentPointer}. */
    public static JsonNode addMember(JsonNode root, String parentPointer, String key, JsonNode value) {
        JsonNode copy = root.deepCopy();
        if (!(find(copy, parentPointer) instanceof ObjectNode o)) {
            throw new IllegalArgumentException("Not an object: " + parentPointer);
        }
        if (o.has(key)) {
            throw new IllegalArgumentException("Key already exists: " + key);
        }
        o.set(key, value);
        return copy;
    }

    /** Appends an element to the array at {@code parentPointer}. */
    public static JsonNode addElement(JsonNode root, String parentPointer, JsonNode value) {
        JsonNode copy = root.deepCopy();
        if (!(find(copy, parentPointer) instanceof ArrayNode a)) {
            throw new IllegalArgumentException("Not an array: " + parentPointer);
        }
        a.add(value);
        return copy;
    }

    /** Removes the member or element at {@code pointer}; the root cannot be removed. */
    public static JsonNode remove(JsonNode root, String pointer) {
        if (pointer.isEmpty()) {
            throw new IllegalArgumentException("The document root cannot be removed");
        }
        JsonNode copy = root.deepCopy();
        List<String> segs = segments(pointer);
        JsonNode parent = find(copy, pointerOf(segs.subList(0, segs.size() - 1)));
        String last = segs.get(segs.size() - 1);
        if (parent instanceof ObjectNode o && o.has(last)) {
            o.remove(last);
        } else if (parent instanceof ArrayNode a && last.matches("0|[1-9][0-9]*") && Integer.parseInt(last) < a.size()) {
            a.remove(Integer.parseInt(last));
        } else {
            throw new IllegalArgumentException("No such node: " + pointer);
        }
        return copy;
    }

    /** A fresh value of the given kind (empty string, 0, false, null, {} or []). */
    public static JsonNode defaultFor(Kind kind) {
        JsonNodeFactory f = JsonNodeFactory.instance;
        return switch (kind) {
            case OBJECT -> f.objectNode();
            case ARRAY -> f.arrayNode();
            case STRING -> f.textNode("");
            case NUMBER -> f.numberNode(0);
            case BOOLEAN -> f.booleanNode(false);
            case NULL -> f.nullNode();
        };
    }

    private static String pointerOf(List<String> segs) {
        StringBuilder sb = new StringBuilder();
        for (String s : segs) {
            sb.append('/').append(escape(s));
        }
        return sb.toString();
    }
}
