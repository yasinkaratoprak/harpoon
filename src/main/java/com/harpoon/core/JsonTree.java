package com.harpoon.core;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.NumericNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Structural (tree / JSON-pointer) editing of a JSON document for the body editor's JSON mode. Parsing goes
 * through the parser of the shared bounded {@link Json} codec (size, depth, duplicate-key limits), so untrusted
 * bodies are handled safely and invalid input is an {@link IllegalArgumentException}, never a crash.
 *
 * <p>Every edit works on a copy and returns the new root; key order of objects is preserved. A document that is
 * never edited is never re-serialized by the UI, so switching Raw -> JSON -> Raw is byte-identical. After an
 * edit the document is written again by {@link #serialize}: compact when the original had no line breaks,
 * otherwise two-space indented. Numbers keep their spelling ({@code 1.50}, {@code 1e3}); insignificant whitespace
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
        try (JsonParser p = Json.streamingParser(text.getBytes(StandardCharsets.UTF_8))) {
            if (p.nextToken() == null) {
                throw new IllegalArgumentException("Empty JSON");   // for example only a byte order mark
            }
            JsonNode root = read(p);
            if (p.nextToken() != null) {
                throw new IllegalArgumentException("Invalid JSON: text after the document");
            }
            return root;
        } catch (IOException e) {
            // Do not expose target data or credentials through parser exception messages.
            throw new IllegalArgumentException("Invalid JSON or JSON limit exceeded");
        }
    }

    /**
     * The value at the parser's current token. {@link Json#parse} would bind decimals to {@code double}, so writing
     * the document after an edit would change numbers nobody touched. Recursion is bounded by the nesting limit.
     */
    private static JsonNode read(JsonParser p) throws IOException {
        JsonNodeFactory f = JsonNodeFactory.instance;
        return switch (p.currentToken()) {
            case START_OBJECT -> {
                ObjectNode o = f.objectNode();
                while (p.nextToken() != JsonToken.END_OBJECT) {
                    String key = p.currentName();
                    p.nextToken();
                    o.set(key, read(p));
                }
                yield o;
            }
            case START_ARRAY -> {
                ArrayNode a = f.arrayNode();
                while (p.nextToken() != JsonToken.END_ARRAY) {
                    a.add(read(p));
                }
                yield a;
            }
            case VALUE_STRING -> f.textNode(p.getText());
            case VALUE_NUMBER_FLOAT -> new NumberAsWritten(p.getText());
            case VALUE_NUMBER_INT -> switch (p.getNumberType()) {
                // -0 is the one integer an int does not write back as it was
                case INT -> p.getText().equals("-0") ? new NumberAsWritten("-0") : f.numberNode(p.getIntValue());
                case LONG -> f.numberNode(p.getLongValue());
                default -> f.numberNode(p.getBigIntegerValue());
            };
            case VALUE_TRUE -> f.booleanNode(true);
            case VALUE_FALSE -> f.booleanNode(false);
            case VALUE_NULL -> f.nullNode();
            default -> throw new IOException("Unexpected token");
        };
    }

    /**
     * A number that is shown and written with the characters it was read from. It is not held as a BigDecimal: that
     * would lose spellings such as {@code 1e3}, and a huge exponent ({@code 1e999999999}) could be expanded to
     * gigabytes of digits. The tree only needs the text; the numeric accessors give the nearest {@code double}.
     */
    private static final class NumberAsWritten extends NumericNode {
        private static final long serialVersionUID = 1L;
        private final String text;

        NumberAsWritten(String text) {
            this.text = text;
        }

        @Override
        public String asText() {
            return text;
        }

        @Override
        public void serialize(JsonGenerator g, SerializerProvider provider) throws IOException {
            g.writeNumber(text);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof NumberAsWritten n && n.text.equals(text);
        }

        @Override
        public int hashCode() {
            return text.hashCode();
        }

        @Override
        public JsonToken asToken() {
            return JsonToken.VALUE_NUMBER_FLOAT;
        }

        @Override
        public JsonParser.NumberType numberType() {
            return JsonParser.NumberType.DOUBLE;
        }

        @Override
        public Number numberValue() {
            return doubleValue();
        }

        @Override
        public double doubleValue() {
            return Double.parseDouble(text);
        }

        @Override
        public int intValue() {
            return (int) doubleValue();
        }

        @Override
        public long longValue() {
            return (long) doubleValue();
        }

        @Override
        public BigDecimal decimalValue() {
            return BigDecimal.valueOf(doubleValue());
        }

        @Override
        public BigInteger bigIntegerValue() {
            return decimalValue().toBigInteger();
        }

        @Override
        public boolean canConvertToInt() {
            double d = doubleValue();
            return d >= Integer.MIN_VALUE && d <= Integer.MAX_VALUE;
        }

        @Override
        public boolean canConvertToLong() {
            double d = doubleValue();
            return d >= Long.MIN_VALUE && d <= Long.MAX_VALUE;
        }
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
