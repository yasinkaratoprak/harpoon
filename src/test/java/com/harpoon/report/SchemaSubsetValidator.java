package com.harpoon.report;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.URI;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A small JSON Schema (draft-04) validator for tests: exactly the keywords the official SARIF 2.1.0 schema uses.
 * Rather than silently skipping a keyword it does not implement, it refuses the schema, so a schema update cannot
 * quietly weaken the check. No new dependency is needed for it.
 */
final class SchemaSubsetValidator {
    private static final Set<String> ANNOTATIONS = Set.of("$schema", "id", "title", "description", "default", "definitions");
    private static final Set<String> SUPPORTED = Set.of("$ref", "type", "properties", "required", "additionalProperties",
            "items", "minItems", "uniqueItems", "enum", "pattern", "minimum", "maximum", "anyOf", "oneOf", "format");

    private final JsonNode root;

    SchemaSubsetValidator(JsonNode schema) {
        this.root = schema;
        checkKeywords(schema, false);
    }

    /** Every violation, as "json/pointer: problem"; empty when the instance is valid. */
    List<String> validate(JsonNode instance) {
        List<String> errors = new ArrayList<>();
        check(root, instance, "", errors);
        return errors;
    }

    private void checkKeywords(JsonNode schema, boolean namesMap) {
        if (!schema.isObject()) return;
        for (var field : schema.properties()) {
            String key = field.getKey();
            JsonNode value = field.getValue();
            if (namesMap) { checkKeywords(value, false); continue; }
            if (!ANNOTATIONS.contains(key) && !SUPPORTED.contains(key))
                throw new IllegalArgumentException("schema keyword not implemented by the test validator: " + key);
            switch (key) {
                case "properties", "definitions" -> checkKeywords(value, true);
                case "items", "additionalProperties" -> checkKeywords(value, false);
                case "anyOf", "oneOf" -> value.forEach(s -> checkKeywords(s, false));
                case "format" -> {
                    if (!Set.of("uri", "uri-reference", "date-time").contains(value.asText()))
                        throw new IllegalArgumentException("format not implemented: " + value.asText());
                }
                default -> { }
            }
        }
    }

    private void check(JsonNode schema, JsonNode value, String at, List<String> errors) {
        if (schema.has("$ref")) {
            String ref = schema.get("$ref").asText();
            if (!ref.startsWith("#/")) throw new IllegalArgumentException("non-local $ref: " + ref);
            check(root.at(ref.substring(1)), value, at, errors);
            return;
        }
        if (schema.has("type") && !typeMatches(schema.get("type"), value)) {
            errors.add(at + ": expected " + schema.get("type") + " but was " + value.getNodeType());
            return;
        }
        if (schema.has("enum")) {
            boolean found = false;
            for (JsonNode option : schema.get("enum")) found |= option.equals(value);
            if (!found) errors.add(at + ": " + value + " not in " + schema.get("enum"));
        }
        if (value.isTextual()) {
            String s = value.asText();
            if (schema.has("pattern") && !Pattern.compile(schema.get("pattern").asText()).matcher(s).find())
                errors.add(at + ": '" + s + "' does not match " + schema.get("pattern").asText());
            if (schema.has("format")) format(schema.get("format").asText(), s, at, errors);
        }
        if (value.isNumber()) {
            if (schema.has("minimum") && value.asDouble() < schema.get("minimum").asDouble()) errors.add(at + ": below minimum");
            if (schema.has("maximum") && value.asDouble() > schema.get("maximum").asDouble()) errors.add(at + ": above maximum");
        }
        if (value.isArray()) {
            if (schema.has("minItems") && value.size() < schema.get("minItems").asInt()) errors.add(at + ": too few items");
            if (schema.path("uniqueItems").asBoolean(false)) {
                Set<JsonNode> seen = new HashSet<>();
                for (JsonNode item : value) if (!seen.add(item)) errors.add(at + ": duplicate item " + item);
            }
            if (schema.has("items")) for (int i = 0; i < value.size(); i++) check(schema.get("items"), value.get(i), at + "/" + i, errors);
        }
        if (value.isObject()) {
            for (JsonNode name : schema.path("required")) if (!value.has(name.asText())) errors.add(at + ": missing required " + name.asText());
            JsonNode properties = schema.path("properties");
            for (Map.Entry<String, JsonNode> field : value.properties()) {
                String path = at + "/" + field.getKey();
                if (properties.has(field.getKey())) check(properties.get(field.getKey()), field.getValue(), path, errors);
                else if (schema.has("additionalProperties")) {
                    JsonNode extra = schema.get("additionalProperties");
                    if (extra.isBoolean()) { if (!extra.asBoolean()) errors.add(path + ": property not allowed"); }
                    else check(extra, field.getValue(), path, errors);
                }
            }
        }
        if (schema.has("anyOf")) {
            boolean any = false;
            for (JsonNode option : schema.get("anyOf")) any |= quiet(option, value, at).isEmpty();
            if (!any) errors.add(at + ": matches none of anyOf");
        }
        if (schema.has("oneOf")) {
            int matches = 0;
            for (JsonNode option : schema.get("oneOf")) if (quiet(option, value, at).isEmpty()) matches++;
            if (matches != 1) errors.add(at + ": matches " + matches + " of oneOf");
        }
    }

    private List<String> quiet(JsonNode schema, JsonNode value, String at) {
        List<String> errors = new ArrayList<>();
        check(schema, value, at, errors);
        return errors;
    }

    private static boolean typeMatches(JsonNode type, JsonNode value) {
        if (type.isArray()) {
            for (JsonNode t : type) if (typeMatches(t, value)) return true;
            return false;
        }
        return switch (type.asText()) {
            case "object" -> value.isObject();
            case "array" -> value.isArray();
            case "string" -> value.isTextual();
            case "boolean" -> value.isBoolean();
            case "integer" -> value.isIntegralNumber();
            case "number" -> value.isNumber();
            case "null" -> value.isNull();
            default -> throw new IllegalArgumentException("unknown type " + type);
        };
    }

    private static void format(String format, String s, String at, List<String> errors) {
        try {
            switch (format) {
                case "uri" -> { if (!new URI(s).isAbsolute()) errors.add(at + ": not an absolute URI: " + s); }
                case "uri-reference" -> new URI(s);
                case "date-time" -> OffsetDateTime.parse(s);
                default -> throw new IllegalArgumentException(format);
            }
        } catch (Exception e) {
            errors.add(at + ": invalid " + format + ": " + s);
        }
    }
}
