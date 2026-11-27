package com.harpoon.core.check;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Finding;
import com.harpoon.core.Json;
import com.harpoon.core.Severity;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Parses and validates a {@code .hcheck.json} file into an {@link HCheck}, or throws a
 * {@link CheckValidationException} that names exactly where and why it failed. The format is versioned by a required
 * {@code "format"} field so older files keep a clear error as the format grows. Nothing here executes anything; it
 * only builds the data model.
 */
public final class CheckLoader {

    /** The format version this loader understands. */
    public static final int FORMAT = 1;

    private CheckLoader() {
    }

    /** A check file is a few hundred bytes of JSON; anything near this size is not one. */
    public static final int MAX_FILE_BYTES = 256 * 1024;

    /** Hard ceilings a file cannot raise: they are what keeps a custom check from flooding or stalling a target. */
    public static final double MIN_RPS = 0.2;
    public static final double MAX_RPS = 10;
    public static final int MAX_REQUESTS = 200;
    public static final int MAX_REPEAT = 5;
    public static final long MAX_TIME_DIFF_MS = 20_000;
    public static final int MAX_REGEX_CHARS = 2_000;
    public static final int MAX_MATCHERS = 200;
    public static final int MAX_TEXT_CHARS = 2_000;

    private static final Set<String> TOP_KEYS = Set.of("format", "id", "name", "severity", "confidence", "tags",
            "type", "safe", "evidence", "rate", "passive", "active");

    /** Field names that ask for something the format deliberately cannot do; they get a refusal, not a shrug. */
    private static final Map<String, String> UNSUPPORTED = unsupported();

    private static Map<String, String> unsupported() {
        Map<String, String> m = new HashMap<>();
        for (String k : List.of("code", "script", "scripts", "javascript", "js", "exec", "command", "cmd", "shell",
                "eval", "python", "java", "lua")) {
            m.put(k, "code execution is not supported");
        }
        for (String k : List.of("headless", "browser", "chrome", "chromium", "page", "navigate")) {
            m.put(k, "headless/browser steps are not supported");
        }
        for (String k : List.of("file", "files", "path", "read", "write", "protocol", "network", "tcp", "udp", "dns",
                "ssl", "socket", "websocket", "host", "port", "url", "urls")) {
            m.put(k, "file access and custom network targets or protocols are not supported");
        }
        for (String k : List.of("workflow", "workflows", "requests", "steps", "flow", "http", "raw", "extractors",
                "variables", "payloads")) {
            m.put(k, "multi-request workflows are not supported");
        }
        return Map.copyOf(m);
    }

    /**
     * Reads one check file. Only a regular file of a sane size is read at all: a FIFO would block forever and a
     * device such as /dev/zero would never end, so anything else is refused before a byte is read, and the read
     * itself stops at the size limit even if the file grows underneath.
     */
    public static HCheck load(Path file) {
        String name = file.getFileName().toString();
        byte[] bytes;
        try {
            BasicFileAttributes attrs = Files.readAttributes(file, BasicFileAttributes.class);
            if (!attrs.isRegularFile()) {
                throw new CheckValidationException(name, "$", "not a regular file (directory, pipe or device)");
            }
            if (attrs.size() > MAX_FILE_BYTES) {
                throw new CheckValidationException(name, "$", "file is too large (" + attrs.size()
                        + " bytes; the limit is " + MAX_FILE_BYTES + ")");
            }
            try (InputStream in = Files.newInputStream(file)) {
                bytes = in.readNBytes(MAX_FILE_BYTES + 1);
            }
        } catch (IOException e) {
            throw new CheckValidationException(name, "$", "cannot read file: " + e.getMessage());
        }
        if (bytes.length > MAX_FILE_BYTES) {
            throw new CheckValidationException(name, "$", "file is too large (the limit is " + MAX_FILE_BYTES
                    + " bytes)");
        }
        return parse(bytes, name);
    }

    public static HCheck parse(byte[] bytes, String fileName) {
        if (bytes.length > MAX_FILE_BYTES) {
            throw new CheckValidationException(fileName, "$", "file is too large (the limit is " + MAX_FILE_BYTES
                    + " bytes)");
        }
        JsonNode root;
        try {
            root = Json.parse(bytes);
        } catch (RuntimeException e) {
            throw new CheckValidationException(fileName, "$", "invalid JSON: " + e.getMessage());
        }
        if (root == null || !root.isObject()) {
            throw new CheckValidationException(fileName, "$", "the top level must be a JSON object");
        }
        return parse(root, fileName);
    }

    public static HCheck parse(String json, String fileName) {
        return parse(json.getBytes(java.nio.charset.StandardCharsets.UTF_8), fileName);
    }

    private static HCheck parse(JsonNode root, String file) {
        onlyKeys(root, TOP_KEYS, file, "");
        int format = intField(root, "format", file, "format", FORMAT);
        if (format != FORMAT) {
            throw new CheckValidationException(file, "format", "unsupported format version " + format
                    + " (this build understands " + FORMAT + ")");
        }
        String id = requiredString(root, "id", file);
        if (!id.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) {
            throw new CheckValidationException(file, "id",
                    "must be 1-64 characters of letters, digits, dot, dash or underscore");
        }
        String name = oneLine(optionalString(root, "name", id, file, "name"));
        if (name.isBlank()) {
            name = id;
        }
        Severity severity = severity(requiredString(root, "severity", file), file);
        Finding.Confidence confidence = confidence(optionalString(root, "confidence", "firm", file, "confidence"),
                file);
        List<String> tags = stringArray(root, "tags", file);
        HCheck.Type type = type(requiredString(root, "type", file), file);
        boolean safe = safe(root.get("safe"), file);
        String evidence = optionalString(root, "evidence", "", file, "evidence");

        int[] matchers = new int[1];
        HCheck.Passive passive = null;
        HCheck.Active active = null;
        HCheck.RateLimit rate = HCheck.RateLimit.NONE;
        if (type == HCheck.Type.PASSIVE) {
            forbid(root, "active", file, "a passive check has no \"active\" block");
            forbid(root, "rate", file, "\"rate\" applies to active checks only");
            JsonNode p = object(required(root, "passive", file), file, "passive");
            onlyKeys(p, Set.of("match"), file, "passive");
            Matcher m = matcher(required(p, "match", file, "passive.match"), file, "passive.match", matchers);
            if (m.usesOob()) {
                throw new CheckValidationException(file, "passive.match",
                        "the oob matcher needs an active check (a passive check sends nothing to call back)");
            }
            passive = new HCheck.Passive(m);
        } else {
            forbid(root, "passive", file, "an active check has no \"passive\" block");
            rate = rate(root.get("rate"), file);
            JsonNode a = object(required(root, "active", file), file, "active");
            onlyKeys(a, Set.of("mutation", "control", "repeat", "match"), file, "active");
            String mutation = template(requiredString(a, "mutation", file, "active.mutation"), file,
                    "active.mutation");
            String control = template(optionalString(a, "control", "{{value}}", file, "active.control"), file,
                    "active.control");
            int repeat = intField(a, "repeat", file, "active.repeat", 1);
            if (repeat < 1 || repeat > MAX_REPEAT) {
                throw new CheckValidationException(file, "active.repeat",
                        "must be between 1 and " + MAX_REPEAT + ", got " + repeat);
            }
            Matcher matcher = matcher(required(a, "match", file, "active.match"), file, "active.match", matchers);
            boolean oobInMutation = mutation.contains("{{oob}}");
            if (control.contains("{{oob}}")) {
                throw new CheckValidationException(file, "active.control",
                        "{{oob}} belongs in the mutation; the control must stay benign");
            }
            if (matcher.usesOob() && !oobInMutation) {
                throw new CheckValidationException(file, "active.match",
                        "the oob matcher needs {{oob}} in active.mutation");
            }
            if (oobInMutation && !matcher.usesOob()) {
                throw new CheckValidationException(file, "active.mutation",
                        "{{oob}} is used but nothing would observe the callback; add an { \"oob\": true } matcher");
            }
            active = new HCheck.Active(mutation, control, matcher, repeat);
        }
        return new HCheck(id, name, severity, confidence, tags, type, safe, passive, active, evidence, rate);
    }

    /** {@code safe} is a real JSON boolean or absent; "true", 1 and friends are a mistake worth pointing out. */
    private static boolean safe(JsonNode node, String file) {
        if (node == null || node.isNull()) {
            return false;
        }
        if (!node.isBoolean()) {
            throw new CheckValidationException(file, "safe", "must be true or false (a JSON boolean), got "
                    + node.getNodeType());
        }
        return node.booleanValue();
    }

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{([^{}]*)}}");

    private static String template(String text, String file, String path) {
        if (text.length() > MAX_TEXT_CHARS) {
            throw new CheckValidationException(file, path, "is too long (the limit is " + MAX_TEXT_CHARS
                    + " characters)");
        }
        java.util.regex.Matcher m = PLACEHOLDER.matcher(text);
        while (m.find()) {
            if (!Set.of("value", "random", "oob").contains(m.group(1))) {
                throw new CheckValidationException(file, path, "unknown placeholder {{" + m.group(1)
                        + "}}; expected {{value}}, {{random}} or {{oob}}");
            }
        }
        return text;
    }

    /** Refuses any key outside {@code allowed}, naming the unsupported capability when the key asks for one. */
    private static void onlyKeys(JsonNode node, Set<String> allowed, String file, String path) {
        for (Iterator<String> it = node.fieldNames(); it.hasNext(); ) {
            String key = it.next();
            if (allowed.contains(key)) {
                continue;
            }
            String where = path.isEmpty() ? key : path + "." + key;
            String why = UNSUPPORTED.get(key.toLowerCase(Locale.ROOT));
            throw new CheckValidationException(file, shortened(where), why != null
                    ? why + " by the check format (declarative HTTP matching only)"
                    : "unknown field; expected one of " + new TreeSet<>(allowed));
        }
    }

    private static String shortened(String s) {
        String t = oneLine(s);
        return t.length() <= 120 ? t : t.substring(0, 120) + "…";
    }

    private static String oneLine(String s) {
        return s.replaceAll("[\\p{Cntrl}\\p{Cf}]", " ").strip();
    }

    private static void forbid(JsonNode root, String field, String file, String reason) {
        if (root.has(field)) {
            throw new CheckValidationException(file, field, reason);
        }
    }

    private static JsonNode object(JsonNode node, String file, String path) {
        if (!node.isObject()) {
            throw new CheckValidationException(file, path, "must be a JSON object, got " + node.getNodeType());
        }
        return node;
    }

    // ---- matchers ----

    private static final List<String> KINDS = List.of("status", "word", "regex", "header", "lengthDiff",
            "timeDiff", "oob", "and", "or", "not");

    private static Matcher matcher(JsonNode node, String file, String path, int[] count) {
        if (node == null || !node.isObject()) {
            throw new CheckValidationException(file, path, "a matcher must be a JSON object");
        }
        if (++count[0] > MAX_MATCHERS) {
            throw new CheckValidationException(file, path, "too many matchers (the limit is " + MAX_MATCHERS + ")");
        }
        String kind = null;
        for (String k : KINDS) {
            if (node.has(k)) {
                if (kind != null) {
                    throw new CheckValidationException(file, path, "a matcher has exactly one kind, found both \""
                            + kind + "\" and \"" + k + "\"; combine them with and/or");
                }
                kind = k;
            }
        }
        if (kind == null) {
            for (Iterator<String> it = node.fieldNames(); it.hasNext(); ) {
                String key = it.next();
                if (UNSUPPORTED.containsKey(key.toLowerCase(Locale.ROOT))) {
                    onlyKeys(node, Set.of(), file, path);   // refuses it by name: an unsupported capability
                }
            }
            throw new CheckValidationException(file, path, "unknown matcher; expected one of status, word, regex,"
                    + " header, lengthDiff, timeDiff, oob, and, or, not");
        }
        Set<String> extra = switch (kind) {
            case "word", "regex" -> Set.of("in");
            case "header" -> Set.of("matches");
            default -> Set.of();
        };
        Set<String> allowed = new java.util.HashSet<>(extra);
        allowed.add(kind);
        onlyKeys(node, allowed, file, path);
        switch (kind) {
            case "and":
                return new Matcher.And(matcherList(node.get("and"), file, path + ".and", count));
            case "or":
                return new Matcher.Or(matcherList(node.get("or"), file, path + ".or", count));
            case "not":
                return new Matcher.Not(matcher(node.get("not"), file, path + ".not", count));
            case "status":
                return status(node.get("status"), file, path + ".status");
            case "word": {
                String word = textValue(node, "word", file, path);
                if (word.isEmpty() || word.length() > MAX_TEXT_CHARS) {
                    throw new CheckValidationException(file, path + ".word", "must be 1-" + MAX_TEXT_CHARS
                            + " characters");
                }
                return new Matcher.Word(word, where(node, file, path));
            }
            case "regex":
                return new Matcher.Regex(pattern(textValue(node, "regex", file, path), file, path + ".regex"),
                        where(node, file, path));
            case "header": {
                String hdr = textValue(node, "header", file, path);
                if (!hdr.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}")) {
                    throw new CheckValidationException(file, path + ".header", "must be a header name");
                }
                Pattern value = node.hasNonNull("matches")
                        ? pattern(textValue(node, "matches", file, path), file, path + ".matches") : null;
                return new Matcher.Header(hdr, value);
            }
            case "lengthDiff": {
                JsonNode d = object(node.get("lengthDiff"), file, path + ".lengthDiff");
                onlyKeys(d, Set.of("op", "value"), file, path + ".lengthDiff");
                return new Matcher.LengthDiff(op(d, file, path + ".lengthDiff"),
                        (int) wholeNumber(d, "value", file, path + ".lengthDiff.value", -100_000_000, 100_000_000));
            }
            case "timeDiff": {
                JsonNode d = object(node.get("timeDiff"), file, path + ".timeDiff");
                onlyKeys(d, Set.of("ms"), file, path + ".timeDiff");
                return new Matcher.TimeDiff(wholeNumber(d, "ms", file, path + ".timeDiff.ms", 1, MAX_TIME_DIFF_MS));
            }
            default: {   // oob
                JsonNode o = node.get("oob");
                if (!o.isBoolean() || !o.booleanValue()) {
                    throw new CheckValidationException(file, path + ".oob", "must be true");
                }
                return new Matcher.Oob();
            }
        }
    }

    private static List<Matcher> matcherList(JsonNode node, String file, String path, int[] count) {
        if (node == null || !node.isArray() || node.isEmpty()) {
            throw new CheckValidationException(file, path, "expected a non-empty array of matchers");
        }
        List<Matcher> out = new ArrayList<>();
        for (int i = 0; i < node.size(); i++) {
            out.add(matcher(node.get(i), file, path + "[" + i + "]", count));
        }
        return out;
    }

    private static Matcher status(JsonNode node, String file, String path) {
        if (node.isIntegralNumber()) {
            return Matcher.Status.eq(statusCode(node, file, path));
        }
        if (node.isTextual()) {
            String s = node.asText().trim().toLowerCase(Locale.ROOT);
            if (s.length() == 3 && s.endsWith("xx") && s.charAt(0) >= '1' && s.charAt(0) <= '5') {
                int base = (s.charAt(0) - '0') * 100;
                return new Matcher.Status(base, base + 99);
            }
            throw new CheckValidationException(file, path, "status string must look like \"2xx\", got \"" + node.asText() + "\"");
        }
        if (node.isObject() && node.has("min") && node.has("max")) {
            onlyKeys(node, Set.of("min", "max"), file, path);
            int min = statusCode(node.get("min"), file, path + ".min");
            int max = statusCode(node.get("max"), file, path + ".max");
            if (min > max) {
                throw new CheckValidationException(file, path, "min must not be greater than max");
            }
            return new Matcher.Status(min, max);
        }
        throw new CheckValidationException(file, path, "status must be a number, \"2xx\", or {min,max}");
    }

    private static int statusCode(JsonNode node, String file, String path) {
        if (!node.isIntegralNumber() || !node.canConvertToInt() || node.asInt() < 100 || node.asInt() > 599) {
            throw new CheckValidationException(file, path, "must be a status code between 100 and 599");
        }
        return node.asInt();
    }

    private static Matcher.Where where(JsonNode node, String file, String path) {
        String in = node.has("in") ? textValue(node, "in", file, path).trim().toLowerCase(Locale.ROOT) : "body";
        return switch (in) {
            case "body" -> Matcher.Where.BODY;
            case "headers", "header" -> Matcher.Where.HEADERS;
            case "any", "all" -> Matcher.Where.ANY;
            default -> throw new CheckValidationException(file, path + ".in",
                    "must be body, headers or any, got \"" + shortened(in) + "\"");
        };
    }

    private static Matcher.Op op(JsonNode node, String file, String path) {
        String op = node.has("op") ? textValue(node, "op", file, path) : "gt";
        try {
            return Matcher.Op.byId(op);
        } catch (IllegalArgumentException e) {
            throw new CheckValidationException(file, path + ".op", e.getMessage());
        }
    }

    private static Pattern pattern(String regex, String file, String path) {
        if (regex.isEmpty() || regex.length() > MAX_REGEX_CHARS) {
            throw new CheckValidationException(file, path, "a regex must be 1-" + MAX_REGEX_CHARS + " characters");
        }
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new CheckValidationException(file, path, "invalid regex: " + e.getDescription()
                    + (e.getIndex() >= 0 ? " near index " + e.getIndex() : ""));
        } catch (StackOverflowError e) {
            throw new CheckValidationException(file, path, "invalid regex: nested too deeply");
        }
    }

    // ---- scalars ----

    private static Severity severity(String s, String file) {
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "high", "yuksek" -> Severity.HIGH;
            case "medium", "orta" -> Severity.MEDIUM;
            case "low", "dusuk" -> Severity.LOW;
            case "info", "information", "bilgi" -> Severity.INFO;
            default -> throw new CheckValidationException(file, "severity",
                    "must be high, medium, low or info, got \"" + s + "\"");
        };
    }

    private static Finding.Confidence confidence(String s, String file) {
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "tentative" -> Finding.Confidence.TENTATIVE;
            case "firm" -> Finding.Confidence.FIRM;
            case "certain" -> Finding.Confidence.CERTAIN;
            default -> throw new CheckValidationException(file, "confidence",
                    "must be tentative, firm or certain, got \"" + s + "\"");
        };
    }

    private static HCheck.Type type(String s, String file) {
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "passive" -> HCheck.Type.PASSIVE;
            case "active" -> HCheck.Type.ACTIVE;
            default -> throw new CheckValidationException(file, "type", "must be passive or active, got \"" + s + "\"");
        };
    }

    private static HCheck.RateLimit rate(JsonNode node, String file) {
        if (node == null || node.isNull()) {
            return HCheck.RateLimit.NONE;
        }
        if (!node.isObject()) {
            throw new CheckValidationException(file, "rate", "rate must be an object {requestsPerSecond, maxRequests}");
        }
        onlyKeys(node, Set.of("requestsPerSecond", "maxRequests"), file, "rate");
        double rps = 0;
        JsonNode r = node.get("requestsPerSecond");
        if (r != null && !r.isNull()) {
            if (!r.isNumber() || !(r.asDouble() >= MIN_RPS && r.asDouble() <= MAX_RPS)) {
                throw new CheckValidationException(file, "rate.requestsPerSecond",
                        "must be a number between " + MIN_RPS + " and " + (int) MAX_RPS);
            }
            rps = r.asDouble();
        }
        int max = 0;
        if (node.hasNonNull("maxRequests")) {
            max = (int) wholeNumber(node, "maxRequests", file, "rate.maxRequests", 1, MAX_REQUESTS);
        }
        return new HCheck.RateLimit(rps, max);
    }

    private static List<String> stringArray(JsonNode root, String field, String file) {
        JsonNode node = root.get(field);
        if (node == null || node.isNull()) {
            return List.of();
        }
        if (!node.isArray() || node.size() > 32) {
            throw new CheckValidationException(file, field, "must be an array of at most 32 strings");
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < node.size(); i++) {
            JsonNode n = node.get(i);
            if (!n.isTextual() || n.asText().length() > 64) {
                throw new CheckValidationException(file, field + "[" + i + "]", "must be a string of at most 64"
                        + " characters");
            }
            out.add(oneLine(n.asText()));
        }
        return out;
    }

    private static JsonNode required(JsonNode parent, String field, String file) {
        return required(parent, field, file, field);
    }

    private static JsonNode required(JsonNode parent, String field, String file, String path) {
        JsonNode node = parent.get(field);
        if (node == null || node.isNull()) {
            throw new CheckValidationException(file, path, "required field is missing");
        }
        return node;
    }

    private static String requiredString(JsonNode parent, String field, String file) {
        return requiredString(parent, field, file, field);
    }

    private static String requiredString(JsonNode parent, String field, String file, String path) {
        JsonNode node = required(parent, field, file, path);
        if (!node.isTextual() || node.asText().isBlank()) {
            throw new CheckValidationException(file, path, "must be a non-empty string");
        }
        return node.asText();
    }

    private static String textValue(JsonNode node, String field, String file, String path) {
        JsonNode v = node.get(field);
        if (v == null || !v.isTextual()) {
            throw new CheckValidationException(file, path + "." + field, "must be a string");
        }
        return v.asText();
    }

    private static String optionalString(JsonNode parent, String field, String fallback, String file, String path) {
        JsonNode node = parent.get(field);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (!node.isTextual()) {
            throw new CheckValidationException(file, path, "must be a string, got " + node.getNodeType());
        }
        if (node.asText().length() > MAX_TEXT_CHARS) {
            throw new CheckValidationException(file, path, "is too long (the limit is " + MAX_TEXT_CHARS
                    + " characters)");
        }
        return node.asText();
    }

    private static int intField(JsonNode parent, String field, String file, String path, int fallback) {
        JsonNode node = parent.get(field);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (!node.isNumber()) {
            throw new CheckValidationException(file, path, "expected a number, got " + node.getNodeType());
        }
        if (!node.isIntegralNumber() || !node.canConvertToInt()) {
            throw new CheckValidationException(file, path, "expected a whole number");
        }
        return node.asInt();
    }

    /** A whole number within [min, max]; fractions, strings and out-of-range values are refused, never coerced. */
    private static long wholeNumber(JsonNode parent, String field, String file, String path, long min, long max) {
        JsonNode node = parent.get(field);
        if (node == null || !node.isNumber()) {
            throw new CheckValidationException(file, path, "expected a number");
        }
        if (!node.isIntegralNumber() || !node.canConvertToLong() || node.asLong() < min || node.asLong() > max) {
            throw new CheckValidationException(file, path, "must be a whole number between " + min + " and " + max);
        }
        return node.asLong();
    }
}
