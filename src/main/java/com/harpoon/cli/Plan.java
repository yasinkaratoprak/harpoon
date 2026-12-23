package com.harpoon.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;
import com.harpoon.core.Severity;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.scan.ScanProfile;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A headless run plan: an ordered list of {@link Step}s plus a global request budget and an optional fail-on
 * severity. It is a strict JSON contract — anything malformed is a config error ({@link PlanException}, exit code 2),
 * never a silent default. The plan can only describe the fixed set of steps below; it cannot name a class, a script
 * or a URL to load, so a plan file is safe to accept from a repository. An {@code action} step only <em>asks</em> the
 * action dispatcher; whether it runs is decided by the command line ({@code --auto-approve}), never by the plan.
 *
 * @param requestBudget total requests the whole run may send (0 = unlimited)
 * @param failOn        raise exit code 1 if a finding at or above this severity exists (null = never)
 * @param steps         the ordered steps
 */
public record Plan(int requestBudget, Severity failOn, List<Step> steps) {

    /** A malformed plan (exit code 2). */
    public static final class PlanException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public PlanException(String message) {
            super(message);
        }
    }

    public sealed interface Step permits Scope, Import, Crawl, PassiveScan, ActiveScan, Export, Wait, Action {
        /** Cooperative per-step deadline, enforced at request boundaries (0 = none). */
        long timeoutMs();

        String type();
    }

    public record Scope(long timeoutMs, List<String> rules) implements Step {
        public String type() {
            return "scope";
        }
    }

    /**
     * @param server for {@code openapi}: the base URL to send the operations to; {@code null} uses the document's
     *               first absolute server URL
     */
    public record Import(long timeoutMs, String format, String file, String server) implements Step {
        public String type() {
            return "import";
        }
    }

    public record Crawl(long timeoutMs, String url, int maxPages, int maxDepth) implements Step {
        public String type() {
            return "crawl";
        }
    }

    /** @param customChecks also run the enabled passive custom checks */
    public record PassiveScan(long timeoutMs, boolean customChecks) implements Step {
        public String type() {
            return "passive-scan";
        }
    }

    /** @param customChecks also run the enabled custom checks; active ones only when marked safe, on GET/HEAD */
    public record ActiveScan(long timeoutMs, String profile, boolean customChecks) implements Step {
        public String type() {
            return "active-scan";
        }
    }

    public record Export(long timeoutMs, String format, String file) implements Step {
        public String type() {
            return "export";
        }
    }

    public record Wait(long timeoutMs, long ms) implements Step {
        public String type() {
            return "wait";
        }
    }

    /**
     * Selects the exchange an {@link Action} works on: a stored history entry by {@code id}, or the first exchange
     * that matches {@code host} (and {@code method} / {@code path} when given) — the project's history first, then
     * what this run imported or crawled.
     *
     * @param id     history entry id (0 = select by host)
     * @param host   host to match, or {@code null} when {@code id} is set
     * @param method request method to match, or {@code null} for any
     * @param path   exact request path to match, or {@code null} for any
     */
    public record Target(long id, String host, String method, String path) {
        @Override
        public String toString() {
            if (id > 0) {
                return "#" + id;
            }
            return (method == null ? "" : method + " ") + host + (path == null ? "" : path);
        }
    }

    /**
     * One request to the action dispatcher, made as the CLI actor. It runs only if the action type was named in
     * {@code --auto-approve}; the plan itself cannot approve anything.
     */
    public record Action(long timeoutMs, ActionType action, Target target, Map<String, String> params)
            implements Step {
        public Action {
            params = params == null ? Map.of() : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(params));
        }

        public String type() {
            return "action";
        }
    }

    public static Plan parse(byte[] json, String fileName) {
        JsonNode root;
        try {
            root = Json.parse(json);
        } catch (RuntimeException e) {
            throw new PlanException(fileName + ": invalid JSON: " + e.getMessage());
        }
        if (root == null || !root.isObject()) {
            throw new PlanException(fileName + ": the plan must be a JSON object");
        }
        onlyKnown(root, fileName, "requestBudget", "failOn", "steps");
        // Strict contract: a requestBudget that is present must be a non-negative integer (0 = unlimited), never a
        // string or a fraction that silently collapses to "unlimited".
        int budget = requireInt(root, "requestBudget", 0, true, fileName);
        Severity failOn = root.hasNonNull("failOn") ? severity(root.get("failOn").asText()) : null;
        JsonNode stepsNode = root.get("steps");
        if (stepsNode == null || !stepsNode.isArray() || stepsNode.isEmpty()) {
            throw new PlanException(fileName + ": \"steps\" must be a non-empty array");
        }
        List<Step> steps = new ArrayList<>();
        for (int i = 0; i < stepsNode.size(); i++) {
            steps.add(step(stepsNode.get(i), "steps[" + i + "]"));
        }
        return new Plan(budget, failOn, steps);
    }

    private static Step step(JsonNode node, String path) {
        if (node == null || !node.isObject() || !node.hasNonNull("type")) {
            throw new PlanException(path + ": each step needs a \"type\"");
        }
        long timeout = requireLong(node, "timeoutMs", 0, path);
        String type = node.get("type").asText().trim().toLowerCase(Locale.ROOT);
        switch (type) {
            case "scope" -> onlyKnown(node, path, "type", "timeoutMs", "rules");
            case "import" -> onlyKnown(node, path, "type", "timeoutMs", "format", "file", "server");
            case "crawl" -> onlyKnown(node, path, "type", "timeoutMs", "url", "maxPages", "maxDepth");
            case "passive-scan" -> onlyKnown(node, path, "type", "timeoutMs", "customChecks");
            case "active-scan" -> onlyKnown(node, path, "type", "timeoutMs", "profile", "customChecks");
            case "export" -> onlyKnown(node, path, "type", "timeoutMs", "format", "file");
            case "wait" -> onlyKnown(node, path, "type", "timeoutMs", "ms");
            case "action" -> onlyKnown(node, path, "type", "timeoutMs", "action", "target", "params");
            default -> { }  // reported below
        }
        return switch (type) {
            case "scope" -> new Scope(timeout, scopeRules(node, path));
            case "import" -> new Import(timeout, importFormat(node, path), required(node, "file", path),
                    optional(node, "server", path));
            case "crawl" -> new Crawl(timeout, required(node, "url", path),
                    requireInt(node, "maxPages", 20, false, path),
                    requireInt(node, "maxDepth", 3, false, path));
            case "passive-scan" -> new PassiveScan(timeout, requireBoolean(node, "customChecks", path));
            case "active-scan" -> new ActiveScan(timeout, profile(node, path),
                    requireBoolean(node, "customChecks", path));
            case "export" -> new Export(timeout, exportFormat(node, path), required(node, "file", path));
            case "wait" -> new Wait(timeout, requireLong(node, "ms", 0, path));
            case "action" -> new Action(timeout, actionType(node, path), target(node, path), params(node, path));
            default -> throw new PlanException(path + ": unknown step type \"" + type + "\"");
        };
    }

    /** A misspelled key ({@code "maxPage"}) would otherwise run the plan with a default nobody asked for. */
    private static void onlyKnown(JsonNode node, String path, String... known) {
        for (Map.Entry<String, JsonNode> field : node.properties()) {
            if (!List.of(known).contains(field.getKey())) {
                throw new PlanException(path + ": unknown key \"" + field.getKey() + "\" (known: "
                        + String.join(", ", known) + ")");
            }
        }
    }

    /**
     * Reads an optional integer field. A present value must be a JSON integer (a string or a fraction is a config
     * error, never a silent default), and {@code nonNegative} additionally rejects negatives.
     */
    private static int requireInt(JsonNode node, String field, int def, boolean nonNegative, String path) {
        JsonNode v = node.get(field);
        if (v == null || v.isNull()) {
            return def;
        }
        if (!v.isIntegralNumber() || !v.canConvertToInt()) {
            throw new PlanException(path + "." + field + ": expected an integer, got " + v);
        }
        int value = v.asInt();
        if (nonNegative && value < 0) {
            throw new PlanException(path + "." + field + ": must be a non-negative integer, got " + value);
        }
        return value;
    }

    /** Reads an optional boolean field (default false); a present value must be a JSON boolean, not a string. */
    private static boolean requireBoolean(JsonNode node, String field, String path) {
        JsonNode v = node.get(field);
        if (v == null || v.isNull()) {
            return false;
        }
        if (!v.isBoolean()) {
            throw new PlanException(path + "." + field + ": expected true or false, got " + v);
        }
        return v.asBoolean();
    }

    /** Reads an optional {@code long} field; a present value must be a JSON integer, not a string or a fraction. */
    private static long requireLong(JsonNode node, String field, long def, String path) {
        JsonNode v = node.get(field);
        if (v == null || v.isNull()) {
            return def;
        }
        if (!v.isIntegralNumber() || !v.canConvertToLong()) {
            throw new PlanException(path + "." + field + ": expected an integer, got " + v);
        }
        return v.asLong();
    }

    private static ActionType actionType(JsonNode node, String path) {
        String name = required(node, "action", path).trim();
        ActionType type = actionTypeByName(name);
        if (type == null) {
            throw new PlanException(path + ".action: unknown action type \"" + name + "\" (known: "
                    + knownActionTypes() + ")");
        }
        return type;
    }

    /** The action type with this name (case-insensitive), or {@code null}. Also used for {@code --auto-approve}. */
    static ActionType actionTypeByName(String name) {
        for (ActionType t : ActionType.values()) {
            if (t.name().equalsIgnoreCase(name == null ? "" : com.harpoon.core.LegacyNames.actionType(name))) {
                return t;
            }
        }
        return null;
    }

    static String knownActionTypes() {
        StringBuilder sb = new StringBuilder();
        for (ActionType t : ActionType.values()) {
            sb.append(sb.isEmpty() ? "" : ", ").append(t.name());
        }
        return sb.toString();
    }

    private static Target target(JsonNode node, String path) {
        JsonNode t = node.get("target");
        if (t == null || t.isNull()) {
            throw new PlanException(path + ".target: an action step needs a target ({\"id\": N} or {\"host\": ...})");
        }
        if (!t.isObject()) {
            throw new PlanException(path + ".target: expected an object");
        }
        onlyKnown(t, path + ".target", "id", "host", "method", "path");
        long id = 0;
        if (t.hasNonNull("id")) {
            if (!t.get("id").isIntegralNumber() || t.get("id").asLong() <= 0) {
                throw new PlanException(path + ".target.id: expected a positive history entry id");
            }
            id = t.get("id").asLong();
        }
        String host = optional(t, "host", path + ".target");
        String method = optional(t, "method", path + ".target");
        String targetPath = optional(t, "path", path + ".target");
        if (id > 0 && (host != null || method != null || targetPath != null)) {
            throw new PlanException(path + ".target: give either \"id\" or \"host\" (with optional method/path)");
        }
        if (id <= 0 && host == null) {
            throw new PlanException(path + ".target: needs \"id\" or \"host\"");
        }
        return new Target(id, host, method, targetPath);
    }

    private static Map<String, String> params(JsonNode node, String path) {
        JsonNode p = node.get("params");
        Map<String, String> out = new LinkedHashMap<>();
        if (p == null || p.isNull()) {
            return out;
        }
        if (!p.isObject()) {
            throw new PlanException(path + ".params: expected an object of strings");
        }
        for (Map.Entry<String, JsonNode> e : p.properties()) {
            if (!e.getValue().isValueNode() || e.getValue().isNull()) {
                throw new PlanException(path + ".params." + e.getKey() + ": expected a string");
            }
            out.put(e.getKey(), e.getValue().asText());
        }
        return out;
    }

    private static String optional(JsonNode node, String field, String path) {
        JsonNode v = node.get(field);
        if (v == null || v.isNull()) {
            return null;
        }
        if (!v.isTextual() || v.asText().isBlank()) {
            throw new PlanException(path + "." + field + ": expected a non-empty string");
        }
        return v.asText().trim();
    }

    private static String importFormat(JsonNode node, String path) {
        String fmt = required(node, "format", path).trim().toLowerCase(Locale.ROOT);
        if (!fmt.equals("har") && !fmt.equals("openapi")) {
            throw new PlanException(path + ".format: must be har or openapi, got \"" + fmt + "\"");
        }
        return fmt;
    }

    private static String exportFormat(JsonNode node, String path) {
        String fmt = required(node, "format", path).trim().toLowerCase(Locale.ROOT);
        if (!fmt.equals("json") && !fmt.equals("csv") && !fmt.equals("sarif")) {
            throw new PlanException(path + ".format: must be json, csv or sarif, got \"" + fmt + "\"");
        }
        return fmt;
    }

    private static String profile(JsonNode node, String path) {
        String name = required(node, "profile", path);
        if (ScanProfile.byId(name) == null) {
            throw new PlanException(path + ".profile: unknown scan profile \"" + name + "\"");
        }
        return name;
    }

    private static Severity severity(String s) {
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "high", "yuksek" -> Severity.HIGH;
            case "medium", "orta" -> Severity.MEDIUM;
            case "low", "dusuk" -> Severity.LOW;
            case "info", "information", "bilgi" -> Severity.INFO;
            default -> throw new PlanException("severity must be high, medium, low or info, got \"" + s + "\"");
        };
    }

    private static String required(JsonNode node, String field, String path) {
        JsonNode v = node.get(field);
        if (v == null || !v.isTextual() || v.asText().isBlank()) {
            throw new PlanException(path + "." + field + ": required string is missing");
        }
        return v.asText();
    }

    /** The rules of a scope step; one that can never match a host would leave the run without the scope it names. */
    private static List<String> scopeRules(JsonNode node, String path) {
        JsonNode v = node.get("rules");
        if (v == null || !v.isArray()) {
            throw new PlanException(path + ".rules: expected an array of strings");
        }
        List<String> out = new ArrayList<>();
        for (JsonNode n : v) {
            if (!n.isTextual() || !com.harpoon.core.Scope.isValidRule(n.asText())) {
                throw new PlanException(path + ".rules[" + out.size() + "]: not a valid scope rule: " + n
                        + " (use a domain, *.domain, an IP address or a CIDR block, without scheme, port or path)");
            }
            out.add(n.asText());
        }
        return out;
    }
}
