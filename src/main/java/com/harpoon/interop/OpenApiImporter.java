package com.harpoon.interop;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import com.harpoon.core.Json;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.MarkedYAMLException;
import org.yaml.snakeyaml.nodes.Tag;
import org.yaml.snakeyaml.representer.Representer;
import org.yaml.snakeyaml.resolver.Resolver;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** Bounded, data-only OpenAPI import. No transport, scanner, scope or settings collaborator exists here. */
public final class OpenApiImporter {
    public record Server(String url, String description) { @Override public String toString() { return url; } }
    public record Parameter(String name, String location, boolean required, JsonNode schema,
                            JsonNode example, String style, boolean explode) {
        public String key() { return location + ":" + name; }
    }
    public record RequestBody(String mediaType, boolean required, JsonNode schema, JsonNode example) { }
    public record Operation(String method, String pathTemplate, String operationId, String summary,
                            List<Parameter> parameters, List<RequestBody> bodies, List<Server> servers) {
        @Override public String toString() { return method + " " + pathTemplate + (summary.isBlank() ? "" : " · " + summary); }
    }
    public record Document(String title, List<Operation> operations, List<Server> servers, List<String> warnings) { }
    private static final Set<String> METHODS = Set.of("get","put","post","delete","options","head","patch","trace");
    private final JsonNode root;
    private final LinkedHashSet<String> warnings = new LinkedHashSet<>();
    private final Map<String,JsonNode> cache = new HashMap<>();
    private int expanded;
    private OpenApiImporter(JsonNode root) { this.root = root; }
    public static Document read(Path path) throws IOException {
        if (Files.size(path) > Json.MAX_BYTES) throw new IOException("OpenAPI document exceeds 8 MiB");
        try (InputStream in = Files.newInputStream(path)) { return parse(in.readNBytes(Json.MAX_BYTES + 1)); }
    }
    public static Document parse(byte[] bytes) {
        if (bytes == null || bytes.length > Json.MAX_BYTES) throw new IllegalArgumentException("OpenAPI document exceeds 8 MiB");
        JsonNode root;
        String text;
        try { text = java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString(); }
        catch (java.nio.charset.CharacterCodingException ex) { throw new IllegalArgumentException("OpenAPI must be UTF-8"); }
        if (text.startsWith("\uFEFF")) text = text.substring(1);
        root = text.stripLeading().startsWith("{") ? Json.parse(text) : yaml(text);
        if (!root.isObject() || !root.path("openapi").asText().matches("3\\.[01]\\.\\d+"))
            throw new IllegalArgumentException("Only OpenAPI 3.0.x and 3.1.x are supported");
        return new OpenApiImporter(root).document();
    }
    /**
     * Safe YAML only (no tags, no collection aliases). Scalars follow the YAML 1.2 core idea rather than SnakeYAML's
     * 1.1 defaults: {@code 2024-01-01} stays a string instead of a Date, {@code yes/no/on/off} stay strings, and
     * {@code 0123} keeps its leading zero. Unquoted response codes such as {@code 200:} become the string key "200".
     */
    private static JsonNode yaml(String text) {
        LoaderOptions options = new LoaderOptions();
        options.setCodePointLimit(Json.MAX_BYTES); options.setNestingDepthLimit(64);
        options.setMaxAliasesForCollections(0); options.setAllowDuplicateKeys(false); options.setAllowRecursiveKeys(false);
        Resolver scalars = new Resolver() {
            @Override protected void addImplicitResolvers() {
                addImplicitResolver(Tag.BOOL, Pattern.compile("^(?:true|True|TRUE|false|False|FALSE)$"), "tTfF");
                addImplicitResolver(Tag.INT, Pattern.compile("^[-+]?(?:0|[1-9][0-9]*)$"), "-+0123456789");
                addImplicitResolver(Tag.FLOAT, Pattern.compile("^[-+]?(?:(?:0|[1-9][0-9]*)?\\.[0-9]+(?:[eE][-+]?[0-9]+)?|(?:0|[1-9][0-9]*)[eE][-+]?[0-9]+)$"), "-+0123456789.");
                addImplicitResolver(Tag.NULL, NULL, "~nN\0");
                addImplicitResolver(Tag.NULL, EMPTY, null);
            }
        };
        Object data;
        try {
            DumperOptions unused = new DumperOptions();
            data = new Yaml(new SafeConstructor(options), new Representer(unused), unused, options, scalars).load(text);
        } catch (MarkedYAMLException ex) {
            String where = ex.getProblemMark() == null ? "" : " at line " + (ex.getProblemMark().getLine() + 1);
            String problem = Objects.requireNonNullElse(ex.getProblem(), "parse error");
            throw new IllegalArgumentException("Invalid YAML" + where + ": " + (problem.length() > 120 ? problem.substring(0, 120) + "…" : problem));
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Invalid YAML, unsupported YAML type, alias or document limit exceeded");
        }
        return Json.parse(Json.write(normalize(data, Collections.newSetFromMap(new IdentityHashMap<>()), new int[]{0, 0}, 0)));
    }
    /** A scalar alias costs three bytes in the document but its whole text here: counted before the JSON is built. */
    private static void characters(int[] nodes, String text) {
        if ((nodes[1] += text.length()) > Json.MAX_BYTES) throw new IllegalArgumentException("YAML document limit exceeded");
    }
    /** Copies SnakeYAML's result into plain JSON types; anything else (binary, sets, explicit timestamps) is refused. */
    private static Object normalize(Object data, Set<Object> active, int[] nodes, int depth) {
        if (++nodes[0] > 2_000_000 || depth > 64) throw new IllegalArgumentException("YAML document limit exceeded");
        if (data instanceof String text) { characters(nodes, text); return text; }
        if (data == null || data instanceof Boolean) return data;
        if (data instanceof Number number) {
            if (!Double.isFinite(number.doubleValue())) throw new IllegalArgumentException("Non-finite YAML numbers are not supported");
            return data;
        }
        if (!active.add(data)) throw new IllegalArgumentException("Recursive YAML structures are not supported");
        try {
            if (data instanceof Map<?,?> map) {
                Map<String,Object> out = new LinkedHashMap<>();
                for (var entry : map.entrySet()) {
                    Object key = entry.getKey();
                    if (!(key instanceof String || key instanceof Number || key instanceof Boolean))
                        throw new IllegalArgumentException("YAML mapping keys must be plain scalars");
                    String name = String.valueOf(key);
                    characters(nodes, name);
                    if (out.containsKey(name)) throw new IllegalArgumentException("Duplicate YAML key: " + (name.length() > 60 ? name.substring(0, 60) + "…" : name));
                    out.put(name, normalize(entry.getValue(), active, nodes, depth + 1));
                }
                return out;
            }
            if (data instanceof List<?> list) {
                List<Object> out = new ArrayList<>(list.size());
                for (Object item : list) out.add(normalize(item, active, nodes, depth + 1));
                return out;
            }
            throw new IllegalArgumentException("Only JSON-compatible YAML types are supported");
        } finally { active.remove(data); }
    }
    private Document document() {
        List<Server> servers = servers(root.path("servers"), List.of());
        JsonNode paths = root.path("paths");
        if (paths.isMissingNode()) warnings.add("The document declares no paths; webhooks are not imported.");
        else if (!paths.isObject()) throw new IllegalArgumentException("OpenAPI paths must be an object");
        List<Operation> operations = new ArrayList<>();
        for (var path : paths.properties()) {
            if (path.getKey().startsWith("x-")) continue;
            if (!path.getKey().startsWith("/") || path.getKey().chars().anyMatch(c -> c < 32 || c == '?' || c == '#'))
                throw new IllegalArgumentException("Invalid OpenAPI path template");
            JsonNode item = resolve(path.getValue(),new HashSet<>(),0);
            if (!item.isObject()) throw new IllegalArgumentException("Invalid path item");
            List<Server> pathServers = servers(item.path("servers"),servers);
            for (var verb : item.properties()) {
                if (!METHODS.contains(verb.getKey())) continue;
                JsonNode operation = verb.getValue();
                Map<String,Parameter> parameters = new LinkedHashMap<>();
                parameters(item.path("parameters"),parameters); parameters(operation.path("parameters"),parameters);
                // The path item above is already fully resolved: walking it again would re-expand shared schemas.
                List<RequestBody> bodies = new ArrayList<>();
                JsonNode request = operation.path("requestBody");
                for (var media : request.path("content").properties()) {
                    JsonNode definition = media.getValue();
                    JsonNode schema = definition.path("schema");
                    bodies.add(new RequestBody(media.getKey(),request.path("required").asBoolean(false),schema,example(definition,schema)));
                }
                operations.add(new Operation(verb.getKey().toUpperCase(Locale.ROOT),path.getKey(),operation.path("operationId").asText(""),
                        operation.path("summary").asText(""),List.copyOf(parameters.values()),List.copyOf(bodies),servers(operation.path("servers"),pathServers)));
                if (operations.size() > 10000) throw new IllegalArgumentException("OpenAPI exceeds 10000 operations");
            }
        }
        return new Document(root.path("info").path("title").asText("OpenAPI"),List.copyOf(operations),servers,List.copyOf(warnings));
    }
    private void parameters(JsonNode array, Map<String,Parameter> parameters) {
        if (array.isMissingNode()) return;
        if (!array.isArray()) throw new IllegalArgumentException("Parameters must be an array");
        for (JsonNode value : array) {
            String name = value.path("name").asText(), location = value.path("in").asText();
            if (name.isBlank() || !Set.of("path","query","header","cookie").contains(location)) throw new IllegalArgumentException("Invalid OpenAPI parameter");
            if (location.equals("header") && Set.of("accept","content-type","authorization").contains(name.toLowerCase(Locale.ROOT))) {
                warnings.add("Header parameters named Accept, Content-Type or Authorization are ignored, as the OpenAPI specification requires.");
                continue;
            }
            String style = value.path("style").asText(location.equals("query") || location.equals("cookie") ? "form" : "simple");
            JsonNode schema = value.path("schema");
            Parameter parameter = new Parameter(name,location,location.equals("path") || value.path("required").asBoolean(false),schema,
                    example(value,schema),style,value.path("explode").asBoolean(style.equals("form")));
            String key = location.equals("header") ? parameter.key().toLowerCase(Locale.ROOT) : parameter.key();
            parameters.put(key,parameter);
            if (parameters.size() > 1000) throw new IllegalArgumentException("Operation exceeds 1000 parameters");
        }
    }
    private JsonNode example(JsonNode item, JsonNode schema) {
        if (item.has("example")) return item.get("example");
        for (var ex : item.path("examples").properties()) {
            JsonNode value = ex.getValue();
            if (value.has("value")) return value.get("value");
            if (value.has("externalValue")) warnings.add("External examples are not fetched.");
        }
        if (schema.has("example")) return schema.get("example");
        if (schema.path("examples").isArray() && !schema.path("examples").isEmpty()) return schema.path("examples").get(0);
        return schema.has("default") ? schema.get("default") : null;
    }
    private List<Server> servers(JsonNode array,List<Server> inherited) {
        if (!array.isArray() || array.isEmpty()) return inherited;
        List<Server> servers = new ArrayList<>();
        for (JsonNode server : array) {
            String url = server.path("url").asText();
            for (var variable : server.path("variables").properties()) {
                if (variable.getValue().has("default")) url = url.replace("{"+variable.getKey()+"}",variable.getValue().get("default").asText());
            }
            servers.add(new Server(url,server.path("description").asText("")));
            if (servers.size() > 100) throw new IllegalArgumentException("Too many declared servers");
        }
        return List.copyOf(servers);
    }
    private static final Set<String> LITERAL = Set.of("example","default","value","const","enum");
    /** Maps whose keys are user-chosen names (a property may be called "value" or an example "default"). */
    private static final Set<String> NAMED = Set.of("properties","patternProperties","$defs","examples");
    private JsonNode resolve(JsonNode node, Set<String> active, int depth) { return resolve(node, active, depth, false); }
    /**
     * Local JSON Pointers only; external refs are rejected without I/O. Each pointer is expanded once and the result
     * is shared, so large documents with heavily reused schemas cost linear work. Cyclic refs, and refs nested deeper
     * than {@code 48} levels, stay as explicit {@code $ref} for manual editing.
     */
    private JsonNode resolve(JsonNode node, Set<String> active, int depth, boolean names) {
        if (++expanded > 2_000_000) throw new IllegalArgumentException("OpenAPI reference expansion limit exceeded");
        if (node.isObject()) {
            ObjectNode out = JsonNodeFactory.instance.objectNode();
            if (!names && node.has("$ref")) {
                String ref = node.path("$ref").asText();
                if (!ref.startsWith("#")) throw new IllegalArgumentException("External $ref is not supported; use local JSON Pointers");
                JsonNode resolved = cache.get(ref);
                if (resolved == null) {
                    if (active.contains(ref)) { warnings.add("Recursive schema references are retained for manual editing."); return node.deepCopy(); }
                    if (depth > 48) { warnings.add("Very deep schemas are partly expanded; the remaining $ref pointers are kept."); return node.deepCopy(); }
                    String pointer;
                    try { pointer = java.net.URI.create(ref).getFragment(); }
                    catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Invalid local $ref"); }
                    JsonNode target;
                    try { target = root.at(pointer == null ? "" : pointer); } catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Invalid local JSON Pointer"); }
                    if (target.isMissingNode()) throw new IllegalArgumentException("Unresolved local $ref");
                    active.add(ref);
                    try { resolved = resolve(target,active,depth+1); } finally { active.remove(ref); }
                    cache.put(ref, resolved);
                }
                if (!resolved.isObject()) return resolved;
                out.setAll((ObjectNode)resolved);
            }
            for (var field : node.properties()) {
                String key = field.getKey(); JsonNode child = field.getValue();
                if (!names && key.equals("$ref")) continue;
                boolean literal = !names && (LITERAL.contains(key) || key.equals("examples") && child.isArray());
                out.set(key, literal ? child.deepCopy() : resolve(child,active,depth+1,!names && NAMED.contains(key) && child.isObject()));
            }
            return out;
        }
        if (node.isArray()) { ArrayNode out = JsonNodeFactory.instance.arrayNode(); for (JsonNode child : node) out.add(resolve(child,active,depth+1)); return out; }
        return node;
    }
}
