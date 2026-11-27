package com.harpoon.graphql;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Typed introspection subset. Names are validated; remote descriptions are display-only data. */
public record GraphQlSchema(String queryType, String mutationType, Map<String, Type> types) {
    public enum Kind { SCALAR, OBJECT, INTERFACE, UNION, ENUM, INPUT_OBJECT, LIST, NON_NULL }
    public record TypeRef(Kind kind, String name, TypeRef ofType) {
        public TypeRef {
            if (kind == null) throw new IllegalArgumentException("Missing type kind");
            if (kind == Kind.LIST || kind == Kind.NON_NULL) {
                if (ofType == null || name != null || kind == Kind.NON_NULL && ofType.kind == Kind.NON_NULL)
                    throw new IllegalArgumentException("Invalid type wrapper");
            } else { requireName(name); if (ofType != null) throw new IllegalArgumentException("Invalid named type"); }
        }
        public String syntax() { return kind == Kind.LIST ? "["+ofType.syntax()+"]" : kind == Kind.NON_NULL ? ofType.syntax()+"!" : name; }
        public String namedType() { return ofType == null ? name : ofType.namedType(); }
    }
    public record Argument(String name, TypeRef type, boolean hasDefault) {
        public Argument { requireName(name); if (type == null) throw new IllegalArgumentException("Missing argument type"); }
    }
    public record Field(String name, TypeRef type, List<Argument> args) {
        public Field { requireName(name); args=List.copyOf(args); if (type == null) throw new IllegalArgumentException("Missing field type"); }
    }
    public record Type(String name, Kind kind, String description, List<Field> fields,
                       List<Argument> inputFields, List<String> enumValues, List<String> possibleTypes) {
        public Type { requireName(name); fields=List.copyOf(fields); inputFields=List.copyOf(inputFields);
            enumValues=List.copyOf(enumValues); possibleTypes=List.copyOf(possibleTypes); }
    }
    public GraphQlSchema {
        requireName(queryType);
        if (mutationType != null) requireName(mutationType);
        types=java.util.Collections.unmodifiableMap(new LinkedHashMap<>(types));
        if (types.size() > 5000 || !types.containsKey(queryType) || types.get(queryType).kind()!=Kind.OBJECT
                || mutationType != null && (!types.containsKey(mutationType) || types.get(mutationType).kind()!=Kind.OBJECT))
            throw new IllegalArgumentException("Missing root type or schema limit exceeded");
    }
    public Type root(String operation) {
        String name = switch (operation) { case "query" -> queryType; case "mutation" -> mutationType;
            default -> throw new IllegalArgumentException("Only query and mutation are supported"); };
        if (name == null) throw new IllegalArgumentException("Schema has no "+operation+" root");
        return types.get(name);
    }
    public static boolean validName(String name) { return name != null && name.length() <= 256 && name.matches("[_A-Za-z][_0-9A-Za-z]*"); }
    public static void requireName(String name) { if (!validName(name)) throw new IllegalArgumentException("Invalid GraphQL name"); }

    public static GraphQlSchema parseIntrospection(JsonNode response) {
        JsonNode schema = response.path("data").path("__schema");
        if (!schema.isObject()) throw new IllegalArgumentException(response.path("errors").isArray()
                ? "Introspection unavailable: it may be disabled, unauthorized, or rejected. See the response."
                : "Response does not contain an introspection schema");
        return parseSchema(schema);
    }
    private static GraphQlSchema parseSchema(JsonNode schema) {
        Map<String,Type> types=new LinkedHashMap<>();
        JsonNode nodes=schema.path("types");
        if (!nodes.isArray() || nodes.size() > 5000) throw new IllegalArgumentException("Invalid or oversized types list");
        int fields=0;
        for (JsonNode node : nodes) {
            String name=node.path("name").asText(); requireName(name);
            Kind kind=kind(node.path("kind").asText());
            if (kind==Kind.LIST || kind==Kind.NON_NULL) throw new IllegalArgumentException("Invalid schema type");
            List<Field> fs=new ArrayList<>();
            for (JsonNode f : array(node,"fields")) {
                fs.add(new Field(f.path("name").asText(),ref(f.path("type"),0),arguments(f,"args")));
                if (++fields > 30000) throw new IllegalArgumentException("Schema field limit exceeded");
            }
            unique(fs.stream().map(Field::name).toList());
            List<String> enums=new ArrayList<>();
            for (JsonNode e : array(node,"enumValues")) { String value=e.path("name").asText(); requireName(value); enums.add(value); }
            unique(enums);
            List<String> possible=new ArrayList<>();
            for (JsonNode e : array(node,"possibleTypes")) { String value=e.path("name").asText(); requireName(value); possible.add(value); }
            String description=node.path("description").asText("");
            if (description.length()>4000) description=description.substring(0,4000);
            Type type=new Type(name,kind,description,fs,arguments(node,"inputFields"),enums,possible);
            if (types.putIfAbsent(name,type)!=null) throw new IllegalArgumentException("Duplicate schema type");
        }
        return new GraphQlSchema(schema.path("queryType").path("name").asText(),
                schema.path("mutationType").path("name").asText(null),types);
    }
    private static Kind kind(String text) {
        try { return Kind.valueOf(text); } catch (RuntimeException e) { throw new IllegalArgumentException("Unknown GraphQL type kind"); }
    }
    private static TypeRef ref(JsonNode node,int depth) {
        if (depth>16 || !node.isObject()) throw new IllegalArgumentException("Invalid or too deeply wrapped type");
        Kind kind=kind(node.path("kind").asText());
        return new TypeRef(kind,node.path("name").asText(null),
                kind==Kind.LIST || kind==Kind.NON_NULL ? ref(node.path("ofType"),depth+1) : null);
    }
    private static List<Argument> arguments(JsonNode node,String key) {
        List<Argument> args=new ArrayList<>();
        for (JsonNode arg : array(node,key)) args.add(new Argument(arg.path("name").asText(),ref(arg.path("type"),0),!arg.path("defaultValue").isMissingNode() && !arg.path("defaultValue").isNull()));
        unique(args.stream().map(Argument::name).toList());
        return args;
    }
    private static Iterable<JsonNode> array(JsonNode node,String key) {
        JsonNode value=node.path(key);
        if (value.isMissingNode() || value.isNull()) return List.of();
        if (!value.isArray() || value.size()>30000) throw new IllegalArgumentException("Invalid schema collection");
        return value;
    }
    private static void unique(List<String> names) {
        if (new java.util.HashSet<>(names).size()!=names.size()) throw new IllegalArgumentException("Duplicate schema member");
    }

    /** Persist only the typed subset, without arbitrary extensions or argument default values. */
    public String toJson() {
        List<Object> savedTypes=new ArrayList<>();
        for (Type type : types.values()) {
            Map<String,Object> value=new LinkedHashMap<>();
            value.put("name",type.name()); value.put("kind",type.kind().name()); value.put("description",type.description());
            value.put("fields",type.fields().stream().map(f -> Map.of("name",f.name(),"type",saveRef(f.type()),"args",saveArgs(f.args()))).toList());
            value.put("inputFields",saveArgs(type.inputFields()));
            value.put("enumValues",type.enumValues().stream().map(n -> Map.of("name",n)).toList());
            value.put("possibleTypes",type.possibleTypes().stream().map(n -> Map.of("name",n)).toList());
            savedTypes.add(value);
        }
        Map<String,Object> schema=new LinkedHashMap<>();
        schema.put("types",savedTypes); schema.put("queryType",Map.of("name",queryType));
        if (mutationType!=null) schema.put("mutationType",Map.of("name",mutationType));
        return Json.write(Map.of("data",Map.of("__schema",schema)));
    }
    private static List<Object> saveArgs(List<Argument> args) {
        return args.stream().map(a -> {
            Map<String,Object> value=new LinkedHashMap<>(); value.put("name",a.name()); value.put("type",saveRef(a.type()));
            if (a.hasDefault()) value.put("defaultValue","null"); // preserve presence, never the target's literal default
            return (Object)value;
        }).toList();
    }
    private static Map<String,Object> saveRef(TypeRef ref) {
        Map<String,Object> value=new LinkedHashMap<>(); value.put("kind",ref.kind().name());
        if (ref.name()!=null) value.put("name",ref.name());
        if (ref.ofType()!=null) value.put("ofType",saveRef(ref.ofType()));
        return value;
    }
}
