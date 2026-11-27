package com.harpoon.graphql;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Builds syntax from validated schema names only. Placeholder variables must be reviewed. */
public final class GraphQlQueryBuilder {
    public record Draft(String query, Map<String,Object> variables, String operationName) {
        public Object payload() { return Map.of("query",query,"variables",variables,"operationName",operationName); }
    }
    private GraphQlQueryBuilder() { }
    private static final class Selection { final Map<String,Selection> children=new LinkedHashMap<>(); }
    public static Draft build(GraphQlSchema schema,String operation,List<List<String>> paths) {
        if (paths.isEmpty() || paths.size()>200) throw new IllegalArgumentException("Select 1–200 operation fields");
        Selection root=new Selection();
        for (List<String> path : paths) {
            if (path.isEmpty() || path.size()>8) throw new IllegalArgumentException("Selection depth must be 1–8");
            Selection node=root;
            for (String name : path) { GraphQlSchema.requireName(name); node=node.children.computeIfAbsent(name,k -> new Selection()); }
        }
        List<String> declarations=new ArrayList<>();
        Map<String,Object> variables=new LinkedHashMap<>();
        String body=selection(schema,schema.root(operation),root,declarations,variables);
        String query=operation+" HarpoonOperation"+(declarations.isEmpty() ? "" : "("+String.join(", ",declarations)+")")+" { "+body+" }";
        return new Draft(query,java.util.Collections.unmodifiableMap(variables),"HarpoonOperation");
    }
    private static String selection(GraphQlSchema schema,GraphQlSchema.Type type,Selection selected,
                                    List<String> declarations,Map<String,Object> variables) {
        List<String> fields=new ArrayList<>();
        for (var entry : selected.children.entrySet()) {
            GraphQlSchema.Field field=type.fields().stream().filter(f -> f.name().equals(entry.getKey())).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Selected field is not part of its parent type"));
            List<String> args=new ArrayList<>();
            for (var arg : field.args()) {
                String variable="v"+variables.size();
                declarations.add("$"+variable+": "+arg.type().syntax());
                variables.put(variable,null);
                args.add(arg.name()+": $"+variable);
            }
            String out=field.name()+(args.isEmpty() ? "" : "("+String.join(", ",args)+")");
            var target=schema.types().get(field.type().namedType());
            if (target==null) throw new IllegalArgumentException("Missing field return type");
            boolean composite=target.kind()==GraphQlSchema.Kind.OBJECT || target.kind()==GraphQlSchema.Kind.INTERFACE || target.kind()==GraphQlSchema.Kind.UNION;
            if (composite) out+=" { "+(entry.getValue().children.isEmpty() ? "__typename" : selection(schema,target,entry.getValue(),declarations,variables))+" }";
            else if (!entry.getValue().children.isEmpty()) throw new IllegalArgumentException("Scalar/enum cannot have child fields");
            fields.add(out);
        }
        return String.join(" ",fields);
    }
    public static Object batch(Draft draft,int count) {
        checkCount(count);
        return java.util.stream.IntStream.range(0,count).mapToObj(i -> draft.payload()).toList();
    }
    public static String aliases(int count) {
        checkCount(count);
        return "query HarpoonAliasProbe { "+String.join(" ",java.util.stream.IntStream.range(0,count).mapToObj(i -> "p"+i+": __typename").toList())+" }";
    }
    private static void checkCount(int count) { if (count<1 || count>20) throw new IllegalArgumentException("Count must be 1–20"); }
}
