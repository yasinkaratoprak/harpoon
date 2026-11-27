package com.harpoon.core.classify;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Offline vector validation and canonical serialization; no severity classification. */
public record Cvss(String version, Map<String, String> metrics) {
    public Cvss {
        Map<String, List<String>> schema = schema(version);
        if (metrics == null) throw new IllegalArgumentException("Missing metrics");
        for (var entry : metrics.entrySet()) {
            if (!schema.containsKey(entry.getKey()) || !schema.get(entry.getKey()).contains(entry.getValue()))
                throw new IllegalArgumentException("Invalid metric: " + entry.getKey() + ":" + entry.getValue());
        }
        int required = version.equals("3.1") ? 8 : 11;
        for (String key : schema.keySet().stream().limit(required).toList()) {
            if (!metrics.containsKey(key)) throw new IllegalArgumentException("Missing metric: " + key);
        }
        metrics = Collections.unmodifiableMap(new LinkedHashMap<>(metrics));
    }

    // FIRST 3.1 §6 (any metric order); 4.0 §7 (mandatory metric order).
    public static Cvss parse(String vector) {
        if (vector == null || vector.length() > 1024) throw new IllegalArgumentException("Invalid vector");
        String[] parts = vector.split("/", -1);
        if (parts.length < 2 || !parts[0].startsWith("CVSS:")) throw new IllegalArgumentException("Expected CVSS vector");
        String version = parts[0].substring(5);
        List<String> order = List.copyOf(schema(version).keySet());
        Map<String, String> metrics = new LinkedHashMap<>();
        int previous = -1;
        for (int i = 1; i < parts.length; i++) {
            String[] pair = parts[i].split(":", -1);
            if (pair.length != 2 || metrics.putIfAbsent(pair[0], pair[1]) != null)
                throw new IllegalArgumentException("Invalid or repeated metric: " + parts[i]);
            int index = order.indexOf(pair[0]);
            if (version.equals("4.0") && index <= previous) throw new IllegalArgumentException("Invalid metric order");
            previous = index;
        }
        return new Cvss(version, metrics);
    }

    public String value(String metric) { return metrics.getOrDefault(metric, "X"); }

    public String vector() {
        StringBuilder out = new StringBuilder("CVSS:" + version);
        schema(version).keySet().forEach(key -> {
            String value = value(key);
            if (!value.equals("X")) out.append('/').append(key).append(':').append(value);
        });
        return out.toString();
    }

    public double score() { return version.equals("3.1") ? Cvss31.score(this) : Cvss40.score(this); }

    public static Map<String, List<String>> schema(String version) {
        return switch (version) {
            case "3.1" -> V31;
            case "4.0" -> V40;
            default -> throw new IllegalArgumentException("Unsupported CVSS version: " + version);
        };
    }

    private static Map<String, List<String>> schemaOf(String text) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String pair : text.split(" ")) {
            String[] p = pair.split(":");
            out.put(p[0], List.of(p[1].split(",")));
        }
        return Collections.unmodifiableMap(out);
    }
    private static final Map<String, List<String>> V31 = schemaOf(
            "AV:N,A,L,P AC:L,H PR:N,L,H UI:N,R S:U,C C:H,L,N I:H,L,N A:H,L,N "
            + "E:X,H,F,P,U RL:X,U,W,T,O RC:X,C,R,U CR:X,H,M,L IR:X,H,M,L AR:X,H,M,L "
            + "MAV:X,N,A,L,P MAC:X,L,H MPR:X,N,L,H MUI:X,N,R MS:X,U,C MC:X,H,L,N MI:X,H,L,N MA:X,H,L,N");
    private static final Map<String, List<String>> V40 = schemaOf(
            "AV:N,A,L,P AC:L,H AT:N,P PR:N,L,H UI:N,P,A VC:H,L,N VI:H,L,N VA:H,L,N SC:H,L,N SI:H,L,N SA:H,L,N "
            + "E:X,A,P,U CR:X,H,M,L IR:X,H,M,L AR:X,H,M,L MAV:X,N,A,L,P MAC:X,L,H MAT:X,N,P "
            + "MPR:X,N,L,H MUI:X,N,P,A MVC:X,H,L,N MVI:X,H,L,N MVA:X,H,L,N MSC:X,H,L,N MSI:X,S,H,L,N MSA:X,S,H,L,N "
            + "S:X,N,P AU:X,N,Y R:X,A,U,I V:X,D,C RE:X,L,M,H U:X,Clear,Green,Amber,Red");
}
