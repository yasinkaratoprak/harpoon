package com.harpoon.core.classify;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/** Bundled immutable snapshots; no network access or automatic crosswalk. */
public final class ClassificationCatalog {
    public record Category(String edition, String id, String name) {
        @Override public String toString() { return id + ":" + edition + " — " + name; }
    }
    private ClassificationCatalog() { }
    private static final List<Category> CWE = load("cwe.tsv");
    private static final List<Category> OWASP = load("owasp.tsv");
    public static List<Category> cwe() { return CWE; }
    public static List<Category> owasp() { return OWASP; }
    public static List<Category> search(List<Category> source, String query) {
        String q = query.toLowerCase(Locale.ROOT).strip();
        return source.stream().filter(c -> c.toString().toLowerCase(Locale.ROOT).contains(q)).toList();
    }
    public static Category require(boolean cwe, String edition, String id) {
        return (cwe ? CWE : OWASP).stream().filter(c -> c.edition().equals(edition) && c.id().equals(id))
                .findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown category: " + id + ":" + edition));
    }
    private static List<Category> load(String name) {
        try (var in = ClassificationCatalog.class.getResourceAsStream(name)) {
            if (in == null) throw new IllegalStateException("Missing catalog: " + name);
            try (var reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                return reader.lines().filter(s -> !s.startsWith("#") && !s.isBlank()).map(line -> {
                    String[] cells = line.split("\t",3);
                    return new Category(cells[0],cells[1],cells[2]);
                }).toList();
            }
        } catch (java.io.IOException e) { throw new ExceptionInInitializerError(e); }
    }
}
