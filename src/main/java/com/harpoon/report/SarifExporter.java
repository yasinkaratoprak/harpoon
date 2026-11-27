package com.harpoon.report;

import com.harpoon.core.Finding;
import com.harpoon.core.FindingView;
import com.harpoon.core.Json;
import com.harpoon.core.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Findings as one SARIF 2.1.0 log: a single run of the tool "Harpoon", one rule per rule id, one result per finding.
 * Output is deterministic (sorted by id, no wall-clock timestamps), so two exports of the same project diff cleanly.
 *
 * <p>Mapping: High → {@code error}, Medium → {@code warning}, Low → {@code note}, Info → {@code kind: informational}
 * with {@code level: none} (SARIF §3.27.10). The first instance is the result's location, further instances are
 * {@code relatedLocations}. Findings keep host and path but not the scheme, so locations are scheme-less network
 * paths ({@code //host/path}) plus a logical {@code resource} location. False positives and accepted risks are
 * exported as external, accepted suppressions. Confidence, status, notes, remediation and classification travel in
 * the result's property bag. Text is masked like the reports unless {@code includeSecrets}.
 */
public final class SarifExporter {
    public static final String SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
    static final int MESSAGE_LIMIT = 32 * 1024;

    private SarifExporter() { }

    public static String export(List<Finding> findings, boolean includeSecrets) {
        List<Finding> sorted = findings.stream().sorted(Comparator.comparingLong(Finding::id)).toList();

        // rules: one per rule id, described by its first finding
        TreeMap<String, Finding> firstByRule = new TreeMap<>();
        for (Finding f : sorted) firstByRule.putIfAbsent(ruleId(f), f);
        List<Object> rules = new ArrayList<>();
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        for (var e : firstByRule.entrySet()) {
            ruleIndex.put(e.getKey(), rules.size());
            rules.add(rule(e.getKey(), e.getValue(), sorted, includeSecrets));
        }

        List<Object> results = new ArrayList<>();
        for (Finding f : sorted) results.add(result(f, ruleIndex.get(ruleId(f)), includeSecrets));

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", "Harpoon");
        driver.put("rules", rules);
        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);
        run.put("properties", Map.of("secretsMasked", !includeSecrets));
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("$schema", SCHEMA);
        log.put("version", "2.1.0");
        log.put("runs", List.of(run));
        return Json.writeIndented(log) + "\n";
    }

    static String ruleId(Finding f) {
        return f.ruleId() == null || f.ruleId().isBlank() ? "harpoon-finding" : f.ruleId();
    }

    private static Map<String, Object> rule(String id, Finding first, List<Finding> all, boolean includeSecrets) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("id", id);
        rule.put("shortDescription", Map.of("text", nonBlank(ReportMapper.text(first.title(), includeSecrets), id)));
        String remediation = ReportMapper.text(first.remediation(), includeSecrets);
        if (!remediation.isBlank()) rule.put("help", Map.of("text", Interchange.truncate(remediation, MESSAGE_LIMIT)));
        rule.put("defaultConfiguration", Map.of("level", level(first.severity())));
        LinkedHashSet<String> tags = new LinkedHashSet<>(List.of("security"));
        Double cvss = null;
        for (Finding f : all) {
            if (!ruleId(f).equals(id)) continue;
            for (String cwe : f.cweIds()) {
                Integer n = Interchange.cweNumber(cwe);
                if (n != null) tags.add("external/cwe/cwe-" + n);
            }
            var c = f.classification().cvss();
            if (c != null) cvss = cvss == null ? c.score() : Math.max(cvss, c.score());
        }
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("tags", List.copyOf(tags));
        // GitHub code scanning's convention; only from a real CVSS score, never derived from the label.
        if (cvss != null) properties.put("security-severity", String.format(java.util.Locale.ROOT, "%.1f", cvss));
        rule.put("properties", properties);
        return rule;
    }

    private static Map<String, Object> result(Finding f, int ruleIndex, boolean includeSecrets) {
        FindingView v = FindingView.of(f);
        String title = ReportMapper.text(v.title(), includeSecrets);
        String description = ReportMapper.text(v.description(), includeSecrets);
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("ruleId", ruleId(f));
        r.put("ruleIndex", ruleIndex);
        if (f.severity() == Severity.INFO) r.put("kind", "informational");
        r.put("level", f.severity() == Severity.INFO ? "none" : level(f.severity()));
        String text = nonBlank(title, ruleId(f)) + (description.isBlank() ? "" : "\n\n" + description);
        r.put("message", Map.of("text", Interchange.truncate(text, MESSAGE_LIMIT)));

        List<Object> locations = new ArrayList<>();
        for (Finding.Instance i : f.instances()) locations.add(location(i, includeSecrets));
        if (locations.isEmpty() && !(f.host().isEmpty() && f.path().isEmpty())) {
            locations.add(location(new Finding.Instance(f.host(), f.path(), "", "", 0), includeSecrets));
        }
        if (!locations.isEmpty()) r.put("locations", List.of(locations.getFirst()));
        if (locations.size() > 1) r.put("relatedLocations", locations.subList(1, locations.size()));
        r.put("occurrenceCount", Math.max(1, f.instances().size()));
        r.put("partialFingerprints", Map.of("harpoonFindingKey/v1", Interchange.stableId(f)));
        String justification = switch (f.status()) {
            case FALSE_POSITIVE -> "Marked as a false positive in Harpoon.";
            case ACCEPTED -> "Risk accepted in Harpoon.";
            default -> null;
        };
        if (justification != null) {
            r.put("suppressions", List.of(Interchange.object("kind", "external", "status", "accepted", "justification", justification)));
        }

        Map<String, Object> p = new LinkedHashMap<>();
        p.put("findingId", f.id());
        p.put("severity", f.severity().label());
        p.put("confidence", v.confidence());
        p.put("status", v.status());
        String remediation = ReportMapper.text(f.remediation(), includeSecrets);
        if (!remediation.isBlank()) p.put("remediation", remediation);
        List<String> notes = f.notes().stream().map(n -> ReportMapper.text(n.text(), includeSecrets)).toList();
        if (!notes.isEmpty()) p.put("notes", notes);
        if (v.cvssVector() != null) {
            p.put("cvssVector", v.cvssVector());
            p.put("cvssScore", f.classification().cvss().score());
        }
        if (!v.cweIds().isEmpty()) p.put("cwe", v.cweIds());
        if (!v.owaspTags().isEmpty()) {
            var o = f.classification().owasp();
            p.put("owasp", List.of("OWASP Top 10 " + o.edition() + " " + o.id() + " " + o.name()));
        }
        if (!v.evidenceRefs().isEmpty()) p.put("evidence", v.evidenceRefs());
        // Each snapshot's role (baseline / control / mutation), keyed by its reference; snapshots without one are left out.
        Map<String, Object> roles = new LinkedHashMap<>();
        for (Finding.Evidence e : f.evidence()) {
            String role = ReportMapper.text(e.label(), includeSecrets).replace('\n', ' ').strip();
            if (!role.isEmpty()) roles.put("finding/" + f.id() + "/evidence/" + e.id(), role);
        }
        if (!roles.isEmpty()) p.put("evidenceRoles", roles);
        p.put("createdAt", Interchange.dateTime(f.createdAt()));
        p.put("updatedAt", Interchange.dateTime(f.updatedAt()));
        r.put("properties", p);
        return r;
    }

    private static Map<String, Object> location(Finding.Instance i, boolean includeSecrets) {
        String host = ReportMapper.text(i.host(), includeSecrets);
        String path = ReportMapper.text(i.path(), includeSecrets);
        Map<String, Object> location = new LinkedHashMap<>();
        location.put("physicalLocation", Map.of("artifactLocation", Map.of("uri", Interchange.networkPath(host, path))));
        location.put("logicalLocations", List.of(Interchange.object(
                "fullyQualifiedName", host + (path.isEmpty() ? "/" : path), "kind", "resource")));
        Map<String, Object> p = new LinkedHashMap<>();
        if (!i.insertionPoint().isEmpty()) p.put("insertionPoint", ReportMapper.text(i.insertionPoint(), includeSecrets));
        if (!i.parameter().isEmpty()) p.put("parameter", ReportMapper.text(i.parameter(), includeSecrets));
        if (i.entryId() > 0) p.put("historyEntryId", i.entryId());
        if (!p.isEmpty()) location.put("properties", p);
        return location;
    }

    static String level(Severity s) {
        return switch (s) {
            case HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW, INFO -> "note";
        };
    }

    private static String nonBlank(String s, String fallback) {
        return s == null || s.isBlank() ? fallback : s;
    }
}
