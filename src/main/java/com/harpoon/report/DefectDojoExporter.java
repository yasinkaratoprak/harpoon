package com.harpoon.report;

import com.harpoon.core.Finding;
import com.harpoon.core.IssueExport;
import com.harpoon.core.Json;
import com.harpoon.core.classify.Cvss;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * DefectDojo "Generic Findings Import" files, using only the field and column names its parser accepts
 * (dojo/tools/generic/json_parser.py and csv_parser.py; docs.defectdojo.com, supported_tools/parsers/file/generic).
 *
 * <p>JSON: a report object with {@code type: "Harpoon"} (its own Test Type, as the documentation advises) and
 * {@code dynamic_tool: true}. Every finding has the required {@code title}, {@code severity} and {@code description};
 * a key outside the parser's allow-list would fail the whole import, so nothing else is added. Booleans are JSON
 * booleans, {@code cwe} is a number, endpoints are scheme-less "host/path" strings (the scheme is not stored with a
 * finding and DefectDojo makes it optional). Confidence uses DefectDojo's own confidence scale: Certain 1, Firm 4,
 * Tentative 7.
 *
 * <p>CSV: one row per instance, so DefectDojo's merge of rows with the same Severity, Title and Description turns
 * them back into one finding with several Urls. UTF-8 without BOM (a BOM breaks the first column name). Every cell
 * goes through {@link IssueExport#csvCell}, which keeps the formula-injection guard.
 */
public final class DefectDojoExporter {
    static final int TITLE_LIMIT = 511;
    static final int ID_LIMIT = 500;
    static final List<String> CSV_COLUMNS = List.of("Date", "Title", "CweId", "Url", "Severity", "Description",
            "Mitigation", "References", "Active", "Verified", "FalsePositive", "IsMitigated", "MitigatedDate",
            "CVSSV3", "CVSSV3_score", "CVSSV4", "CVSSV4_score");

    private DefectDojoExporter() { }

    public static String toJson(List<Finding> findings, boolean includeSecrets) {
        List<Object> items = new ArrayList<>();
        for (Finding f : sorted(findings)) items.add(finding(f, includeSecrets));
        Map<String, Object> report = Interchange.object(
                "type", "Harpoon",
                "description", "Findings exported from Harpoon" + (includeSecrets ? "" : " (secrets masked)"),
                "static_tool", false,
                "dynamic_tool", true,
                "findings", items);
        return Json.writeIndented(report) + "\n";
    }

    public static String toCsv(List<Finding> findings, boolean includeSecrets) {
        StringBuilder sb = new StringBuilder(String.join(",", CSV_COLUMNS)).append("\r\n");
        for (Finding f : sorted(findings)) {
            Fields x = fields(f, includeSecrets);
            List<String> urls = x.endpoints.isEmpty() ? List.of("") : List.copyOf(x.endpoints);
            for (String url : urls) {
                List<String> row = List.of(x.date, x.title, x.cwe == null ? "" : x.cwe.toString(), url,
                        f.severity().label(), x.description, x.mitigation, x.references,
                        bool(x.active), bool(x.verified), bool(x.falsePositive), bool(x.mitigated),
                        x.mitigatedAt == null ? "" : x.mitigatedAt,
                        x.cvss3 == null ? "" : x.cvss3.vector(), x.cvss3 == null ? "" : score(x.cvss3),
                        x.cvss4 == null ? "" : x.cvss4.vector(), x.cvss4 == null ? "" : score(x.cvss4));
                for (int i = 0; i < row.size(); i++) sb.append(i == 0 ? "" : ",").append(IssueExport.csvCell(row.get(i)));
                sb.append("\r\n");
            }
        }
        return sb.toString();
    }

    private static Map<String, Object> finding(Finding f, boolean includeSecrets) {
        Fields x = fields(f, includeSecrets);
        Map<String, Object> m = Interchange.object(
                "title", x.title,
                "severity", f.severity().label(),
                "description", x.description,
                "date", x.date);
        if (!x.mitigation.isEmpty()) m.put("mitigation", x.mitigation);
        if (!x.references.isEmpty()) m.put("references", x.references);
        m.put("active", x.active);
        m.put("verified", x.verified);
        if (x.falsePositive) m.put("false_p", true);
        if (x.riskAccepted) m.put("risk_accepted", true);
        if (x.mitigated) {
            m.put("is_mitigated", true);
            m.put("mitigated", x.mitigatedAt);
        }
        if (x.cwe != null) m.put("cwe", x.cwe);
        if (x.cvss3 != null) {
            m.put("cvssv3", x.cvss3.vector());
            m.put("cvssv3_score", x.cvss3.score());
        }
        if (x.cvss4 != null) {
            m.put("cvssv4", x.cvss4.vector());
            m.put("cvssv4_score", x.cvss4.score());
        }
        if (!x.param.isEmpty()) m.put("param", x.param);
        if (!x.endpoints.isEmpty()) m.put("endpoints", List.copyOf(x.endpoints));
        m.put("unique_id_from_tool", Interchange.stableId(f));
        m.put("vuln_id_from_tool", Interchange.truncate(SarifExporter.ruleId(f), ID_LIMIT));
        m.put("scanner_confidence", switch (f.confidence()) {
            case CERTAIN -> 1;
            case FIRM -> 4;
            case TENTATIVE -> 7;
        });
        m.put("static_finding", false);
        m.put("dynamic_finding", true);
        m.put("nb_occurences", Math.max(1, f.instances().size()));
        m.put("tags", List.of("harpoon"));
        return m;
    }

    /** Everything both formats derive from a finding, masked once. */
    private record Fields(String title, String description, String date, String mitigation, String references,
                          boolean active, boolean verified, boolean falsePositive, boolean riskAccepted,
                          boolean mitigated, String mitigatedAt, Integer cwe, Cvss cvss3, Cvss cvss4, String param,
                          LinkedHashSet<String> endpoints) { }

    private static Fields fields(Finding f, boolean includeSecrets) {
        String title = ReportMapper.text(f.title(), includeSecrets);
        if (title.isBlank()) title = SarifExporter.ruleId(f);
        String description = ReportMapper.text(f.description(), includeSecrets);
        if (description.isBlank()) description = title;
        var status = f.status();
        var c = f.classification();
        Cvss cvss = c.cvss();
        String references = c.owasp() == null ? ""
                : "OWASP Top 10 " + c.owasp().edition() + " " + c.owasp().id() + " " + c.owasp().name();
        String param = "";
        LinkedHashSet<String> endpoints = new LinkedHashSet<>();
        for (Finding.Instance i : f.instances()) {
            if (param.isEmpty() && !i.parameter().isEmpty()) param = ReportMapper.text(i.parameter(), includeSecrets);
            if (!i.host().isEmpty()) endpoints.add(endpoint(i.host(), i.path(), includeSecrets));
        }
        boolean mitigated = status == Finding.Status.FIXED;
        return new Fields(Interchange.truncate(title, TITLE_LIMIT), description, Interchange.date(f.createdAt()),
                ReportMapper.text(f.remediation(), includeSecrets), references,
                status == Finding.Status.OPEN || status == Finding.Status.CONFIRMED,
                status == Finding.Status.CONFIRMED,
                status == Finding.Status.FALSE_POSITIVE,
                status == Finding.Status.ACCEPTED,
                mitigated, mitigated ? Interchange.dateTime(f.updatedAt()) : null,
                f.cweIds().stream().map(Interchange::cweNumber).filter(java.util.Objects::nonNull).findFirst().orElse(null),
                cvss != null && cvss.version().startsWith("3") ? cvss : null,
                cvss != null && cvss.version().startsWith("4") ? cvss : null,
                param, endpoints);
    }

    /** "host/path" without a scheme: DefectDojo prefixes "//" itself when "://" is absent. */
    private static String endpoint(String host, String path, boolean includeSecrets) {
        return Interchange.networkPath(ReportMapper.text(host, includeSecrets), ReportMapper.text(path, includeSecrets))
                .substring(2);
    }

    private static List<Finding> sorted(List<Finding> findings) {
        return findings.stream().sorted(Comparator.comparingLong(Finding::id)).toList();
    }

    private static String bool(boolean b) {
        return b ? "TRUE" : "FALSE";
    }

    private static String score(Cvss cvss) {
        return String.format(Locale.ROOT, "%.1f", cvss.score());
    }
}
