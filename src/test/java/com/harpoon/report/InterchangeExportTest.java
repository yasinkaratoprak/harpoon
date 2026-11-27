package com.harpoon.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Finding;
import com.harpoon.core.Json;
import com.harpoon.core.Severity;
import com.harpoon.core.classify.ClassificationCatalog;
import com.harpoon.core.classify.Cvss;
import com.harpoon.core.classify.FindingClassification;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * SARIF output is checked against the official OASIS SARIF 2.1.0 schema (src/test/resources/interop/
 * sarif-schema-2.1.0.json, fetched from docs.oasis-open.org). DefectDojo output is checked against the field rules
 * of DefectDojo's Generic Findings Import parser (dojo/tools/generic/json_parser.py, csv_parser.py) and its
 * documentation; the parser's own test reports (defectdojo-generic.json/.csv) pass the same checks.
 */
class InterchangeExportTest {

    private static final long T0 = 1_793_577_600_000L; // 2026-11-02T00:00:00Z

    // json_parser.py: required = {"title","severity","description"}; allowed = {...}.union(required); plus the keys
    // it pops before that check (endpoints, files, tags, vulnerability_ids, cwes, purl, purl_type, namespace).
    private static final Set<String> DOJO_REQUIRED = Set.of("title", "severity", "description");
    private static final Set<String> DOJO_ALLOWED = Set.of("date", "cwe", "cve", "epss_score", "epss_percentile",
            "cvssv3", "cvssv3_score", "cvssv4", "cvssv4_score", "mitigation", "impact", "steps_to_reproduce",
            "severity_justification", "references", "active", "verified", "false_p", "out_of_scope", "risk_accepted",
            "under_review", "is_mitigated", "thread_id", "mitigated", "numerical_severity", "param", "payload", "line",
            "file_path", "component_name", "component_version", "static_finding", "dynamic_finding",
            "scanner_confidence", "unique_id_from_tool", "vuln_id_from_tool", "sast_source_object", "sast_sink_object",
            "sast_source_line", "sast_source_file_path", "nb_occurences", "publish_date", "service",
            "planned_remediation_date", "planned_remediation_version", "effort_for_fixing", "tags", "kev_date",
            "known_exploited", "ransomware_used", "fix_available", "fix_version", "title", "severity", "description",
            "endpoints", "files", "vulnerability_ids", "cwes", "purl", "purl_type", "namespace");
    private static final Set<String> DOJO_BOOLEANS = Set.of("active", "verified", "false_p", "out_of_scope",
            "risk_accepted", "under_review", "is_mitigated", "static_finding", "dynamic_finding", "known_exploited",
            "ransomware_used", "fix_available");
    private static final Set<String> DOJO_REPORT_KEYS = Set.of("name", "type", "version", "description",
            "dynamic_tool", "static_tool", "soc", "findings");
    private static final Set<String> DOJO_SEVERITIES = Set.of("Info", "Low", "Medium", "High", "Critical");
    // csv_parser.py reads these columns; Date, Title, Description and Severity are required.
    private static final Set<String> DOJO_CSV_COLUMNS = Set.of("Date", "Title", "Description", "Severity", "Duplicate",
            "Active", "IsMitigated", "MitigatedDate", "Mitigation", "Impact", "References", "Verified", "FalsePositive",
            "CVE", "Vulnerability Id", "CweId", "CweIds", "epss_score", "epss_percentile", "CVSSV3", "CVSSV3_score",
            "CVSSV4", "CVSSV4_score", "kev_date", "known_exploited", "ransomware_used", "fix_available", "fix_version", "Url");

    private static String resource(String name) throws Exception {
        try (var in = InterchangeExportTest.class.getResourceAsStream("/interop/" + name)) {
            assertNotNull(in, name);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static SchemaSubsetValidator sarifSchema() throws Exception {
        return new SchemaSubsetValidator(Json.parse(resource("sarif-schema-2.1.0.json")));
    }

    private static Finding finding(long id, String rule, String title, Severity severity, Finding.Confidence confidence,
                                   Finding.Status status, String description, String remediation,
                                   List<Finding.Instance> instances, List<Finding.Note> notes, FindingClassification c) {
        return new Finding(id, rule + "|" + id, rule, title, severity, confidence, status, description, remediation,
                instances, List.of(), notes, List.of(), c, T0 + id * 1000, T0 + id * 2000);
    }

    /** Every severity, status and confidence; CVSS 3.1 and 4.0; CWE/OWASP; several, one and no instances. */
    static List<Finding> many() {
        var cwe79 = ClassificationCatalog.require(true, "5.0", "CWE-79");
        var cwe89 = ClassificationCatalog.require(true, "5.0", "CWE-89");
        var a03 = ClassificationCatalog.require(false, "2021", "A03");
        return List.of(
                finding(3, "reflected-input", "Reflected input in search", Severity.HIGH, Finding.Confidence.CERTAIN,
                        Finding.Status.CONFIRMED, "The q parameter is reflected unencoded.\nAuthorization: Bearer top-secret",
                        "Encode output for the HTML context.",
                        List.of(new Finding.Instance("app.example", "/search?q=marker&token=abc123", "query", "q", 12),
                                new Finding.Instance("app.example", "/find path?q=x", "query", "q", 13),
                                new Finding.Instance("::1", "/local", "", "", 0)),
                        List.of(new Finding.Note(T0, "Retested with Cookie: sid=private")),
                        new FindingClassification(Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), cwe79, a03)),
                finding(1, "sql-error", "SQL error message", Severity.MEDIUM, Finding.Confidence.FIRM, Finding.Status.OPEN,
                        "Database error text in the response.", "", List.of(new Finding.Instance("api.example", "/v1/items", "body", "id", 4)),
                        List.of(), new FindingClassification(Cvss.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), cwe89, null)),
                finding(7, "missing-hsts-header", "Missing HSTS header", Severity.LOW, Finding.Confidence.TENTATIVE,
                        Finding.Status.FALSE_POSITIVE, "", "", List.of(new Finding.Instance("app.example", "/", "", "", 0)),
                        List.of(), FindingClassification.EMPTY),
                finding(9, "missing-hsts-header", "Missing HSTS header", Severity.LOW, Finding.Confidence.FIRM,
                        Finding.Status.FIXED, "", "", List.of(new Finding.Instance("other.example", "/", "", "", 0)),
                        List.of(), FindingClassification.EMPTY),
                finding(11, "", "", Severity.INFO, Finding.Confidence.FIRM, Finding.Status.ACCEPTED,
                        "Server banner é ✓ \u0007bell", "", List.of(), List.of(), FindingClassification.EMPTY));
    }

    // ---- SARIF ----

    @Test
    void sarifValidatesAgainstTheOfficialSchemaForZeroOneAndManyFindings() throws Exception {
        SchemaSubsetValidator schema = sarifSchema();
        for (List<Finding> set : List.of(List.<Finding>of(), List.of(many().getFirst()), many())) {
            for (boolean secrets : new boolean[] {false, true}) {
                JsonNode log = Json.parse(SarifExporter.export(set, secrets));
                assertEquals(List.of(), schema.validate(log), "findings=" + set.size() + " secrets=" + secrets);
                assertEquals("2.1.0", log.path("version").asText());
                assertEquals(1, log.path("runs").size());
                assertEquals("Harpoon", log.at("/runs/0/tool/driver/name").asText());
                assertEquals(set.size(), log.at("/runs/0/results").size());
            }
        }
    }

    @Test
    void theValidatorItselfRejectsBrokenLogs() throws Exception {
        SchemaSubsetValidator schema = sarifSchema();
        String good = SarifExporter.export(many(), false);
        assertTrue(schema.validate(Json.parse(good)).isEmpty());
        assertFalse(schema.validate(Json.parse(good.replace("\"level\": \"error\"", "\"level\": \"critical\""))).isEmpty());
        assertFalse(schema.validate(Json.parse(good.replaceFirst("\"message\"", "\"mesage\""))).isEmpty());
        assertFalse(schema.validate(Json.parse(good.replace("\"version\": \"2.1.0\"", "\"version\": \"2.0.0\""))).isEmpty());
        assertFalse(schema.validate(Json.parse(good.replace("\"occurrenceCount\": 3", "\"occurrenceCount\": 0"))).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> new SchemaSubsetValidator(Json.parse("{\"not\":{}}")),
                "keywords the validator cannot check must fail loudly");
    }

    @Test
    void sarifMapsSeverityStatusLocationsAndThePropertyBag() {
        JsonNode run = Json.parse(SarifExporter.export(many(), false)).at("/runs/0");
        JsonNode results = run.path("results"), rules = run.at("/tool/driver/rules");
        assertEquals(List.of("harpoon-finding", "missing-hsts-header", "reflected-input", "sql-error"),
                ids(rules), "one rule per rule id, sorted; a blank rule id gets a fallback");
        for (JsonNode r : results) assertEquals(r.path("ruleId").asText(), rules.get(r.path("ruleIndex").asInt()).path("id").asText());

        JsonNode sql = results.get(0), reflected = results.get(1), fp = results.get(2), fixed = results.get(3), info = results.get(4);
        assertEquals("warning", sql.path("level").asText());
        assertEquals("error", reflected.path("level").asText());
        assertEquals("note", fp.path("level").asText());
        assertEquals("informational", info.path("kind").asText());
        assertEquals("none", info.path("level").asText());
        assertFalse(info.has("locations"), "no instance, no location");

        assertEquals("//app.example/search?q=%5BREDACTED%5D&token=%5BREDACTED%5D",
                reflected.at("/locations/0/physicalLocation/artifactLocation/uri").asText());
        assertEquals("resource", reflected.at("/locations/0/logicalLocations/0/kind").asText());
        assertEquals("q", reflected.at("/locations/0/properties/parameter").asText());
        assertEquals(2, reflected.path("relatedLocations").size());
        assertEquals("//app.example/find%20path?q=%5BREDACTED%5D", reflected.at("/relatedLocations/0/physicalLocation/artifactLocation/uri").asText());
        assertEquals("//[::1]/local", reflected.at("/relatedLocations/1/physicalLocation/artifactLocation/uri").asText());
        assertEquals(3, reflected.path("occurrenceCount").asInt());

        JsonNode bag = reflected.path("properties");
        assertEquals("CERTAIN", bag.path("confidence").asText());
        assertEquals("CONFIRMED", bag.path("status").asText());
        assertEquals("High", bag.path("severity").asText());
        assertEquals("Encode output for the HTML context.", bag.path("remediation").asText());
        assertEquals("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", bag.path("cvssVector").asText());
        assertEquals("CWE-79", bag.at("/cwe/0").asText());
        assertTrue(bag.at("/owasp/0").asText().startsWith("OWASP Top 10 2021 A03"));
        assertEquals("Retested with Cookie: [REDACTED]", bag.at("/notes/0").asText());
        assertFalse(reflected.at("/message/text").asText().contains("top-secret"));
        assertTrue(rules.get(2).at("/properties/tags").toString().contains("external/cwe/cwe-79"));
        assertEquals("6.1", rules.get(2).at("/properties/security-severity").asText());
        assertFalse(rules.get(1).at("/properties").has("security-severity"), "no score is invented without CVSS");

        assertEquals("accepted", fp.at("/suppressions/0/status").asText());
        assertEquals("external", fp.at("/suppressions/0/kind").asText());
        assertFalse(fixed.has("suppressions"));
        assertEquals("accepted", info.at("/suppressions/0/status").asText());
        assertTrue(info.at("/message/text").asText().contains("�bell"), "control characters are not exported raw");
        assertNotEquals(fp.at("/partialFingerprints/harpoonFindingKey~1v1").asText(), fixed.at("/partialFingerprints/harpoonFindingKey~1v1").asText());
    }

    @Test
    void sarifListsEachSnapshotsRoleNextToItsReferenceAndNoEvidenceBytes() throws Exception {
        byte[] secretRequest = "GET /only-in-evidence HTTP/1.1\r\nCookie: sid=evidence-cookie\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        Finding base = many().getFirst();
        Finding f = new Finding(base.id(), base.dedupeKey(), base.ruleId(), base.title(), base.severity(), base.confidence(),
                base.status(), base.description(), base.remediation(), base.instances(),
                List.of(new Finding.Evidence(21, secretRequest, null, List.of(), 3, "", T0, "baseline"),
                        new Finding.Evidence(22, secretRequest, null, List.of(), 4, "1 OOB event(s)", T0, "mutation"),
                        new Finding.Evidence(23, secretRequest, null, List.of(), 5, "", T0)),
                base.notes(), base.attachments(), base.classification(), base.createdAt(), base.updatedAt());
        for (boolean secrets : new boolean[] {false, true}) {
            String sarif = SarifExporter.export(List.of(f), secrets);
            JsonNode log = Json.parse(sarif);
            assertEquals(List.of(), sarifSchema().validate(log));
            JsonNode p = log.at("/runs/0/results/0/properties");
            assertEquals(3, p.path("evidence").size());
            JsonNode roles = p.path("evidenceRoles");
            assertEquals(2, roles.size(), "a snapshot without a role is not listed: " + roles);
            assertEquals("baseline", roles.path("finding/3/evidence/21").asText());
            assertEquals("mutation", roles.path("finding/3/evidence/22").asText());
            assertFalse(sarif.contains("evidence-cookie") || sarif.contains("only-in-evidence"), "SARIF still carries no evidence bytes");
            assertFalse(sarif.contains("OOB event"));
        }
        // Findings without roles keep their old property bag.
        assertTrue(Json.parse(SarifExporter.export(many(), false)).at("/runs/0/results/0/properties").path("evidenceRoles").isMissingNode());
    }

    @Test
    void sarifIsDeterministicAndKeepsSecretsOnlyWhenAsked() {
        assertEquals(SarifExporter.export(many(), false), SarifExporter.export(new ArrayList<>(many()).reversed(), false));
        String masked = SarifExporter.export(many(), false), full = SarifExporter.export(many(), true);
        for (String secret : List.of("top-secret", "abc123", "sid=private")) {
            assertFalse(masked.contains(secret), secret);
            assertTrue(full.contains(secret), secret);
        }
        assertTrue(Json.parse(masked).at("/runs/0/properties/secretsMasked").asBoolean());
        for (JsonNode r : Json.parse(full).at("/runs/0/results"))
            for (JsonNode l : r.path("locations")) URI.create(l.at("/physicalLocation/artifactLocation/uri").asText());
    }

    // ---- DefectDojo JSON ----

    @Test
    void defectDojoJsonUsesOnlyDocumentedFieldsAndTypes() throws Exception {
        assertEquals(List.of(), dojoJsonProblems(Json.parse(resource("defectdojo-generic.json"))),
                "the checker accepts DefectDojo's own test report");
        for (List<Finding> set : List.of(List.<Finding>of(), List.of(many().getFirst()), many())) {
            JsonNode report = Json.parse(DefectDojoExporter.toJson(set, false));
            assertEquals(List.of(), dojoJsonProblems(report), "findings=" + set.size());
            assertEquals(set.size(), report.path("findings").size());
        }
        JsonNode report = Json.parse(DefectDojoExporter.toJson(many(), false));
        assertEquals("Harpoon", report.path("type").asText());
        assertTrue(report.path("dynamic_tool").asBoolean());
        assertFalse(report.path("static_tool").asBoolean());
        Map<Long, JsonNode> byId = new java.util.HashMap<>();
        List<Finding> sorted = many().stream().sorted(java.util.Comparator.comparingLong(Finding::id)).toList();
        for (int i = 0; i < sorted.size(); i++) byId.put(sorted.get(i).id(), report.path("findings").get(i));

        JsonNode reflected = byId.get(3L);
        assertEquals("High", reflected.path("severity").asText());
        assertEquals("2026-11-02", reflected.path("date").asText());
        assertEquals(79, reflected.path("cwe").asInt());
        assertTrue(reflected.path("cwe").isInt());
        assertEquals("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", reflected.path("cvssv3").asText());
        assertTrue(reflected.path("verified").asBoolean() && reflected.path("active").asBoolean());
        assertEquals(1, reflected.path("scanner_confidence").asInt(), "DefectDojo confidence scale: Certain 1");
        assertEquals(3, reflected.path("nb_occurences").asInt());
        assertEquals("q", reflected.path("param").asText());
        assertEquals(List.of("app.example/search?q=%5BREDACTED%5D&token=%5BREDACTED%5D",
                "app.example/find%20path?q=%5BREDACTED%5D", "[::1]/local"), texts(reflected.path("endpoints")));
        assertEquals("Encode output for the HTML context.", reflected.path("mitigation").asText());
        assertTrue(reflected.path("references").asText().startsWith("OWASP Top 10 2021 A03"));
        assertFalse(reflected.path("description").asText().contains("top-secret"));

        JsonNode sql = byId.get(1L);
        assertEquals("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", sql.path("cvssv4").asText());
        assertFalse(sql.has("cvssv3"));
        assertEquals(4, sql.path("scanner_confidence").asInt());
        assertTrue(byId.get(7L).path("false_p").asBoolean());
        assertFalse(byId.get(7L).path("active").asBoolean());
        assertTrue(byId.get(9L).path("is_mitigated").asBoolean());
        assertEquals("1970-01-01T00:00:00Z".length(), byId.get(9L).path("mitigated").asText().length());
        assertTrue(byId.get(11L).path("risk_accepted").asBoolean());
        assertEquals("Info", byId.get(11L).path("severity").asText());
        assertEquals("harpoon-finding", byId.get(11L).path("title").asText(), "a blank title falls back to the rule id");
    }

    /** The parser's rules: required keys, the allow-list, real booleans, numeric cwe, column widths, unique ids. */
    private static List<String> dojoJsonProblems(JsonNode report) {
        List<String> problems = new ArrayList<>();
        report.properties().forEach(f -> { if (!DOJO_REPORT_KEYS.contains(f.getKey())) problems.add("report key " + f.getKey()); });
        Set<String> ids = new HashSet<>();
        for (JsonNode f : report.path("findings")) {
            Set<String> keys = new HashSet<>();
            f.properties().forEach(e -> keys.add(e.getKey()));
            for (String k : DOJO_REQUIRED) if (!keys.contains(k)) problems.add("missing " + k);
            for (String k : keys) if (!DOJO_ALLOWED.contains(k)) problems.add("not allowed " + k);
            for (String k : DOJO_BOOLEANS) if (f.has(k) && !f.get(k).isBoolean()) problems.add(k + " is not a JSON boolean");
            if (!DOJO_SEVERITIES.contains(f.path("severity").asText())) problems.add("severity " + f.path("severity"));
            if (f.has("cwe") && !f.get("cwe").isInt()) problems.add("cwe is not a number");
            if (f.has("date")) LocalDate.parse(f.get("date").asText());
            if (f.path("title").asText().length() > 511) problems.add("title too long");
            for (String k : List.of("unique_id_from_tool", "vuln_id_from_tool"))
                if (f.path(k).asText().length() > 500) problems.add(k + " too long");
            if (f.has("unique_id_from_tool") && !ids.add(f.get("unique_id_from_tool").asText())) problems.add("repeated unique id");
            if (f.has("tags") && !f.get("tags").isArray()) problems.add("tags must be a list");
            for (JsonNode e : f.path("endpoints")) if (!e.isTextual() && !e.isObject()) problems.add("endpoint type");
            for (String k : List.of("nb_occurences", "scanner_confidence")) if (f.has(k) && !f.get(k).isInt()) problems.add(k);
        }
        return problems;
    }

    // ---- DefectDojo CSV ----

    @Test
    void defectDojoCsvHasTheRequiredColumnsAndOneMergeableRowPerInstance() throws Exception {
        List<List<String>> official = csv(resource("defectdojo-generic.csv"));
        assertTrue(DOJO_CSV_COLUMNS.containsAll(official.getFirst()), "the column list covers DefectDojo's own report");

        String text = DefectDojoExporter.toCsv(many(), false);
        assertEquals('D', text.charAt(0), "UTF-8 without BOM: a BOM breaks the Date column name");
        List<List<String>> rows = csv(text);
        List<String> header = rows.getFirst();
        assertTrue(header.containsAll(List.of("Date", "Title", "Description", "Severity")));
        assertTrue(DOJO_CSV_COLUMNS.containsAll(header), "only columns the parser reads: " + header);
        List<Map<String, String>> records = new ArrayList<>();
        for (List<String> row : rows.subList(1, rows.size())) {
            assertEquals(header.size(), row.size());
            Map<String, String> r = new java.util.LinkedHashMap<>();
            for (int i = 0; i < header.size(); i++) r.put(header.get(i), row.get(i));
            records.add(r);
        }
        assertEquals(3 + 1 + 1 + 1 + 1, records.size(), "one row per instance; a finding without instances still has a row");
        for (Map<String, String> r : records) {
            LocalDate.parse(r.get("Date"));
            assertTrue(DOJO_SEVERITIES.contains(r.get("Severity")));
            for (String b : List.of("Active", "Verified", "FalsePositive", "IsMitigated")) assertTrue(Set.of("TRUE", "FALSE").contains(r.get(b)), b);
            assertTrue(r.get("CweId").isEmpty() || r.get("CweId").matches("[0-9]+"));
        }
        var reflected = records.stream().filter(r -> r.get("Title").equals("Reflected input in search")).toList();
        assertEquals(3, reflected.size());
        assertEquals(1, reflected.stream().map(r -> r.get("Severity") + "|" + r.get("Title") + "|" + r.get("Description")).distinct().count(),
                "DefectDojo merges rows with the same Severity, Title and Description into one finding");
        assertEquals(Set.of("app.example/search?q=%5BREDACTED%5D&token=%5BREDACTED%5D", "app.example/find%20path?q=%5BREDACTED%5D", "[::1]/local"),
                reflected.stream().map(r -> r.get("Url")).collect(Collectors.toSet()));
        assertEquals("79", reflected.getFirst().get("CweId"));
        assertEquals("6.1", reflected.getFirst().get("CVSSV3_score"));
        var fixed = records.stream().filter(r -> r.get("IsMitigated").equals("TRUE")).toList();
        assertEquals(1, fixed.size());
        assertFalse(fixed.getFirst().get("MitigatedDate").isEmpty());
        assertEquals("FALSE", fixed.getFirst().get("Active"));
        assertEquals("TRUE", records.stream().filter(r -> r.get("Severity").equals("Low") && r.get("Url").equals("app.example/"))
                .findFirst().orElseThrow().get("FalsePositive"));
        assertTrue(DefectDojoExporter.toCsv(List.of(), false).endsWith("CVSSV4_score\r\n"), "zero findings: header only");
    }

    @Test
    void everyCsvCellKeepsTheFormulaInjectionGuard() {
        Finding hostile = finding(5, "=cmd|' /C calc'!A0", "=HYPERLINK(\"http://evil.example\",\"x\")", Severity.HIGH,
                Finding.Confidence.FIRM, Finding.Status.OPEN, "-2+3", "@SUM(1)",
                List.of(new Finding.Instance("h.example", "/p", "", "+x", 0)), List.of(), FindingClassification.EMPTY);
        String csv = DefectDojoExporter.toCsv(List.of(hostile), true);
        assertTrue(csv.contains("\"'=HYPERLINK(\"\"http://evil.example\"\",\"\"x\"\")\""), csv);
        assertTrue(csv.contains("\"'-2+3\""), csv);
        assertTrue(csv.contains("\"'@SUM(1)\""), csv);
        for (List<String> row : csv(csv))
            for (String cell : row) assertFalse(!cell.isEmpty() && "=+-@\t\r".indexOf(cell.charAt(0)) >= 0, "unguarded cell: " + cell);
    }

    // ---- helpers ----

    private static List<String> ids(JsonNode rules) {
        List<String> out = new ArrayList<>();
        for (JsonNode r : rules) out.add(r.path("id").asText());
        return out;
    }

    private static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        for (JsonNode n : array) out.add(n.asText());
        return out;
    }

    /** RFC 4180 reader (quoted cells, doubled quotes, line breaks inside quotes), as Python's csv module reads it. */
    static List<List<String>> csv(String text) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder cell = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c == '"' && i + 1 < text.length() && text.charAt(i + 1) == '"') { cell.append('"'); i++; }
                else if (c == '"') quoted = false;
                else cell.append(c);
            } else if (c == '"') quoted = true;
            else if (c == ',') { row.add(cell.toString()); cell.setLength(0); }
            else if (c == '\r' || c == '\n') {
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') i++;
                row.add(cell.toString()); cell.setLength(0); rows.add(row); row = new ArrayList<>();
            } else cell.append(c);
        }
        if (!cell.isEmpty() || !row.isEmpty()) { row.add(cell.toString()); rows.add(row); }
        return rows;
    }
}
