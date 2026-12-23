package com.harpoon.report;

import com.harpoon.core.Severity;
import java.util.*;

/** Deterministic text renderers. All supplied text is data, including descriptions written as Markdown. */
public final class ReportGenerator {
    private ReportGenerator() { }
    private static final String CSS = """
            :root{color-scheme:light}body{font:16px/1.5 system-ui,sans-serif;color:#182230;background:#fff;max-width:960px;margin:40px auto;padding:0 24px}
            h1,h2,h3,h4{line-height:1.2}h2{border-bottom:2px solid #cbd5e1;padding-bottom:8px}article{margin-top:40px}
            table{border-collapse:collapse;width:100%;margin:16px 0}th,td{text-align:left;border:1px solid #cbd5e1;padding:8px;overflow-wrap:anywhere}
            pre,.prose{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#f1f5f9;border:1px solid #cbd5e1;padding:12px;font:13px/1.5 monospace}
            .muted{color:#475569}article{break-before:auto}pre,tr{break-inside:avoid}@media print{body{margin:0;max-width:none;padding:0}h2,h3,h4{break-after:avoid}}
            """;
    public static String markdown(ReportModel report) {
        StringBuilder out = new StringBuilder("# ").append(mdLine(report.title())).append("\n\nAs of: ").append(report.asOf()).append("\n\n");
        out.append("## Executive summary\n\n").append(summary(report)).append("\n\n");
        out.append("| Severity | Findings |\n| --- | ---: |\n");
        for (Severity s : Severity.values()) out.append("| ").append(s.label()).append(" | ").append(count(report, s)).append(" |\n");
        out.append("\n").append(policy(report)).append("\n\n");
        if (report.findings().isEmpty()) out.append("No findings included.\n");
        for (ReportModel.Item item : report.findings()) {
            var f = item.finding();
            out.append("## Finding ").append(f.id()).append(": ").append(mdLine(f.title())).append("\n\n");
            out.append(md(metadata(item))).append("\n\n### Description\n\n").append(md(orMissing(f.description()))).append("\n\n");
            out.append("### Affected instances\n\n");
            if (item.instances().isEmpty()) out.append("None recorded.\n");
            for (var i : item.instances()) out.append("- ").append(mdLine(instance(i))).append('\n');
            out.append("\n### Evidence\n\n");
            if (item.evidence().isEmpty()) out.append("No evidence captured.\n\n");
            for (var e : item.evidence()) {
                out.append("#### ").append(mdLine(e.reference())).append("\n\n").append(md(evidenceMetadata(e))).append("\n\nRequest:\n\n");
                fence(out, e.request()); out.append("Response:\n\n"); fence(out, e.response());
            }
            out.append("### Remediation\n\n").append(md(orMissing(item.remediation()))).append("\n\n");
        }
        return out.toString();
    }
    public static String html(ReportModel report) {
        StringBuilder out = new StringBuilder("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        out.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n")
                .append("<title>").append(escape(report.title())).append("</title>\n<style>\n").append(CSS).append("</style>\n</head>\n<body>\n<h1>")
                .append(escape(report.title())).append("</h1>\n<p>As of: ").append(report.asOf()).append("</p>\n<h2>Executive summary</h2>\n<p>")
                .append(summary(report)).append("</p>\n<table>\n<thead><tr><th>Severity</th><th>Findings</th></tr></thead>\n<tbody>\n");
        for (Severity s : Severity.values()) out.append("<tr><td>").append(s.label()).append("</td><td>").append(count(report, s)).append("</td></tr>\n");
        out.append("</tbody>\n</table>\n<p class=\"muted\">").append(policy(report)).append("</p>\n");
        if (report.findings().isEmpty()) out.append("<p>No findings included.</p>\n");
        for (ReportModel.Item item : report.findings()) {
            var f = item.finding();
            out.append("<article>\n<h2>Finding ").append(f.id()).append(": ").append(escape(f.title())).append("</h2>\n");
            prose(out, metadata(item)); out.append("<h3>Description</h3>\n"); prose(out, orMissing(f.description()));
            out.append("<h3>Affected instances</h3>\n");
            if (item.instances().isEmpty()) out.append("<p>None recorded.</p>\n");
            else {
                out.append("<ul>\n");
                for (var i : item.instances()) out.append("<li>").append(escape(instance(i))).append("</li>\n");
                out.append("</ul>\n");
            }
            out.append("<h3>Evidence</h3>\n");
            if (item.evidence().isEmpty()) out.append("<p>No evidence captured.</p>\n");
            for (var e : item.evidence()) {
                out.append("<h4>").append(escape(e.reference())).append("</h4>\n"); prose(out, evidenceMetadata(e));
                out.append("<p>Request:</p>\n<pre>").append(escape(e.request())).append("</pre>\n<p>Response:</p>\n<pre>")
                        .append(escape(e.response())).append("</pre>\n");
            }
            out.append("<h3>Remediation</h3>\n"); prose(out, orMissing(item.remediation())); out.append("</article>\n");
        }
        return out.append("</body>\n</html>\n").toString();
    }
    private static long count(ReportModel r, Severity s) { return r.findings().stream().filter(i -> i.finding().severity() == s).count(); }
    private static String summary(ReportModel r) { return "This assessment includes " + r.findings().size() + " finding(s) across "
            + r.findings().stream().flatMap(i -> i.instances().stream()).map(ReportModel.Instance::host).distinct().count() + " host(s). Counts include all selected lifecycle statuses."; }
    private static String policy(ReportModel r) { return r.includesSensitiveEvidence()
            ? "Full evidence excerpts enabled: this report may contain credentials and sensitive data. Excerpts are limited to 4096 characters per message."
            : "Masked report: credential fields and query values are redacted; evidence bodies are omitted. Excerpts are limited to 4096 characters per message."; }
    private static String metadata(ReportModel.Item i) {
        var f = i.finding();
        return "Severity: " + f.severity().label() + " | Confidence: " + f.confidence() + " | Status: " + f.status() + "\nRule: " + f.ruleId()
                + (f.cvssVector() == null || f.cvssVector().isBlank() ? "" : "\nCVSS: " + f.cvssVector())
                + (f.cweIds().isEmpty() ? "" : "\nCWE: " + String.join(", ", f.cweIds()))
                + (f.owaspTags().isEmpty() ? "" : "\nOWASP: " + String.join(", ", f.owaspTags()));
    }
    private static String instance(ReportModel.Instance i) {
        return i.host() + i.path() + (i.insertionPoint().isEmpty() ? "" : " | Insertion point: " + i.insertionPoint())
                + (i.parameter().isEmpty() ? "" : " | Parameter: " + i.parameter()) + (i.entryId() <= 0 ? "" : " | History #" + i.entryId());
    }
    private static String evidenceMetadata(ReportModel.Evidence e) {
        return (e.role().isEmpty() ? "" : "Role: " + e.role() + " | ") + "Captured: " + e.capturedAt() + " | Duration: " + e.timingMillis() + " ms";
    }
    private static String orMissing(String s) { return s == null || s.isBlank() ? "Not provided." : s; }
    private static void prose(StringBuilder out, String s) { out.append("<p class=\"prose\">").append(escape(s)).append("</p>\n"); }
    static String escape(String s) { return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;"); }
    private static String mdLine(String s) { return md(s.replace('\n', ' ')); }
    private static String md(String s) {
        StringBuilder out = new StringBuilder();
        boolean lineStart = true;
        for (char c : s.toCharArray()) {
            if (c == '&') out.append("&amp;"); else if (c == '<') out.append("&lt;"); else if (c == '>') out.append("&gt;");
            else {
                // "=" only matters at the start of a line, where a run of them makes the line above a heading.
                if ("\\`*_{}[]()#+-.!|~".indexOf(c) >= 0 || c == '=' && lineStart) out.append('\\');
                out.append(c);
            }
            lineStart = c == '\n' || lineStart && c == ' ';
        }
        return out.toString();
    }
    private static void fence(StringBuilder out, String s) {
        int max = 0, run = 0;
        for (char c : s.toCharArray()) { run = c == '~' ? run + 1 : 0; max = Math.max(max, run); }
        String fence = "~".repeat(Math.max(3, max + 1));
        out.append(fence).append("text\n").append(s).append('\n').append(fence).append("\n\n");
    }
}
