package com.harpoon.core;

import java.util.List;

/** {@link Issue} listesini JSON ya da CSV metnine çevirir (rapora aktarmak için). */
public final class IssueExport {

    private IssueExport() {
    }

    /** Bir nesne / issue, anahtarlar hep bu sırada; ortak {@link Json} yazıcısıyla (kaçışları o yapar). */
    public static String toJson(List<Issue> issues) {
        if (issues.isEmpty()) {
            return "[]\n";   // boş dışa aktarım hep "[]" idi; Jackson'ın girintili yazıcısı "[ ]" yazardı
        }
        List<Object> list = new java.util.ArrayList<>();
        for (Issue it : issues) {
            java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("severity", it.severity().label());
            m.put("title", it.title());
            m.put("host", it.host());
            m.put("path", it.path());
            m.put("detail", it.detail());
            var classification = it.classification();
            if (classification.cvss() != null) {
                m.put("cvssVector", classification.cvss().vector());
                m.put("cvssScore", classification.cvss().score());
            }
            if (classification.cwe() != null) {
                m.put("cweId", classification.cwe().id());
                m.put("cweEdition", classification.cwe().edition());
            }
            if (classification.owasp() != null) {
                m.put("owaspId", classification.owasp().id());
                m.put("owaspEdition", classification.owasp().edition());
            }
            list.add(m);
        }
        return Json.writeIndented(list) + "\n";
    }

    public static String toCsv(List<Issue> issues) {
        StringBuilder sb = new StringBuilder("Severity,Title,Host,Path,Detail,CvssVector,CvssScore,CweId,CweEdition,OwaspId,OwaspEdition\r\n");
        for (Issue it : issues) {
            sb.append(csvCell(it.severity().label())).append(',')
                    .append(csvCell(it.title())).append(',')
                    .append(csvCell(it.host())).append(',')
                    .append(csvCell(it.path())).append(',')
                    .append(csvCell(it.detail())).append(',');
            var c = it.classification();
            sb.append(csvCell(c.cvss() == null ? "" : c.cvss().vector())).append(',')
                    .append(csvCell(c.cvss() == null ? "" : String.valueOf(c.cvss().score()))).append(',')
                    .append(csvCell(c.cwe() == null ? "" : c.cwe().id())).append(',')
                    .append(csvCell(c.cwe() == null ? "" : c.cwe().edition())).append(',')
                    .append(csvCell(c.owasp() == null ? "" : c.owasp().id())).append(',')
                    .append(csvCell(c.owasp() == null ? "" : c.owasp().edition())).append("\r\n");
        }
        return sb.toString();
    }

    /** Workbench export: one object per finding with lifecycle, instances, notes and attachment names. */
    public static String findingsToJson(List<Finding> findings) {
        List<Object> list = new java.util.ArrayList<>();
        for (Finding f : findings) {
            java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("id", f.id());
            m.put("ruleId", f.ruleId());
            m.put("title", f.title());
            m.put("severity", f.severity().label());
            m.put("confidence", f.confidence().name());
            m.put("status", f.status().name());
            m.put("description", f.description());
            m.put("remediation", f.remediation());
            List<Object> inst = new java.util.ArrayList<>();
            for (Finding.Instance i : f.instances()) {
                java.util.Map<String, Object> im = new java.util.LinkedHashMap<>();
                im.put("host", i.host());
                im.put("path", i.path());
                im.put("insertionPoint", i.insertionPoint());
                im.put("parameter", i.parameter());
                im.put("entryId", i.entryId());
                inst.add(im);
            }
            m.put("instances", inst);
            m.put("evidenceCount", f.evidence().size());
            m.put("notes", f.notes().stream().map(Finding.Note::text).toList());
            m.put("attachments", f.attachments().stream().map(Finding.Attachment::fileName).toList());
            m.put("cvssVector", f.cvssVector());
            m.put("cweIds", f.cweIds());
            m.put("owaspTags", f.owaspTags());
            m.put("createdAt", f.createdAt());
            m.put("updatedAt", f.updatedAt());
            list.add(m);
        }
        return Json.writeIndented(list) + "\n";
    }

    /** Workbench CSV; same formula-injection guard as {@link #toCsv}. Raw evidence bytes are not exported. */
    public static String findingsToCsv(List<Finding> findings) {
        StringBuilder sb = new StringBuilder("Id,RuleId,Status,Severity,Confidence,Title,Host,Path,Instances,Evidence,"
                + "Description,Remediation,Notes,CvssVector,CweIds,OwaspTags\r\n");
        for (Finding f : findings) {
            sb.append(csvCell(Long.toString(f.id()))).append(',')
                    .append(csvCell(f.ruleId())).append(',')
                    .append(csvCell(f.status().name())).append(',')
                    .append(csvCell(f.severity().label())).append(',')
                    .append(csvCell(f.confidence().name())).append(',')
                    .append(csvCell(f.title())).append(',')
                    .append(csvCell(f.host())).append(',')
                    .append(csvCell(f.path())).append(',')
                    .append(csvCell(Integer.toString(f.instances().size()))).append(',')
                    .append(csvCell(Integer.toString(f.evidence().size()))).append(',')
                    .append(csvCell(f.description())).append(',')
                    .append(csvCell(f.remediation())).append(',')
                    .append(csvCell(String.join(" | ", f.notes().stream().map(Finding.Note::text).toList()))).append(',')
                    .append(csvCell(f.cvssVector())).append(',')
                    .append(csvCell(String.join(" ", f.cweIds()))).append(',')
                    .append(csvCell(String.join(" ", f.owaspTags()))).append("\r\n");
        }
        return sb.toString();
    }

    private static boolean needsFormulaGuard(String v) {
        if ("=+-@\t\r".indexOf(v.charAt(0)) >= 0) {
            return true;
        }
        int i = 0;
        while (i < v.length() && (Character.isWhitespace(v.charAt(i)) || Character.isSpaceChar(v.charAt(i)))) {
            i++;
        }
        return i < v.length() && "=+-@".indexOf(v.charAt(i)) >= 0;
    }

    /** RFC 4180 alıntılama; ayrıca Excel'de formül olarak çalışmasın diye =,+,-,@ ile başlayan hücreler önceden ' ile işaretlenir. */
    public static String csvCell(String s) {
        String v = s == null ? "" : s;
        if (!v.isEmpty() && needsFormulaGuard(v)) {
            v = "'" + v;
        }
        return "\"" + v.replace("\"", "\"\"") + "\"";
    }
}
