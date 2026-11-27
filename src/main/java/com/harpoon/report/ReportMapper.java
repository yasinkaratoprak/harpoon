package com.harpoon.report;

import com.harpoon.core.DiagnosticsRedactor;
import com.harpoon.core.Finding;
import com.harpoon.core.FindingView;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.regex.Pattern;

/** Adapts the existing FindingView contract, adding the workbench's instances, remediation and proof. */
public final class ReportMapper {
    public static final String DEFAULT_TITLE = "Security Assessment Report";
    public static final int EXCERPT_LIMIT = 4096;
    private static final Pattern SECRET_HEADER = Pattern.compile(
            "(?im)^([^\\r\\n:]*?(?:auth|cookie|token|key|secret|password)[^\\r\\n:]*:[ \\t]*)[^\\r\\n]*");
    private static final Pattern PRIVATE_URL = Pattern.compile("(?i)(https?://)[^\\s/@]+:[^\\s/@]+@");
    private static final Pattern QUERY = Pattern.compile("([?&][^\\s=&#?]+)=([^\\s&#]*)");
    private static final Pattern JSON_CREDENTIAL = Pattern.compile(
            "(?i)(\"(?:authorization|cookie|set-cookie|api[_-]?key|access[_-]?token|refresh[_-]?token|token|client[_-]?secret|password|passwd|secret)\"\\s*:\\s*)(?:\"(?:\\\\.|[^\"\\\\])*\"|[^,\\s}\\]]+)");
    private ReportMapper() { }

    /** Derived from stored data, never the wall clock or the machine's timezone. Empty reports use the epoch. */
    public static LocalDate defaultDate(List<Finding> findings) {
        long last = findings.stream().mapToLong(f -> Math.max(f.createdAt(), f.updatedAt())).max().orElse(0);
        return Instant.ofEpochMilli(last).atZone(ZoneOffset.UTC).toLocalDate();
    }
    public static ReportModel map(List<Finding> findings, String title, LocalDate asOf, boolean includeSecrets) {
        Objects.requireNonNull(asOf, "asOf");
        List<ReportModel.Item> items = new ArrayList<>();
        for (Finding f : findings.stream().sorted(Comparator.comparing(Finding::severity).thenComparingLong(Finding::id)
                .thenComparing(Finding::title).thenComparing(Finding::host).thenComparing(Finding::path)).toList()) {
            FindingView v = FindingView.of(f);
            FindingView view = new FindingView(v.id(), text(v.ruleId(), includeSecrets), text(v.title(), includeSecrets),
                    v.severity(), v.confidence(), text(v.description(), includeSecrets), text(v.host(), includeSecrets),
                    text(v.path(), includeSecrets), v.evidenceRefs().stream().sorted().toList(), v.cvssVector(),
                    v.cweIds().stream().sorted().toList(), v.owaspTags().stream().sorted().toList(), v.status());
            var instances = f.instances().stream().sorted(Comparator.comparing(Finding.Instance::host)
                    .thenComparing(Finding.Instance::path).thenComparing(Finding.Instance::insertionPoint)
                    .thenComparing(Finding.Instance::parameter).thenComparingLong(Finding.Instance::entryId))
                    .map(i -> new ReportModel.Instance(text(i.host(), includeSecrets), text(i.path(), includeSecrets),
                            text(i.insertionPoint(), includeSecrets), text(i.parameter(), includeSecrets), i.entryId())).toList();
            var evidence = f.evidence().stream().sorted(Comparator.comparingLong(Finding.Evidence::id))
                    .map(e -> new ReportModel.Evidence("finding/" + f.id() + "/evidence/" + e.id(),
                            Instant.ofEpochMilli(e.capturedAt()).toString(), e.timingMillis(),
                            excerpt(e.request(), includeSecrets), excerpt(e.response(), includeSecrets),
                            text(e.label(), includeSecrets).replace('\n', ' ').strip())).toList();
            items.add(new ReportModel.Item(view, text(f.remediation(), includeSecrets), instances, evidence));
        }
        return new ReportModel(text(title == null || title.isBlank() ? DEFAULT_TITLE : title, includeSecrets),
                asOf, includeSecrets, items);
    }
    /** Normalised line breaks and control characters; secrets masked unless {@code includeSecrets}. Shared by the exporters. */
    static String text(String value, boolean includeSecrets) {
        String s = value == null ? "" : value.replace("\r\n", "\n").replace('\r', '\n');
        s = s.replaceAll("[\\p{Cc}&&[^\\n\\t]]", "\uFFFD");
        if (includeSecrets) return s;
        s = JSON_CREDENTIAL.matcher(s).replaceAll("$1\"[REDACTED]\"");
        s = PRIVATE_URL.matcher(s).replaceAll("$1[REDACTED]@");
        s = QUERY.matcher(s).replaceAll("$1=[REDACTED]");
        return DiagnosticsRedactor.redact(SECRET_HEADER.matcher(s).replaceAll("$1[REDACTED]"));
    }
    private static String excerpt(byte[] wire, boolean includeSecrets) {
        if (wire == null || wire.length == 0) return "(not captured)";
        // Read a bounded prefix; HTTP fields are byte-oriented and evidence can contain binary data.
        int length = Math.min(wire.length, 64 * 1024);
        String raw = new String(wire, 0, length, StandardCharsets.ISO_8859_1);
        String normalized = raw.replace("\r\n", "\n").replace('\r', '\n');
        if (!includeSecrets) {
            int split = normalized.indexOf("\n\n");
            if (split >= 0) normalized = normalized.substring(0, split) + "\n\n[Body omitted in masked report]";
            else return "[Incomplete message omitted]";
            normalized = normalized.replaceAll("(?m)^[ \t]+[^\n]*", "[Folded header omitted]");
        }
        String safe = text(normalized, includeSecrets);
        if (safe.length() > EXCERPT_LIMIT) return safe.substring(0, EXCERPT_LIMIT) + "\n[Excerpt truncated]";
        return safe + (includeSecrets && length < wire.length ? "\n[Excerpt truncated]" : "");
    }
}
