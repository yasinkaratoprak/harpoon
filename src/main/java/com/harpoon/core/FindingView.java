package com.harpoon.core;

import java.util.ArrayList;
import java.util.List;

/**
 * The small, read-only shape reporting and export features work with. Adapters exist for the workbench
 * {@link Finding} and for a plain scanner {@link Issue}, so a consumer never has to care which one it got.
 *
 * @param evidenceRefs references to evidence ("finding/{id}/evidence/{evidenceId}"); empty for a bare Issue
 */
public record FindingView(long id, String ruleId, String title, Severity severity, String confidence,
                          String description, String host, String path, List<String> evidenceRefs,
                          String cvssVector, List<String> cweIds, List<String> owaspTags, String status) {

    public static FindingView of(Finding f) {
        List<String> refs = new ArrayList<>();
        for (Finding.Evidence e : f.evidence()) {
            refs.add("finding/" + f.id() + "/evidence/" + e.id());
        }
        return new FindingView(f.id(), f.ruleId(), f.title(), f.severity(), f.confidence().name(), f.description(),
                f.host(), f.path(), List.copyOf(refs), f.cvssVector(), f.cweIds(), f.owaspTags(), f.status().name());
    }

    public static FindingView of(Issue i) {
        var c = i.classification();
        return new FindingView(0, FindingStore.ruleIdFor(i), i.title(), i.severity(), Finding.Confidence.FIRM.name(),
                i.detail(), i.host(), i.path(), List.of(), c.cvss() == null ? null : c.cvss().vector(),
                c.cwe() == null ? List.of() : List.of(c.cwe().id()),
                c.owasp() == null ? List.of() : List.of(c.owasp().id()), Finding.Status.OPEN.name());
    }
}
