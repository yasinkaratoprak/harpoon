package com.harpoon.core.classify;

/** Explicit user annotations. The finding's severity is independent of the numeric CVSS score. */
public record FindingClassification(Cvss cvss, ClassificationCatalog.Category cwe, ClassificationCatalog.Category owasp) {
    public static final FindingClassification EMPTY = new FindingClassification(null,null,null);
    public FindingClassification {
        if (cwe != null) cwe = ClassificationCatalog.require(true,cwe.edition(),cwe.id());
        if (owasp != null) owasp = ClassificationCatalog.require(false,owasp.edition(),owasp.id());
    }
}
