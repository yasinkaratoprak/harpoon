package com.harpoon.report;

import com.harpoon.core.FindingView;
import java.time.LocalDate;
import java.util.List;

/** Immutable, shared input to both renderers; no clock, filesystem or network dependencies. */
public record ReportModel(String title, LocalDate asOf, boolean includesSensitiveEvidence, List<Item> findings) {
    public ReportModel { findings = List.copyOf(findings); }
    public record Item(FindingView finding, String remediation, List<Instance> instances, List<Evidence> evidence) {
        public Item { instances = List.copyOf(instances); evidence = List.copyOf(evidence); }
    }
    public record Instance(String host, String path, String insertionPoint, String parameter, long entryId) { }
    /** {@code role} is the snapshot's role in an active check (baseline / control / mutation), empty when it has none. */
    public record Evidence(String reference, String capturedAt, long timingMillis, String request, String response,
                           String role) { }
}
