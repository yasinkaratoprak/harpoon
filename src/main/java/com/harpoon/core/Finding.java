package com.harpoon.core;

import com.harpoon.core.classify.FindingClassification;

import java.util.List;

/**
 * A durable finding in the workbench: what was found (rule, title, severity, confidence, description,
 * remediation), where (instances), the proof (immutable evidence snapshots), the tester's lifecycle status, notes
 * and attached files. Scanners keep publishing {@link Issue}; {@link FindingStore#ingest} turns them into findings.
 *
 * <p>{@link #classification()} carries the optional CVSS / CWE / OWASP annotations; {@link #cvssVector()},
 * {@link #cweIds()} and {@link #owaspTags()} are the plain extension points for other features (reports, SARIF).
 */
public record Finding(long id, String dedupeKey, String ruleId, String title, Severity severity, Confidence confidence,
                      Status status, String description, String remediation, List<Instance> instances,
                      List<Evidence> evidence, List<Note> notes, List<Attachment> attachments,
                      FindingClassification classification, long createdAt, long updatedAt) {

    public enum Status { OPEN, CONFIRMED, FALSE_POSITIVE, FIXED, ACCEPTED }

    public enum Confidence { TENTATIVE, FIRM, CERTAIN }

    /** One place the problem shows up. {@code entryId} is the History id, 0 when unknown. */
    public record Instance(String host, String path, String insertionPoint, String parameter, long entryId) {
        public Instance {
            host = host == null ? "" : host;
            path = path == null ? "" : path;
            insertionPoint = insertionPoint == null ? "" : insertionPoint;
            parameter = parameter == null ? "" : parameter;
        }
    }

    /** A highlighted byte range [start, end) in the request or the response of an evidence snapshot. */
    public record Range(boolean inResponse, int start, int end) {
        public Range {
            if (start < 0 || end < start) {
                throw new IllegalArgumentException("bad range " + start + ".." + end);
            }
        }
    }

    /**
     * Immutable proof: the exact request/response bytes as captured. Arrays are copied in and out, so nothing that
     * holds a reference can change the stored proof.
     *
     * @param oobEvents a short summary of the out-of-band interactions this request triggered (empty when none)
     * @param label     the snapshot's role in an active check ("baseline", "control", "mutation"); empty for
     *                  manual and passive evidence, and for snapshots stored before roles were recorded
     */
    public record Evidence(long id, byte[] request, byte[] response, List<Range> highlights, long timingMillis,
                           String oobEvents, long capturedAt, String label) {
        public Evidence {
            request = request == null ? new byte[0] : request.clone();
            response = response == null ? null : response.clone();
            highlights = highlights == null ? List.of() : List.copyOf(highlights);
            oobEvents = oobEvents == null ? "" : oobEvents;
            label = label == null ? "" : label;
        }

        /** A snapshot without a role (manual or passive evidence). */
        public Evidence(long id, byte[] request, byte[] response, List<Range> highlights, long timingMillis,
                        String oobEvents, long capturedAt) {
            this(id, request, response, highlights, timingMillis, oobEvents, capturedAt, "");
        }

        @Override
        public byte[] request() {
            return request.clone();
        }

        @Override
        public byte[] response() {
            return response == null ? null : response.clone();
        }
    }

    public record Note(long at, String text) {
    }

    /** A file kept under the project's {@code evidence/} folder; {@code storedPath} is relative to the project. */
    public record Attachment(String fileName, String storedPath, long size, long addedAt) {
    }

    public Finding {
        title = title == null ? "" : title;
        description = description == null ? "" : description;
        remediation = remediation == null ? "" : remediation;
        instances = List.copyOf(instances);
        evidence = List.copyOf(evidence);
        notes = List.copyOf(notes);
        attachments = List.copyOf(attachments);
        if (classification == null) {
            classification = FindingClassification.EMPTY;
        }
        if (confidence == null) {
            confidence = Confidence.FIRM;
        }
        if (status == null) {
            status = Status.OPEN;
        }
    }

    /** First affected host (for tables and exports). */
    public String host() {
        return instances.isEmpty() ? "" : instances.get(0).host();
    }

    public String path() {
        return instances.isEmpty() ? "" : instances.get(0).path();
    }

    public String cvssVector() {
        return classification.cvss() == null ? null : classification.cvss().vector();
    }

    public List<String> cweIds() {
        return classification.cwe() == null ? List.of() : List.of(classification.cwe().id());
    }

    public List<String> owaspTags() {
        return classification.owasp() == null ? List.of() : List.of(classification.owasp().id());
    }

    Finding with(Status s, String desc, String remed, List<Instance> inst, List<Evidence> ev, List<Note> n,
                 List<Attachment> att, FindingClassification c, long now) {
        return new Finding(id, dedupeKey, ruleId, title, severity, confidence, s, desc, remed, inst, ev, n, att, c,
                createdAt, now);
    }
}
