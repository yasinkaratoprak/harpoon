package com.harpoon.core.scan;

import com.harpoon.core.Entry;

/**
 * Immutable snapshot of one scan job, as the Scans tab shows it and {@code scan-jobs.db} stores it. The
 * {@link ScanScheduler} owns the live state and hands out a fresh snapshot with every progress event.
 *
 * @param targetsTotal requests to scan (active scan) or the page cap (crawl)
 * @param targetsDone  scanned requests (active scan) or visited pages (crawl)
 * @param requests     requests sent so far, counted against {@link ScanProfile#requestBudget()}
 * @param skipped      targets that were not scanned (method, body size, skip pattern)
 * @param message      why the job stopped or failed; empty while it runs
 * @param crawl        the seed of a {@link Kind#CRAWL} job, {@code null} for an active scan
 */
public record ScanJob(long id, Kind kind, String name, ScanProfile profile, State state,
                      int targetsTotal, int targetsDone, long requests, int issues, int errors, int skipped,
                      long createdMillis, long startedMillis, long finishedMillis, String message, Crawl crawl) {

    public enum Kind { ACTIVE_SCAN, CRAWL }

    public enum State {
        QUEUED, RUNNING, PAUSED, DONE, CANCELLED, FAILED;

        public boolean terminal() {
            return this == DONE || this == CANCELLED || this == FAILED;
        }
    }

    /** Where a crawl starts and how far it may go (same caps as {@link com.harpoon.core.CrawlerEngine.Options}). */
    public record Crawl(String host, int port, boolean tls, String path, int maxPages, int maxDepth) {
    }

    /**
     * One request of an active scan job. The request (and, for the Passive profile or custom checks, the response) is kept with the
     * job so it can be resumed after a restart even when History was cleared; findings and their evidence live in
     * the findings workbench, not here.
     */
    public record Target(int index, long historyId, boolean tls, String host, int port, String method, String path,
                         byte[] request, byte[] response, boolean done) {
        public Target {
            request = request == null ? new byte[0] : request.clone();
            response = response == null ? null : response.clone();
        }

        public static Target of(int index, Entry e, boolean keepResponse) {
            return new Target(index, e.id(), e.tls(), e.host(), e.port(), e.method(), e.path(), e.request(),
                    keepResponse ? e.response() : null, false);
        }

        public Entry toEntry() {
            return new Entry(historyId, System.currentTimeMillis(), tls, host, port, method, path, 0, request,
                    response, 0);
        }

        public Target asDone() {
            return new Target(index, historyId, tls, host, port, method, path, request, response, true);
        }
    }

    public ScanJob {
        name = name == null ? "" : name;
        message = message == null ? "" : message;
        profile = profile == null ? ScanProfile.SAFE_ACTIVE : profile;
    }

    ScanJob with(State s, String msg) {
        return new ScanJob(id, kind, name, profile, s, targetsTotal, targetsDone, requests, issues, errors, skipped,
                createdMillis, startedMillis, finishedMillis, msg, crawl);
    }
}
