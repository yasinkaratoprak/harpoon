package com.harpoon.core.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * A scan policy as data: what a job may send and how fast. Every job stores a snapshot of its profile in
 * {@code scan-jobs.db}, so a restored job keeps the limits it was started with.
 *
 * @param methods                 request methods that may be scanned / followed; empty = the profile sends no traffic
 * @param maxBodyBytes            targets whose request body is larger are skipped
 * @param requestsPerSecond       per-host rate (token bucket refill), shared by every job hitting the host
 * @param burst                   requests that may go back to back before the rate applies
 * @param maxConcurrentPerHost    requests to one host that may be on the wire at the same time
 * @param requestBudget           total requests one job may send; the job stops (DONE) when it is used up
 * @param oobWaitMillis           how long to wait for out-of-band interactions; 0 = no OOB checks
 * @param destructive             state-changing methods may be replayed (aggressive, opt-in)
 * @param extendedInsertionPoints also probe JSON, XML, multipart, cookie, header and path insertion points
 * @param skipPathPattern         regex; targets and links whose path matches are never requested ("" = none)
 * @param requiresConfirmation    the user must confirm before a job with this profile starts
 * @param customChecks            also run the enabled custom checks: passive ones on the stored response and, when the
 *                                profile sends traffic, the active ones marked safe on GET/HEAD requests
 */
public record ScanProfile(String id, String name, String description, List<String> methods, int maxBodyBytes,
                          double requestsPerSecond, int burst, int maxConcurrentPerHost, int requestBudget,
                          long oobWaitMillis, boolean destructive, boolean extendedInsertionPoints,
                          String skipPathPattern, boolean requiresConfirmation, boolean customChecks) {

    public static final double MAX_RPS = 50;

    public ScanProfile {
        id = id == null || id.isBlank() ? "custom" : id;
        name = name == null || name.isBlank() ? id : name;
        description = description == null ? "" : description;
        List<String> m = new ArrayList<>();
        for (String s : methods == null ? List.<String>of() : methods) {
            String u = s == null ? "" : s.strip().toUpperCase(Locale.ROOT);
            if (!u.isEmpty() && !m.contains(u)) {
                m.add(u);
            }
        }
        methods = List.copyOf(m);
        maxBodyBytes = Math.max(0, maxBodyBytes);
        requestsPerSecond = Double.isNaN(requestsPerSecond) ? 1 : Math.min(MAX_RPS, Math.max(0.1, requestsPerSecond));
        burst = Math.max(1, Math.min(100, burst));
        maxConcurrentPerHost = Math.max(1, Math.min(32, maxConcurrentPerHost));
        requestBudget = Math.max(0, requestBudget);
        oobWaitMillis = Math.max(0, Math.min(30_000, oobWaitMillis));
        skipPathPattern = skipPathPattern == null ? "" : skipPathPattern;
        if (!skipPathPattern.isEmpty()) {
            try {
                Pattern.compile(skipPathPattern);
            } catch (PatternSyntaxException e) {
                skipPathPattern = "";
            }
        }
    }

    /** A profile without custom checks, as every built-in one is. */
    public ScanProfile(String id, String name, String description, List<String> methods, int maxBodyBytes,
                       double requestsPerSecond, int burst, int maxConcurrentPerHost, int requestBudget,
                       long oobWaitMillis, boolean destructive, boolean extendedInsertionPoints,
                       String skipPathPattern, boolean requiresConfirmation) {
        this(id, name, description, methods, maxBodyBytes, requestsPerSecond, burst, maxConcurrentPerHost,
                requestBudget, oobWaitMillis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, false);
    }

    private static final List<String> SAFE_METHODS = List.of("GET", "HEAD");
    private static final int KB = 1024;

    /** No traffic: re-runs the passive and secret checks on the selected requests. */
    public static final ScanProfile PASSIVE = new ScanProfile("passive", "Passive",
            "Sends nothing; re-runs the passive and secret checks on the selected requests.",
            List.of(), 4 * KB * KB, 1, 1, 1, 0, 0, false, false, "", false);

    /** The default: what Active scan always did, minus OOB. */
    public static final ScanProfile SAFE_ACTIVE = new ScanProfile("safe-active", "Safe active",
            "GET/HEAD only, no OOB, 4 requests/s per host, one at a time.",
            SAFE_METHODS, 64 * KB, 4, 1, 1, 2000, 0, false, false, "", false);

    /** For a logged-in session: slower and never requests logout-like URLs (session rules apply as always). */
    public static final ScanProfile AUTHENTICATED = new ScanProfile("authenticated", "Authenticated",
            "GET/HEAD only, 2 requests/s per host; logout/sign-out URLs are never requested so the session survives.",
            SAFE_METHODS, 64 * KB, 2, 1, 1, 2000, 0, false, false,
            "(?i)(log|sign)[-_]?(out|off)", false);

    /** Safe active plus the out-of-band check (needs a running OOB listener, see the OOB tab). */
    public static final ScanProfile OAST = new ScanProfile("oast", "OAST",
            "Safe active plus out-of-band checks (polls up to 10 s per URL-like parameter for a callback).",
            SAFE_METHODS, 64 * KB, 4, 1, 1, 2000, 10_000, false, false, "", false);

    /** Opt-in: replays state-changing methods, more insertion points, higher rate. Must be confirmed. */
    public static final ScanProfile AGGRESSIVE = new ScanProfile("aggressive", "Aggressive",
            "Also scans POST/PUT/PATCH/OPTIONS (may change data), every insertion point, OOB, 10 requests/s, "
                    + "2 at a time per host. Only against systems you may modify.",
            List.of("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"), KB * KB, 10, 5, 2, 10_000, 10_000, true, true,
            "", true);

    public static final List<ScanProfile> BUILT_IN = List.of(PASSIVE, SAFE_ACTIVE, AUTHENTICATED, OAST, AGGRESSIVE);

    public static ScanProfile byId(String id) {
        for (ScanProfile p : BUILT_IN) {
            if (p.id().equals(id)) {
                return p;
            }
        }
        return null;
    }

    public boolean sendsTraffic() {
        return !methods.isEmpty() && requestBudget > 0;
    }

    public boolean allowsMethod(String method) {
        return method != null && methods.contains(method.toUpperCase(Locale.ROOT));
    }

    /** {@code true} when the profile's skip pattern matches {@code path}. */
    public boolean skipsPath(String path) {
        return !skipPathPattern.isEmpty() && path != null && Pattern.compile(skipPathPattern).matcher(path).find();
    }

    public ScanProfile withRate(double rps, int burst) {
        return new ScanProfile(id, name, description, methods, maxBodyBytes, rps, burst, maxConcurrentPerHost,
                requestBudget, oobWaitMillis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, customChecks);
    }

    public ScanProfile withConcurrency(int perHost) {
        return new ScanProfile(id, name, description, methods, maxBodyBytes, requestsPerSecond, burst, perHost,
                requestBudget, oobWaitMillis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, customChecks);
    }

    public ScanProfile withBudget(int requests) {
        return new ScanProfile(id, name, description, methods, maxBodyBytes, requestsPerSecond, burst,
                maxConcurrentPerHost, requests, oobWaitMillis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, customChecks);
    }

    public ScanProfile withOobWait(long millis) {
        return new ScanProfile(id, name, description, methods, maxBodyBytes, requestsPerSecond, burst,
                maxConcurrentPerHost, requestBudget, millis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, customChecks);
    }

    public ScanProfile withCustomChecks(boolean enabled) {
        return new ScanProfile(id, name, description, methods, maxBodyBytes, requestsPerSecond, burst,
                maxConcurrentPerHost, requestBudget, oobWaitMillis, destructive, extendedInsertionPoints, skipPathPattern,
                requiresConfirmation, enabled);
    }

    /** One line for tables: "GET/HEAD · 4/s · burst 1 · 1 per host · 2000 requests". */
    public String summary() {
        if (!sendsTraffic()) {
            return "no traffic" + (customChecks ? " · custom checks" : "");
        }
        String rate = requestsPerSecond == Math.rint(requestsPerSecond)
                ? Long.toString((long) requestsPerSecond) : String.format(Locale.ROOT, "%.1f", requestsPerSecond);
        return String.join("/", methods) + " · " + rate + "/s · burst " + burst + " · " + maxConcurrentPerHost
                + " per host · " + requestBudget + " requests" + (oobWaitMillis > 0 ? " · OOB" : "")
                + (destructive ? " · state-changing" : "")
                + (customChecks ? " · custom checks" : "");
    }

    @Override
    public String toString() {
        return name;
    }

    // ---- JSON snapshot (scan-jobs.db); field by field so older rows keep loading when fields are added ----

    public String toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("description", description);
        m.put("methods", methods);
        m.put("maxBodyBytes", maxBodyBytes);
        m.put("requestsPerSecond", requestsPerSecond);
        m.put("burst", burst);
        m.put("maxConcurrentPerHost", maxConcurrentPerHost);
        m.put("requestBudget", requestBudget);
        m.put("oobWaitMillis", oobWaitMillis);
        m.put("destructive", destructive);
        m.put("extendedInsertionPoints", extendedInsertionPoints);
        m.put("skipPathPattern", skipPathPattern);
        m.put("requiresConfirmation", requiresConfirmation);
        m.put("customChecks", customChecks);
        return Json.write(m);
    }

    /** Parses a snapshot; missing fields fall back to {@link #SAFE_ACTIVE}'s values, garbage to SAFE_ACTIVE. */
    public static ScanProfile fromJson(String json) {
        JsonNode n;
        try {
            n = Json.parse(json);
        } catch (RuntimeException e) {
            return SAFE_ACTIVE;
        }
        ScanProfile d = SAFE_ACTIVE;
        List<String> methods = new ArrayList<>();
        if (n.path("methods").isArray()) {
            n.path("methods").forEach(x -> methods.add(x.asText()));
        } else {
            methods.addAll(d.methods());
        }
        return new ScanProfile(n.path("id").asText(d.id()), n.path("name").asText(d.name()),
                n.path("description").asText(""), methods, n.path("maxBodyBytes").asInt(d.maxBodyBytes()),
                n.path("requestsPerSecond").asDouble(d.requestsPerSecond()), n.path("burst").asInt(d.burst()),
                n.path("maxConcurrentPerHost").asInt(d.maxConcurrentPerHost()),
                n.path("requestBudget").asInt(d.requestBudget()), n.path("oobWaitMillis").asLong(0),
                n.path("destructive").asBoolean(false), n.path("extendedInsertionPoints").asBoolean(false),
                n.path("skipPathPattern").asText(""), n.path("requiresConfirmation").asBoolean(false),
                n.path("customChecks").asBoolean(false));
    }
}
