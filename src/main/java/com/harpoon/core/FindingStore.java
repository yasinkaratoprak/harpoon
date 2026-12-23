package com.harpoon.core;

import com.harpoon.core.classify.ClassificationCatalog;
import com.harpoon.core.classify.Cvss;
import com.harpoon.core.classify.FindingClassification;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The findings workbench store ({@code findings.db} in the project folder, attachments under {@code evidence/}).
 * The model is held in memory, so the UI reads it without waiting, and every change is written through on a
 * background thread. The schema is versioned with {@code PRAGMA user_version} and migrated forward on open.
 *
 * <p><b>Dedupe.</b> A finding's identity is {@code ruleId + normalised URL + insertion point + parameter + proof
 * fingerprint}. Ingesting something with the same identity adds the new place (instance) and its evidence to the
 * existing finding instead of creating a second one, and ingesting the very same exchange again changes nothing;
 * that is what keeps the passive re-scan at startup from duplicating findings. Ingests that arrive before the
 * background load has finished are queued and replayed after it, so they are deduplicated against the stored ones.
 */
public final class FindingStore {

    public static final String DB_FILE = "findings.db";
    public static final String EVIDENCE_DIR = "evidence";
    static final int SCHEMA_VERSION = 4;
    /**
     * A finding keeps at most this many evidence snapshots from scanners. The same passive issue is seen again on
     * every visit of a URL; without a limit each visit would store another full request/response copy. Further
     * sightings still count as places (instances) but bring no new snapshot. Evidence the user adds by hand
     * ("Create finding") is not limited.
     */
    public static final int MAX_SCANNER_EVIDENCE = 10;
    /** A finding lists at most this many places; later sightings of an already full finding change nothing. */
    public static final int MAX_INSTANCES = 500;

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(FindingStore.class);

    /** Result of an ingest: the finding it landed in and whether that finding is new. */
    public record Ingested(Finding finding, boolean created) {
    }

    private final Map<Long, Finding> byId = new LinkedHashMap<>();
    private final Map<String, Long> byKey = new LinkedHashMap<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final List<Runnable> pending = new ArrayList<>();
    private final Path projectDir;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-findings");
        t.setDaemon(true);
        return t;
    });
    private long nextId = 1;
    private long nextEvidenceId = 1;
    private boolean loaded;
    /** Ids changed since the last write; the worker writes them in one transaction (bursts are coalesced). */
    private final java.util.LinkedHashSet<Long> dirty = new java.util.LinkedHashSet<>();
    private boolean drainQueued;
    /** {@link #clear} was called and the stored findings are not deleted yet; the next write does it first. */
    private boolean clearPending;
    /** Why nothing is being saved (the stored database could not be read), or null when persistence works. */
    private volatile String storageProblem;

    private FindingStore(Path projectDir) {
        this.projectDir = projectDir;
        this.loaded = projectDir == null;
    }

    public static FindingStore inMemory() {
        return new FindingStore(null);
    }

    public static FindingStore openInBackground(Path projectDir) {
        FindingStore s = new FindingStore(projectDir);
        s.worker.submit(s::loadNow);
        return s;
    }

    /** Synchronous open (tests, tools). */
    public static FindingStore open(Path projectDir) {
        FindingStore s = new FindingStore(projectDir);
        s.loadNow();
        return s;
    }

    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    public synchronized boolean isLoaded() {
        return loaded;
    }

    /**
     * {@code null} normally. Otherwise the reason findings are not being saved in this session (the existing
     * database could not be read and was left untouched), for the UI to show.
     */
    public String storageProblem() {
        return storageProblem;
    }

    public synchronized List<Finding> all() {
        return List.copyOf(byId.values());
    }

    public synchronized Finding get(long id) {
        return byId.get(id);
    }

    // ---- identity ----

    /** Scanner issues have no rule id; their title is the rule ("Missing HSTS header" -> "missing-hsts-header"). */
    public static String ruleIdFor(Issue issue) {
        String slug = issue.title().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
        return slug.isEmpty() ? "issue" : slug;
    }

    /** Lower-case host, path without query values; query parameter names are kept, sorted. */
    public static String normalizeUrl(String host, String path) {
        String p = path == null ? "" : path;
        int hash = p.indexOf('#');
        if (hash >= 0) {
            p = p.substring(0, hash);
        }
        String query = "";
        int q = p.indexOf('?');
        if (q >= 0) {
            TreeSet<String> names = new TreeSet<>();
            for (String part : p.substring(q + 1).split("&")) {
                if (!part.isEmpty()) {
                    int eq = part.indexOf('=');
                    names.add(eq < 0 ? part : part.substring(0, eq));
                }
            }
            query = names.isEmpty() ? "" : "?" + String.join("&", names);
            p = p.substring(0, q);
        }
        if (p.isEmpty()) {
            p = "/";
        }
        return (host == null ? "" : host.toLowerCase(Locale.ROOT)) + p + query;
    }

    /** Short SHA-256 of the proof text with whitespace runs collapsed. */
    public static String fingerprint(String proof) {
        String norm = proof == null ? "" : proof.strip().replaceAll("\\s+", " ");
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(norm.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String dedupeKey(String ruleId, String host, String path, String insertionPoint, String parameter,
                                   String fingerprint) {
        return ruleId + "|" + normalizeUrl(host, path) + "|" + (insertionPoint == null ? "" : insertionPoint) + "|"
                + (parameter == null ? "" : parameter) + "|" + fingerprint;
    }

    // ---- ingest and create ----

    /**
     * Adds a scanner issue, with the exchange that showed it as evidence when there is one ({@code null} is fine).
     * Returns {@code null} only while the background load is still running; the ingest is then queued.
     */
    public Ingested ingest(Issue issue, Entry exchange) {
        synchronized (this) {
            if (!loaded) {
                pending.add(() -> ingest(issue, exchange));
                return null;
            }
        }
        String ruleId = ruleIdFor(issue);
        String key = dedupeKey(ruleId, issue.host(), issue.path(), "", "", fingerprint(issue.detail()));
        Finding.Instance instance = new Finding.Instance(issue.host(), issue.path(), "", "", exchange == null ? 0 : exchange.id());
        return merge(key, ruleId, issue.title(), issue.severity(), Finding.Confidence.FIRM, issue.detail(),
                instance, exchange, issue.evidence(), issue.classification(), false);
    }

    /** "Create finding from this exchange" (History, Requester): a manual finding with the exchange as evidence. */
    public Finding createFromExchange(Entry exchange, String title, Severity severity, String description) {
        awaitLoaded();      // the stored findings decide the id, and whether this one exists already
        String t = title == null || title.isBlank() ? exchange.method() + " " + exchange.path() : title.strip();
        String proof = t + "\n" + new String(exchange.request() == null ? new byte[0] : exchange.request(), StandardCharsets.ISO_8859_1);
        String key = dedupeKey("manual", exchange.host(), exchange.path(), "", "", fingerprint(proof));
        Finding.Instance instance = new Finding.Instance(exchange.host(), exchange.path(), "", "", exchange.id());
        Ingested r = merge(key, "manual", t, severity == null ? Severity.MEDIUM : severity, Finding.Confidence.TENTATIVE,
                description, instance, exchange, List.of(), FindingClassification.EMPTY, true);
        return r.finding();
    }

    private synchronized void awaitLoaded() {
        boolean interrupted = false;
        while (!loaded) {
            try {
                wait();
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private Ingested merge(String key, String ruleId, String title, Severity severity, Finding.Confidence confidence,
                           String description, Finding.Instance instance, Entry exchange,
                           List<Issue.Evidence> issueEvidence, FindingClassification classification, boolean manual) {
        long now = System.currentTimeMillis();
        Finding result;
        boolean created;
        synchronized (this) {
            Long existingId = byKey.get(key);
            if (existingId == null) {
                result = new Finding(nextId++, key, ruleId, title, severity, confidence, Finding.Status.OPEN,
                        description, "", List.of(instance), buildEvidence(issueEvidence, exchange), List.of(), List.of(),
                        classification, now, now);
                created = true;
            } else {
                Finding f = byId.get(existingId);
                boolean knownPlace = f.instances().contains(instance);
                if (knownPlace && (!manual || exchange == null || hasEvidence(f, exchange))) {
                    return new Ingested(f, false);          // the very same proof again: nothing to add
                }
                if (!knownPlace && !manual && f.instances().size() >= MAX_INSTANCES) {
                    return new Ingested(f, false);          // full: one more sighting adds nothing worth keeping
                }
                List<Finding.Instance> inst = new ArrayList<>(f.instances());
                if (!knownPlace) {
                    inst.add(instance);
                }
                List<Finding.Evidence> ev = new ArrayList<>(f.evidence());
                // A manual finding always keeps the exchange the user picked (the same request may have been sent
                // again with another response); scanner sightings stop adding snapshots at the limit.
                if (manual || ev.size() < MAX_SCANNER_EVIDENCE) {
                    ev.addAll(buildEvidence(issueEvidence, exchange));
                }
                result = f.with(f.status(), f.description(), f.remediation(), inst, ev, f.notes(), f.attachments(),
                        f.classification(), now);
                created = false;
            }
            put(result);
        }
        changed(result);
        return new Ingested(result, created);
    }

    /**
     * The evidence a finding carries. An active-scan {@link Issue} brings its own baseline / mutation / control
     * snapshots ({@link Issue#evidence()}); a passive issue or a manual finding has none, so the exchange that
     * showed it is used instead. Called under {@code this}' lock because it allocates evidence ids.
     */
    private List<Finding.Evidence> buildEvidence(List<Issue.Evidence> issueEvidence, Entry exchange) {
        if (issueEvidence != null && !issueEvidence.isEmpty()) {
            List<Finding.Evidence> out = new ArrayList<>(issueEvidence.size());
            for (Issue.Evidence e : issueEvidence) {
                out.add(evidence(e));
            }
            return out;
        }
        return exchange == null ? List.of() : List.of(evidence(exchange));
    }

    private static boolean hasEvidence(Finding f, Entry exchange) {
        byte[] req = exchange.request() == null ? new byte[0] : exchange.request();
        for (Finding.Evidence e : f.evidence()) {
            if (java.util.Arrays.equals(e.request(), req) && java.util.Arrays.equals(e.response(), exchange.response())) {
                return true;
            }
        }
        return false;
    }

    private Finding.Evidence evidence(Entry e) {
        return new Finding.Evidence(nextEvidenceId++, e.request(), e.response(), List.of(), e.durationMillis(), "",
                e.timeMillis() > 0 ? e.timeMillis() : System.currentTimeMillis());
    }

    /** An active-check snapshot keeps its role (baseline / control / mutation) and the OOB events it triggered. */
    private Finding.Evidence evidence(Issue.Evidence e) {
        return new Finding.Evidence(nextEvidenceId++, e.request(), e.response(), List.of(), e.timingMillis(),
                e.oobEvents(), System.currentTimeMillis(), e.label());
    }

    private void put(Finding f) {
        byId.put(f.id(), f);
        byKey.put(f.dedupeKey(), f.id());
    }

    // ---- lifecycle and annotations ----

    public Finding setStatus(long id, Finding.Status status) {
        return update(id, f -> f.with(status, f.description(), f.remediation(), f.instances(), f.evidence(),
                f.notes(), f.attachments(), f.classification(), System.currentTimeMillis()));
    }

    /** Bulk status change; unknown ids are ignored. */
    public void setStatus(Collection<Long> ids, Finding.Status status) {
        for (long id : ids) {
            setStatus(id, status);
        }
    }

    public Finding addNote(long id, String text) {
        if (text == null || text.isBlank()) {
            return get(id);
        }
        return update(id, f -> {
            List<Finding.Note> n = new ArrayList<>(f.notes());
            n.add(new Finding.Note(System.currentTimeMillis(), text.strip()));
            return f.with(f.status(), f.description(), f.remediation(), f.instances(), f.evidence(), n,
                    f.attachments(), f.classification(), System.currentTimeMillis());
        });
    }

    public Finding setText(long id, String description, String remediation) {
        return update(id, f -> f.with(f.status(), description, remediation, f.instances(), f.evidence(), f.notes(),
                f.attachments(), f.classification(), System.currentTimeMillis()));
    }

    public Finding setClassification(long id, FindingClassification c) {
        return update(id, f -> f.with(f.status(), f.description(), f.remediation(), f.instances(), f.evidence(),
                f.notes(), f.attachments(), c, System.currentTimeMillis()));
    }

    /**
     * Copies {@code source} into {@code evidence/<findingId>/} and records it. Does file I/O: call it off the FX
     * thread. In-memory stores keep only the record.
     */
    public Finding attach(long id, Path source) throws IOException {
        if (get(id) == null) {
            throw new IllegalArgumentException("No finding " + id);
        }
        String name = source.getFileName().toString().replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("\\.{2,}", ".");
        if (name.isEmpty() || name.startsWith(".")) {
            name = "file" + name;
        }
        String stored = EVIDENCE_DIR + "/" + id + "/" + System.currentTimeMillis() + "-" + name;
        long size = Files.size(source);
        if (projectDir != null) {
            Path target = projectDir.resolve(stored).normalize();
            if (!target.startsWith(projectDir.resolve(EVIDENCE_DIR).normalize())) {
                throw new IOException("refusing to write outside the evidence folder");
            }
            Files.createDirectories(target.getParent());
            Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
        String fileName = name;
        return update(id, f -> {
            List<Finding.Attachment> a = new ArrayList<>(f.attachments());
            a.add(new Finding.Attachment(fileName, stored, size, System.currentTimeMillis()));
            return f.with(f.status(), f.description(), f.remediation(), f.instances(), f.evidence(), f.notes(), a,
                    f.classification(), System.currentTimeMillis());
        });
    }

    /** Deletes every finding (attachment files stay on disk). */
    public void clear() {
        synchronized (this) {
            byId.clear();
            byKey.clear();
            pending.clear();
            dirty.clear();
            // Done by the next write, in the same transaction: a finding added from now on is written after it.
            clearPending = projectDir != null && storageProblem == null;
        }
        hooks.forEach(Runnable::run);
        queueDrain();
    }

    private Finding update(long id, java.util.function.UnaryOperator<Finding> change) {
        Finding updated;
        synchronized (this) {
            Finding f = byId.get(id);
            if (f == null) {
                return null;
            }
            updated = change.apply(f);
            put(updated);
        }
        changed(updated);
        return updated;
    }

    // ---- persistence ----

    private void changed(Finding f) {
        hooks.forEach(Runnable::run);
        if (projectDir == null || storageProblem != null) {
            return;
        }
        synchronized (this) {
            dirty.add(f.id());
        }
        queueDrain();
    }

    private void queueDrain() {
        synchronized (this) {
            if (drainQueued || projectDir == null || storageProblem != null) {
                return;             // a queued write picks the latest change up too
            }
            drainQueued = true;
        }
        worker.submit(this::drain);
    }

    /** Writes every finding changed since the last drain, in one transaction on one connection. */
    private void drain() {
        List<Long> ids;
        boolean clear;
        synchronized (this) {
            ids = new ArrayList<>(dirty);
            dirty.clear();
            drainQueued = false;
            clear = clearPending;
            clearPending = false;
        }
        if (ids.isEmpty() && !clear || projectDir == null || storageProblem != null) {
            return;
        }
        try (Connection db = connect()) {
            db.setAutoCommit(false);
            if (clear) {
                try (Statement s = db.createStatement()) {
                    for (String t : List.of("highlights", "evidence", "instances", "notes", "attachments", "findings")) {
                        s.execute("DELETE FROM " + t);
                    }
                }
            }
            for (long id : ids) {
                write(db, id, get(id));
            }
            db.commit();
        } catch (SQLException | IOException e) {
            // The in-memory model stays authoritative; these findings are written again with the next change.
            LOGGER.warn("Could not save {} finding(s) to {}: {}", ids.size(), projectDir.resolve(DB_FILE), e.toString());
            synchronized (this) {
                dirty.addAll(ids);
                clearPending |= clear;
            }
        }
    }

    /** Waits until queued writes are on disk; findings an earlier write failed on are tried again. */
    public void flush() {
        try {
            worker.submit(this::drain).get(15, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort
        }
    }

    private Connection connect() throws SQLException, IOException {
        Files.createDirectories(projectDir);
        Connection db = DriverManager.getConnection("jdbc:sqlite:" + projectDir.resolve(DB_FILE));
        try {
            try (Statement s = db.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA synchronous=NORMAL");
            }
            migrate(db);
        } catch (SQLException | RuntimeException e) {
            SqlConnections.closeAfterFailure(db, e);
            throw e;
        }
        return db;
    }

    /** Version 1: findings and their children, without the classification columns. */
    static void createV1(Connection db) throws SQLException {
        try (Statement s = db.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, dedupe_key TEXT NOT NULL UNIQUE,"
                    + " rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,"
                    + " status TEXT NOT NULL, description TEXT NOT NULL, remediation TEXT NOT NULL,"
                    + " created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS instances(finding_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                    + " host TEXT NOT NULL, path TEXT NOT NULL, insertion_point TEXT NOT NULL, parameter TEXT NOT NULL,"
                    + " entry_id INTEGER NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL,"
                    + " position INTEGER NOT NULL, request BLOB NOT NULL, response BLOB, timing INTEGER NOT NULL,"
                    + " oob TEXT NOT NULL, captured_at INTEGER NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS highlights(evidence_id INTEGER NOT NULL, in_response INTEGER NOT NULL,"
                    + " start INTEGER NOT NULL, finish INTEGER NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS notes(finding_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                    + " at INTEGER NOT NULL, text TEXT NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS attachments(finding_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                    + " file_name TEXT NOT NULL, stored_path TEXT NOT NULL, size INTEGER NOT NULL, added_at INTEGER NOT NULL)");
        }
    }

    /** Brings any older schema up to {@link #SCHEMA_VERSION}, in one transaction; each step runs once. */
    static void migrate(Connection db) throws SQLException {
        try (Statement s = db.createStatement()) {
            if (userVersion(s) >= SCHEMA_VERSION) {
                return;
            }
            // The write lock first, then the version again: another connection may be upgrading the same file.
            s.execute("BEGIN IMMEDIATE");
            int version = userVersion(s);
            if (version < 1) {
                createV1(db);
            }
            if (version < 2) {
                // v2: classification extension points (CVSS vector, CWE, OWASP)
                for (String col : List.of("cvss_vector", "cwe_id", "cwe_edition", "owasp_id", "owasp_edition")) {
                    s.execute("ALTER TABLE findings ADD COLUMN " + col + " TEXT");
                }
            }
            if (version < 3) {
                // v3: the role of an evidence snapshot; snapshots stored before it have none
                s.execute("ALTER TABLE evidence ADD COLUMN label TEXT NOT NULL DEFAULT ''");
            }
            if (version < 4) {
                // v4: every write of a finding looks its rows up by finding (highlights: by snapshot)
                for (String table : List.of("instances", "evidence", "notes", "attachments")) {
                    s.execute("CREATE INDEX IF NOT EXISTS " + table + "_finding ON " + table + "(finding_id)");
                }
                s.execute("CREATE INDEX IF NOT EXISTS highlights_evidence ON highlights(evidence_id)");
            }
            s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
            s.execute("COMMIT");
        }
    }

    private static int userVersion(Statement s) throws SQLException {
        try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    /**
     * Brings the stored rows of one finding in line with {@code f} ({@code null}: the finding is gone). Evidence
     * is immutable, so stored snapshots are never rewritten: only snapshots that are not on disk yet are inserted.
     * The small child tables (places, notes, attachment records) are replaced.
     */
    private static void write(Connection db, long id, Finding f) throws SQLException {
        if (f == null) {
            try (PreparedStatement del = db.prepareStatement(
                    "DELETE FROM highlights WHERE evidence_id IN (SELECT id FROM evidence WHERE finding_id=?)")) {
                del.setLong(1, id);
                del.executeUpdate();
            }
        }
        for (String t : f == null ? List.of("evidence", "instances", "notes", "attachments", "findings")
                : List.of("instances", "notes", "attachments", "findings")) {
            try (PreparedStatement del = db.prepareStatement("DELETE FROM " + t + " WHERE "
                    + (t.equals("findings") ? "id" : "finding_id") + "=?")) {
                del.setLong(1, id);
                del.executeUpdate();
            }
        }
        if (f == null) {
            return;
        }
        java.util.Set<Long> stored = new java.util.HashSet<>();
        try (PreparedStatement q = db.prepareStatement("SELECT id FROM evidence WHERE finding_id=?")) {
            q.setLong(1, id);
            try (ResultSet rs = q.executeQuery()) {
                while (rs.next()) {
                    stored.add(rs.getLong(1));
                }
            }
        }
        insert(db, f, stored);
    }

    private static void insert(Connection db, Finding f, java.util.Set<Long> storedEvidence) throws SQLException {
        try (PreparedStatement p = db.prepareStatement("INSERT INTO findings(id, dedupe_key, rule_id, title, severity,"
                + " confidence, status, description, remediation, created_at, updated_at, cvss_vector, cwe_id,"
                + " cwe_edition, owasp_id, owasp_edition) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
            var c = f.classification();
            p.setLong(1, f.id());
            p.setString(2, f.dedupeKey());
            p.setString(3, f.ruleId());
            p.setString(4, f.title());
            p.setString(5, f.severity().name());
            p.setString(6, f.confidence().name());
            p.setString(7, f.status().name());
            p.setString(8, f.description());
            p.setString(9, f.remediation());
            p.setLong(10, f.createdAt());
            p.setLong(11, f.updatedAt());
            p.setString(12, c.cvss() == null ? null : c.cvss().vector());
            p.setString(13, c.cwe() == null ? null : c.cwe().id());
            p.setString(14, c.cwe() == null ? null : c.cwe().edition());
            p.setString(15, c.owasp() == null ? null : c.owasp().id());
            p.setString(16, c.owasp() == null ? null : c.owasp().edition());
            p.executeUpdate();
        }
        try (PreparedStatement p = db.prepareStatement("INSERT INTO instances VALUES(?,?,?,?,?,?,?)")) {
            int i = 0;
            for (Finding.Instance in : f.instances()) {
                p.setLong(1, f.id());
                p.setInt(2, i++);
                p.setString(3, in.host());
                p.setString(4, in.path());
                p.setString(5, in.insertionPoint());
                p.setString(6, in.parameter());
                p.setLong(7, in.entryId());
                p.executeUpdate();
            }
        }
        try (PreparedStatement p = db.prepareStatement("INSERT INTO evidence(id, finding_id, position, request,"
                + " response, timing, oob, captured_at, label) VALUES(?,?,?,?,?,?,?,?,?)");
             PreparedStatement h = db.prepareStatement("INSERT INTO highlights VALUES(?,?,?,?)")) {
            int i = 0;
            for (Finding.Evidence e : f.evidence()) {
                int position = i++;
                if (storedEvidence.contains(e.id())) {
                    continue;       // already on disk and immutable (snapshots are only ever appended)
                }
                p.setLong(1, e.id());
                p.setLong(2, f.id());
                p.setInt(3, position);
                p.setBytes(4, e.request());
                p.setBytes(5, e.response());
                p.setLong(6, e.timingMillis());
                p.setString(7, e.oobEvents());
                p.setLong(8, e.capturedAt());
                p.setString(9, e.label());
                p.executeUpdate();
                for (Finding.Range r : e.highlights()) {
                    h.setLong(1, e.id());
                    h.setInt(2, r.inResponse() ? 1 : 0);
                    h.setInt(3, r.start());
                    h.setInt(4, r.end());
                    h.executeUpdate();
                }
            }
        }
        try (PreparedStatement p = db.prepareStatement("INSERT INTO notes VALUES(?,?,?,?)")) {
            int i = 0;
            for (Finding.Note n : f.notes()) {
                p.setLong(1, f.id());
                p.setInt(2, i++);
                p.setLong(3, n.at());
                p.setString(4, n.text());
                p.executeUpdate();
            }
        }
        try (PreparedStatement p = db.prepareStatement("INSERT INTO attachments VALUES(?,?,?,?,?,?)")) {
            int i = 0;
            for (Finding.Attachment a : f.attachments()) {
                p.setLong(1, f.id());
                p.setInt(2, i++);
                p.setString(3, a.fileName());
                p.setString(4, a.storedPath());
                p.setLong(5, a.size());
                p.setLong(6, a.addedAt());
                p.executeUpdate();
            }
        }
    }

    private void loadNow() {
        List<Finding> found = new ArrayList<>();
        if (projectDir != null && Files.isRegularFile(projectDir.resolve(DB_FILE))) {
            try (Connection db = connect()) {
                found = read(db);
            } catch (SQLException | IOException | RuntimeException e) {
                found = new ArrayList<>();   // unreadable: start empty rather than failing the project open
                unreadable(e);
            }
        }
        List<Runnable> replay;
        synchronized (this) {
            for (Finding f : found) {
                if (!clearPending) {
                    put(f);
                }
                nextId = Math.max(nextId, f.id() + 1);
                for (Finding.Evidence e : f.evidence()) {
                    nextEvidenceId = Math.max(nextEvidenceId, e.id() + 1);
                }
            }
            loaded = true;
            notifyAll();
            replay = new ArrayList<>(pending);
            pending.clear();
        }
        replay.forEach(Runnable::run);
        hooks.forEach(Runnable::run);
    }

    /**
     * The stored database could not be read. A file that is not a (sound) SQLite database is moved aside, so a
     * fresh one can be created and new findings are saved again. Any other failure (locked, I/O) leaves the file
     * alone and switches saving off for this session, so the findings stored in it are not overwritten.
     */
    private void unreadable(Exception e) {
        Path file = projectDir.resolve(DB_FILE);
        if (SqlConnections.moveAsideIfCorrupt(file, e, LOGGER)) {
            return;
        }
        storageProblem = "The findings database could not be read (" + e.getMessage() + "). It was left untouched; "
                + "findings of this session are NOT saved.";
        LOGGER.warn("{}: {}", file, storageProblem);
    }

    private static List<Finding> read(Connection db) throws SQLException {
        Map<Long, List<Finding.Instance>> inst = new LinkedHashMap<>();
        Map<Long, List<Finding.Range>> hl = new LinkedHashMap<>();
        Map<Long, List<Finding.Evidence>> ev = new LinkedHashMap<>();
        Map<Long, List<Finding.Note>> notes = new LinkedHashMap<>();
        Map<Long, List<Finding.Attachment>> att = new LinkedHashMap<>();
        try (Statement s = db.createStatement()) {
            try (ResultSet rs = s.executeQuery("SELECT finding_id, host, path, insertion_point, parameter, entry_id FROM instances ORDER BY finding_id, position")) {
                while (rs.next()) {
                    inst.computeIfAbsent(rs.getLong(1), k -> new ArrayList<>()).add(new Finding.Instance(
                            rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getLong(6)));
                }
            }
            try (ResultSet rs = s.executeQuery("SELECT evidence_id, in_response, start, finish FROM highlights")) {
                while (rs.next()) {
                    hl.computeIfAbsent(rs.getLong(1), k -> new ArrayList<>())
                            .add(new Finding.Range(rs.getInt(2) != 0, rs.getInt(3), rs.getInt(4)));
                }
            }
            try (ResultSet rs = s.executeQuery("SELECT id, finding_id, request, response, timing, oob, captured_at, label FROM evidence ORDER BY finding_id, position")) {
                while (rs.next()) {
                    long id = rs.getLong(1);
                    ev.computeIfAbsent(rs.getLong(2), k -> new ArrayList<>()).add(new Finding.Evidence(id,
                            rs.getBytes(3), rs.getBytes(4), hl.getOrDefault(id, List.of()), rs.getLong(5),
                            rs.getString(6), rs.getLong(7), rs.getString(8)));
                }
            }
            try (ResultSet rs = s.executeQuery("SELECT finding_id, at, text FROM notes ORDER BY finding_id, position")) {
                while (rs.next()) {
                    notes.computeIfAbsent(rs.getLong(1), k -> new ArrayList<>()).add(new Finding.Note(rs.getLong(2), rs.getString(3)));
                }
            }
            try (ResultSet rs = s.executeQuery("SELECT finding_id, file_name, stored_path, size, added_at FROM attachments ORDER BY finding_id, position")) {
                while (rs.next()) {
                    att.computeIfAbsent(rs.getLong(1), k -> new ArrayList<>()).add(new Finding.Attachment(
                            rs.getString(2), rs.getString(3), rs.getLong(4), rs.getLong(5)));
                }
            }
            List<Finding> out = new ArrayList<>();
            try (ResultSet rs = s.executeQuery("SELECT id, dedupe_key, rule_id, title, severity, confidence, status,"
                    + " description, remediation, created_at, updated_at, cvss_vector, cwe_id, cwe_edition, owasp_id,"
                    + " owasp_edition FROM findings ORDER BY id")) {
                while (rs.next()) {
                    long id = rs.getLong(1);
                    out.add(new Finding(id, rs.getString(2), rs.getString(3), rs.getString(4),
                            enumOr(Severity.class, rs.getString(5), Severity.INFO),
                            enumOr(Finding.Confidence.class, rs.getString(6), Finding.Confidence.FIRM),
                            enumOr(Finding.Status.class, rs.getString(7), Finding.Status.OPEN),
                            rs.getString(8), rs.getString(9), inst.getOrDefault(id, List.of()),
                            ev.getOrDefault(id, List.of()), notes.getOrDefault(id, List.of()),
                            att.getOrDefault(id, List.of()),
                            classification(rs.getString(12), rs.getString(13), rs.getString(14), rs.getString(15), rs.getString(16)),
                            rs.getLong(10), rs.getLong(11)));
                }
            }
            return out;
        }
    }

    private static FindingClassification classification(String vector, String cweId, String cweEd, String owId, String owEd) {
        Cvss cvss = null;
        ClassificationCatalog.Category cwe = null;
        ClassificationCatalog.Category owasp = null;
        try {
            cvss = vector == null ? null : Cvss.parse(vector);
        } catch (RuntimeException ignored) {
            // keep the finding, drop an unreadable vector
        }
        try {
            cwe = cweId == null ? null : ClassificationCatalog.require(true, cweEd, cweId);
        } catch (RuntimeException ignored) {
            // unknown in this catalog
        }
        try {
            owasp = owId == null ? null : ClassificationCatalog.require(false, owEd, owId);
        } catch (RuntimeException ignored) {
            // unknown in this catalog
        }
        return new FindingClassification(cvss, cwe, owasp);
    }

    private static <E extends Enum<E>> E enumOr(Class<E> type, String name, E fallback) {
        try {
            return Enum.valueOf(type, LegacyNames.enumConstant(type, name));
        } catch (RuntimeException e) {
            return fallback;
        }
    }
}
