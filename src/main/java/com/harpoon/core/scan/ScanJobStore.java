package com.harpoon.core.scan;

import com.harpoon.core.SqlConnections;
import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * {@code scan-jobs.db} in the project folder (SQLite WAL, own {@code user_version}): scan jobs, their profile
 * snapshot, counters and targets. Findings and their evidence are not stored here; they go to the findings
 * workbench like every other issue.
 *
 * <p>All database work runs on one background thread. Inserts are written at once; counter updates are coalesced
 * (the latest snapshot of a job wins) and written at most every {@value #COALESCE_MS} ms. On load, every job that
 * was not finished (QUEUED, RUNNING or PAUSED, for example because Harpoon crashed) comes back as PAUSED, so
 * nothing starts sending traffic on its own after a restart.
 */
public final class ScanJobStore {

    public static final String FILE_NAME = "scan-jobs.db";
    static final int SCHEMA_VERSION = 1;
    static final long COALESCE_MS = 250;
    static final String RESTORED_MESSAGE = "Restored after restart; resume to continue";

    /** A job and its targets as loaded from disk. */
    public record Stored(ScanJob job, List<ScanJob.Target> targets) {
    }

    private final Path file;
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "harpoon-scan-jobs");
        t.setDaemon(true);
        return t;
    });
    private final CompletableFuture<List<Stored>> loaded = new CompletableFuture<>();
    private final Map<Long, ScanJob> dirty = new LinkedHashMap<>();
    private ScheduledFuture<?> drain;
    private Connection db;
    private volatile boolean closed;

    private ScanJobStore(Path file) {
        this.file = file;
    }

    public static ScanJobStore inMemory() {
        ScanJobStore s = new ScanJobStore(null);
        s.loaded.complete(List.of());
        return s;
    }

    /** Opens {@code file} and loads it on the store's thread; {@link #loaded()} completes when it is read. */
    public static ScanJobStore openInBackground(Path file) {
        ScanJobStore s = new ScanJobStore(file);
        s.worker.execute(s::loadNow);
        return s;
    }

    /** Like {@link #openInBackground} but waits for the load (tests, tools). */
    public static ScanJobStore open(Path file) {
        ScanJobStore s = openInBackground(file);
        s.loaded.join();
        return s;
    }

    public CompletableFuture<List<Stored>> loaded() {
        return loaded;
    }

    public void insert(ScanJob job, List<ScanJob.Target> targets) {
        List<ScanJob.Target> copy = List.copyOf(targets);
        submit(() -> {
            try (PreparedStatement j = db.prepareStatement("INSERT OR REPLACE INTO jobs(id, kind, name, profile, state,"
                    + " targets_total, targets_done, requests, issues, errors, skipped, created, started, finished,"
                    + " message, crawl) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
                 PreparedStatement t = db.prepareStatement("INSERT OR REPLACE INTO targets(job_id, idx, history_id, tls,"
                         + " host, port, method, path, request, response, done) VALUES(?,?,?,?,?,?,?,?,?,?,?)")) {
                db.setAutoCommit(false);
                bindJob(j, job);
                j.executeUpdate();
                for (ScanJob.Target x : copy) {
                    t.setLong(1, job.id());
                    t.setInt(2, x.index());
                    t.setLong(3, x.historyId());
                    t.setInt(4, x.tls() ? 1 : 0);
                    t.setString(5, x.host());
                    t.setInt(6, x.port());
                    t.setString(7, x.method() == null ? "" : x.method());
                    t.setString(8, x.path() == null ? "" : x.path());
                    t.setBytes(9, x.request());
                    t.setBytes(10, x.response());
                    t.setInt(11, x.done() ? 1 : 0);
                    t.executeUpdate();
                }
                db.commit();
            } catch (SQLException e) {
                db.rollback();
                throw e;
            } finally {
                db.setAutoCommit(true);
            }
        });
    }

    /** Stores the latest snapshot of a job; calls within {@value #COALESCE_MS} ms are merged. */
    public void update(ScanJob job) {
        if (file == null || closed) {
            return;
        }
        synchronized (dirty) {
            dirty.put(job.id(), job);
            if (drain == null || drain.isDone()) {
                drain = worker.schedule(this::drainNow, COALESCE_MS, TimeUnit.MILLISECONDS);
            }
        }
    }

    public void targetDone(long jobId, int index) {
        submit(() -> {
            try (PreparedStatement p = db.prepareStatement("UPDATE targets SET done=1 WHERE job_id=? AND idx=?")) {
                p.setLong(1, jobId);
                p.setInt(2, index);
                p.executeUpdate();
            }
        });
    }

    public void delete(long jobId) {
        synchronized (dirty) {
            dirty.remove(jobId);
        }
        submit(() -> {
            try (PreparedStatement a = db.prepareStatement("DELETE FROM targets WHERE job_id=?");
                 PreparedStatement b = db.prepareStatement("DELETE FROM jobs WHERE id=?")) {
                a.setLong(1, jobId);
                a.executeUpdate();
                b.setLong(1, jobId);
                b.executeUpdate();
            }
        });
    }

    /** Writes everything pending and waits for it (shutdown, tests). */
    public void flush() {
        if (file == null || worker.isShutdown()) {
            return;
        }
        try {
            worker.submit(this::drainNow).get(15, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort on shutdown
        }
    }

    /** Flushes, closes the database and stops the store's thread; later writes are ignored. */
    public void close() {
        flush();
        closed = true;
        if (!worker.isShutdown()) {
            try {
                worker.submit(() -> {
                    if (db != null) {
                        try {
                            db.close();
                        } catch (SQLException ignored) {
                            // closing anyway
                        }
                        db = null;
                    }
                }).get(15, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                // best effort on shutdown
            }
        }
        worker.shutdown();
    }

    // ---- worker thread ----

    private interface SqlTask {
        void run() throws SQLException;
    }

    private void submit(SqlTask task) {
        if (file == null || closed || worker.isShutdown()) {
            return;
        }
        worker.execute(() -> {
            try {
                if (connection() != null) {
                    task.run();
                }
            } catch (SQLException | RuntimeException e) {
                // persistence must not break a running scan
            }
        });
    }

    private void drainNow() {
        try {
            writeDirty();
        } finally {
            // A snapshot that arrived while this batch was being written found the drain "still running" and did
            // not schedule another one; without this it would sit unwritten until the next update or the close.
            synchronized (dirty) {
                if (!dirty.isEmpty() && !closed && !worker.isShutdown()) {
                    drain = worker.schedule(this::drainNow, COALESCE_MS, TimeUnit.MILLISECONDS);
                }
            }
        }
    }

    private void writeDirty() {
        List<ScanJob> batch;
        synchronized (dirty) {
            batch = new ArrayList<>(dirty.values());
            dirty.clear();
        }
        if (batch.isEmpty() || connection() == null) {
            return;
        }
        try (PreparedStatement p = db.prepareStatement("UPDATE jobs SET name=?, profile=?, state=?, targets_total=?,"
                + " targets_done=?, requests=?, issues=?, errors=?, skipped=?, started=?, finished=?, message=? WHERE id=?")) {
            db.setAutoCommit(false);
            for (ScanJob j : batch) {
                p.setString(1, j.name());
                p.setString(2, j.profile().toJson());
                p.setString(3, j.state().name());
                p.setInt(4, j.targetsTotal());
                p.setInt(5, j.targetsDone());
                p.setLong(6, j.requests());
                p.setInt(7, j.issues());
                p.setInt(8, j.errors());
                p.setInt(9, j.skipped());
                p.setLong(10, j.startedMillis());
                p.setLong(11, j.finishedMillis());
                p.setString(12, j.message());
                p.setLong(13, j.id());
                p.executeUpdate();
            }
            db.commit();
        } catch (SQLException | RuntimeException e) {
            // persistence must not break a running scan; the next snapshot of the job is written again
            try {
                db.rollback();
            } catch (SQLException ignored) {
                // nothing to undo
            }
        } finally {
            try {
                db.setAutoCommit(true);
            } catch (SQLException ignored) {
                // next write reconnects if needed
            }
        }
    }

    private Connection connection() {
        if (db != null) {
            return db;
        }
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Connection c = DriverManager.getConnection("jdbc:sqlite:" + file);
            try (Statement s = c.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA synchronous=NORMAL");
                s.execute("CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,"
                        + " profile TEXT NOT NULL, state TEXT NOT NULL, targets_total INTEGER NOT NULL DEFAULT 0,"
                        + " targets_done INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0,"
                        + " issues INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0,"
                        + " skipped INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, started INTEGER NOT NULL DEFAULT 0,"
                        + " finished INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '', crawl TEXT)");
                s.execute("CREATE TABLE IF NOT EXISTS targets(job_id INTEGER NOT NULL, idx INTEGER NOT NULL,"
                        + " history_id INTEGER NOT NULL, tls INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,"
                        + " method TEXT NOT NULL, path TEXT NOT NULL, request BLOB NOT NULL, response BLOB,"
                        + " done INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(job_id, idx))");
                try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
                    if ((rs.next() ? rs.getInt(1) : 0) < SCHEMA_VERSION) {
                        s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
                    }
                }
            } catch (SQLException | RuntimeException e) {
                SqlConnections.closeAfterFailure(c, e);
                throw e;
            }
            db = c;
        } catch (SQLException | IOException e) {
            db = null;
        }
        return db;
    }

    private void loadNow() {
        List<Stored> out = new ArrayList<>();
        try {
            if (connection() != null) {
                Map<Long, ScanJob> jobs = new LinkedHashMap<>();
                try (Statement s = db.createStatement();
                     ResultSet rs = s.executeQuery("SELECT id, kind, name, profile, state, targets_total, targets_done,"
                             + " requests, issues, errors, skipped, created, started, finished, message, crawl"
                             + " FROM jobs ORDER BY id")) {
                    while (rs.next()) {
                        ScanJob j = readJob(rs);
                        if (j != null) {
                            jobs.put(j.id(), j);
                        }
                    }
                }
                Map<Long, List<ScanJob.Target>> targets = new LinkedHashMap<>();
                try (Statement s = db.createStatement();
                     ResultSet rs = s.executeQuery("SELECT job_id, idx, history_id, tls, host, port, method, path,"
                             + " request, response, done FROM targets ORDER BY job_id, idx")) {
                    while (rs.next()) {
                        targets.computeIfAbsent(rs.getLong(1), k -> new ArrayList<>()).add(new ScanJob.Target(
                                rs.getInt(2), rs.getLong(3), rs.getInt(4) != 0, rs.getString(5), rs.getInt(6),
                                rs.getString(7), rs.getString(8), rs.getBytes(9), rs.getBytes(10), rs.getInt(11) != 0));
                    }
                }
                List<ScanJob> restored = new ArrayList<>();
                for (ScanJob j : jobs.values()) {
                    ScanJob job = j;
                    if (!j.state().terminal()) {
                        job = j.with(ScanJob.State.PAUSED, RESTORED_MESSAGE);
                        restored.add(job);
                    }
                    out.add(new Stored(job, List.copyOf(targets.getOrDefault(j.id(), List.of()))));
                }
                restored.forEach(this::update);
            }
        } catch (SQLException | RuntimeException e) {
            out.clear();
        }
        loaded.complete(List.copyOf(out));
    }

    private static ScanJob readJob(ResultSet rs) throws SQLException {
        ScanJob.Kind kind;
        ScanJob.State state;
        try {
            kind = ScanJob.Kind.valueOf(rs.getString(2));
            state = ScanJob.State.valueOf(rs.getString(5));
        } catch (IllegalArgumentException e) {
            return null;
        }
        return new ScanJob(rs.getLong(1), kind, rs.getString(3), ScanProfile.fromJson(rs.getString(4)), state,
                rs.getInt(6), rs.getInt(7), rs.getLong(8), rs.getInt(9), rs.getInt(10), rs.getInt(11), rs.getLong(12),
                rs.getLong(13), rs.getLong(14), rs.getString(15), crawlFromJson(rs.getString(16)));
    }

    private static void bindJob(PreparedStatement p, ScanJob j) throws SQLException {
        p.setLong(1, j.id());
        p.setString(2, j.kind().name());
        p.setString(3, j.name());
        p.setString(4, j.profile().toJson());
        p.setString(5, j.state().name());
        p.setInt(6, j.targetsTotal());
        p.setInt(7, j.targetsDone());
        p.setLong(8, j.requests());
        p.setInt(9, j.issues());
        p.setInt(10, j.errors());
        p.setInt(11, j.skipped());
        p.setLong(12, j.createdMillis());
        p.setLong(13, j.startedMillis());
        p.setLong(14, j.finishedMillis());
        p.setString(15, j.message());
        p.setString(16, j.crawl() == null ? null : crawlToJson(j.crawl()));
    }

    static String crawlToJson(ScanJob.Crawl c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("host", c.host());
        m.put("port", c.port());
        m.put("tls", c.tls());
        m.put("path", c.path());
        m.put("maxPages", c.maxPages());
        m.put("maxDepth", c.maxDepth());
        return Json.write(m);
    }

    static ScanJob.Crawl crawlFromJson(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            JsonNode n = Json.parse(json);
            return new ScanJob.Crawl(n.path("host").asText(""), n.path("port").asInt(80), n.path("tls").asBoolean(false),
                    n.path("path").asText("/"), n.path("maxPages").asInt(50), n.path("maxDepth").asInt(3));
        } catch (RuntimeException e) {
            return null;
        }
    }
}
