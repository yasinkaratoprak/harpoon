package com.harpoon.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Append-only audit trail of scope guard decisions ({@code audit.db} in the project folder, SQLite WAL, own
 * {@code user_version}). The API can only add rows and read them: there is no update, delete or clear, and the
 * table carries triggers that make SQLite itself refuse UPDATE and DELETE.
 *
 * <p>Rows hold the host and port only, never request bytes, so no cookies or tokens end up here. Writes are
 * queued and committed in batches on one background thread; reads run there too, so neither blocks the UI.
 *
 * <p>A row can name the History entry it belongs to in two ways. {@code entry_id} is the entry a tool request
 * started from, known when the decision is made. A proxied request has no entry yet at that point and a row is
 * never updated, so it keeps the pipeline {@code flow_id} instead, and {@link #linkFlow} adds one row to the
 * equally append-only {@code flow_entry} table once the entry is stored; reads join the two.
 */
public final class AuditLog {

    public static final String FILE_NAME = "audit.db";
    /** 2: {@code audit.flow_id} and the {@code flow_entry} table. */
    static final int SCHEMA_VERSION = 2;
    /** Rows waiting for the database beyond this are dropped (and counted) instead of growing without bound. */
    static final int MAX_PENDING = 100_000;

    /**
     * @param entryId       the History entry the request started from (tool traffic), or {@code null}
     * @param flowId        the pipeline flow id of the request, or {@code null}
     * @param linkedEntryId the History entry that flow was stored as (proxy traffic that was sent), or {@code null}
     */
    public record Record(long id, long ts, String source, String host, int port, String decision, String mode,
                         String overrideReason, Long entryId, Long flowId, Long linkedEntryId) {

        public Record(long id, long ts, String source, String host, int port, String decision, String mode,
                      String overrideReason, Long entryId) {
            this(id, ts, source, host, port, decision, mode, overrideReason, entryId, null, null);
        }

        /** The History entry to show for this row: the stored exchange itself, else the entry it started from. */
        public Long historyEntryId() {
            return linkedEntryId != null ? linkedEntryId : entryId;
        }
    }

    /** Read filter; {@code null} or blank fields match everything. */
    public record Filter(String source, String decision, String hostContains) {
        public static final Filter ALL = new Filter(null, null, null);

        boolean test(Record r) {
            return (blank(source) || source.equalsIgnoreCase(r.source()))
                    && (blank(decision) || decision.equalsIgnoreCase(r.decision()))
                    && (blank(hostContains) || r.host().toLowerCase(Locale.ROOT)
                    .contains(hostContains.strip().toLowerCase(Locale.ROOT)));
        }

        private static boolean blank(String s) {
            return s == null || s.isBlank();
        }
    }

    private final Path file;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-audit");
        t.setDaemon(true);
        return t;
    });
    private final ConcurrentLinkedQueue<Record> pending = new ConcurrentLinkedQueue<>();
    private final AtomicInteger pendingCount = new AtomicInteger();
    private final AtomicBoolean drainScheduled = new AtomicBoolean();
    private final AtomicInteger dropped = new AtomicInteger();
    /** In-memory variant only. */
    private final List<Record> memory = new CopyOnWriteArrayList<>();
    private final java.util.Map<Long, Long> memoryLinks = new java.util.concurrent.ConcurrentHashMap<>();
    private long memoryIds;
    private Connection db;
    private volatile boolean closed;
    /** Worker thread only: the file was closed for good, a task that comes later must not open it again. */
    private boolean dbClosed;

    private AuditLog(Path file) {
        this.file = file;
    }

    public static AuditLog open(Path file) {
        return new AuditLog(file);
    }

    public static AuditLog inMemory() {
        return new AuditLog(null);
    }

    /** Queues one row without a flow id; returns at once. */
    public void append(long ts, String source, String host, int port, String decision, String mode,
                       String overrideReason, Long entryId) {
        append(ts, source, host, port, decision, mode, overrideReason, entryId, null);
    }

    /** Queues one row; returns at once. */
    public void append(long ts, String source, String host, int port, String decision, String mode,
                       String overrideReason, Long entryId, Long flowId) {
        if (closed) {
            return;
        }
        Record r = new Record(0, ts, source, host == null ? "" : host, port, decision, mode, overrideReason, entryId,
                flowId, null);
        if (pendingCount.incrementAndGet() > MAX_PENDING) {
            pendingCount.decrementAndGet();
            dropped.incrementAndGet();
            return;
        }
        pending.add(r);
        if (drainScheduled.compareAndSet(false, true)) {
            execute(this::drain);
        }
    }

    /** Runs {@code task} on the writer thread; false when the log was closed in the meantime. */
    private boolean execute(Runnable task) {
        try {
            worker.execute(task);
            return true;
        } catch (java.util.concurrent.RejectedExecutionException closing) {
            return false;
        }
    }

    /**
     * Records that flow {@code flowId} was stored as History entry {@code entryId}; returns at once. Like every
     * write here it only adds: the first link of a flow stays, a second one is ignored.
     */
    public void linkFlow(long flowId, long entryId) {
        if (closed || worker.isShutdown()) {
            return;
        }
        execute(() -> {
            if (file == null) {
                memoryLinks.putIfAbsent(flowId, entryId);
                return;
            }
            Connection c = connection();
            if (c == null) {
                return;
            }
            try (PreparedStatement p = c.prepareStatement("INSERT OR IGNORE INTO flow_entry(flow_id, entry_id)"
                    + " VALUES(?,?)")) {
                p.setLong(1, flowId);
                p.setLong(2, entryId);
                p.executeUpdate();
            } catch (SQLException ignored) {
                // the row keeps its flow id; only the jump to History is missing
            }
        });
    }

    /** Newest first, at most {@code limit} rows. */
    public CompletableFuture<List<Record>> query(Filter filter, int limit) {
        Filter f = filter == null ? Filter.ALL : filter;
        int max = Math.max(1, limit);
        CompletableFuture<List<Record>> out = new CompletableFuture<>();
        if (worker.isShutdown()) {
            out.complete(List.of());
            return out;
        }
        boolean accepted = execute(() -> {
            drain();
            try {
                out.complete(file == null ? queryMemory(f, max) : queryDb(f, max));
            } catch (SQLException | RuntimeException e) {
                out.complete(List.of());
            }
        });
        if (!accepted) {
            out.complete(List.of());
        }
        return out;
    }

    /** Rows that are not in the log: the writer fell too far behind, or the file could not be written. */
    public int droppedCount() {
        return dropped.get();
    }

    /** Writes everything queued and waits for it. */
    public void flush() {
        if (worker.isShutdown()) {
            return;
        }
        try {
            worker.submit(this::drain).get(15, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort
        }
    }

    public void close() {
        closed = true;
        if (!worker.isShutdown()) {
            try {
                worker.submit(() -> {
                    drain();
                    dbClosed = true;
                    if (db != null) {
                        try {
                            db.close();
                        } catch (SQLException ignored) {
                            // kapatılıyor
                        }
                        db = null;
                    }
                }).get(15, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                // best effort
            }
        }
        worker.shutdown();
    }

    /** CSV of {@code rows} with the same formula-injection guard as the issue exports. */
    public static String toCsv(List<Record> rows) {
        StringBuilder sb = new StringBuilder("id,time,source,host,port,decision,mode,override_reason,entry_id,flow_id\n");
        for (Record r : rows) {
            sb.append(r.id()).append(',')
                    .append(IssueExport.csvCell(Instant.ofEpochMilli(r.ts()).toString())).append(',')
                    .append(IssueExport.csvCell(r.source())).append(',')
                    .append(IssueExport.csvCell(r.host())).append(',')
                    .append(r.port()).append(',')
                    .append(IssueExport.csvCell(r.decision())).append(',')
                    .append(IssueExport.csvCell(r.mode())).append(',')
                    .append(IssueExport.csvCell(r.overrideReason() == null ? "" : r.overrideReason())).append(',')
                    .append(r.entryId() == null ? "" : r.entryId().toString()).append(',')
                    .append(r.flowId() == null ? "" : r.flowId().toString()).append('\n');
        }
        return sb.toString();
    }

    // ---- worker thread ----

    private void drain() {
        drainScheduled.set(false);
        List<Record> batch = new ArrayList<>();
        Record r;
        while ((r = pending.poll()) != null) {
            pendingCount.decrementAndGet();
            batch.add(r);
        }
        if (batch.isEmpty()) {
            return;
        }
        if (file == null) {
            synchronized (memory) {
                for (Record x : batch) {
                    memory.add(new Record(++memoryIds, x.ts(), x.source(), x.host(), x.port(), x.decision(), x.mode(),
                            x.overrideReason(), x.entryId(), x.flowId(), null));
                }
            }
            return;
        }
        Connection c = connection();
        if (c == null) {
            dropped.addAndGet(batch.size());
            return;
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO audit(ts, source, host, port, decision, mode,"
                + " override_reason, entry_id, flow_id) VALUES(?,?,?,?,?,?,?,?,?)")) {
            c.setAutoCommit(false);
            for (Record x : batch) {
                p.setLong(1, x.ts());
                p.setString(2, x.source());
                p.setString(3, x.host());
                p.setInt(4, x.port());
                p.setString(5, x.decision());
                p.setString(6, x.mode());
                p.setString(7, x.overrideReason());
                if (x.entryId() == null) {
                    p.setNull(8, java.sql.Types.INTEGER);
                } else {
                    p.setLong(8, x.entryId());
                }
                if (x.flowId() == null) {
                    p.setNull(9, java.sql.Types.INTEGER);
                } else {
                    p.setLong(9, x.flowId());
                }
                p.executeUpdate();
            }
            c.commit();
        } catch (SQLException e) {
            try {
                c.rollback();
            } catch (SQLException ignored) {
                // geri alınacak bir şey yok
            }
            dropped.addAndGet(batch.size());
        } finally {
            try {
                c.setAutoCommit(true);
            } catch (SQLException ignored) {
                // bir sonraki yazım yeniden dener
            }
        }
    }

    private List<Record> queryMemory(Filter f, int max) {
        List<Record> out = new ArrayList<>();
        List<Record> all = new ArrayList<>(memory);
        for (int i = all.size() - 1; i >= 0 && out.size() < max; i--) {
            Record r = all.get(i);
            if (f.test(r)) {
                Long linked = r.flowId() == null ? null : memoryLinks.get(r.flowId());
                out.add(linked == null ? r : new Record(r.id(), r.ts(), r.source(), r.host(), r.port(), r.decision(),
                        r.mode(), r.overrideReason(), r.entryId(), r.flowId(), linked));
            }
        }
        return out;
    }

    private List<Record> queryDb(Filter f, int max) throws SQLException {
        Connection c = connection();
        if (c == null) {
            return List.of();
        }
        StringBuilder sql = new StringBuilder("SELECT a.id, a.ts, a.source, a.host, a.port, a.decision, a.mode,"
                + " a.override_reason, a.entry_id, a.flow_id, f.entry_id"
                + " FROM audit a LEFT JOIN flow_entry f ON f.flow_id = a.flow_id WHERE 1=1");
        List<String> args = new ArrayList<>();
        if (f.source() != null && !f.source().isBlank()) {
            sql.append(" AND a.source = ?");
            args.add(f.source().strip().toUpperCase(Locale.ROOT));
        }
        if (f.decision() != null && !f.decision().isBlank()) {
            sql.append(" AND a.decision = ?");
            args.add(f.decision().strip().toUpperCase(Locale.ROOT));
        }
        if (f.hostContains() != null && !f.hostContains().isBlank()) {
            sql.append(" AND instr(lower(a.host), ?) > 0");
            args.add(f.hostContains().strip().toLowerCase(Locale.ROOT));
        }
        sql.append(" ORDER BY a.id DESC LIMIT ?");
        List<Record> out = new ArrayList<>();
        try (PreparedStatement p = c.prepareStatement(sql.toString())) {
            int i = 1;
            for (String a : args) {
                p.setString(i++, a);
            }
            p.setInt(i, max);
            try (ResultSet rs = p.executeQuery()) {
                while (rs.next()) {
                    out.add(new Record(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getString(4), rs.getInt(5),
                            rs.getString(6), rs.getString(7), rs.getString(8), nullableLong(rs, 9),
                            nullableLong(rs, 10), nullableLong(rs, 11)));
                }
            }
        }
        return out;
    }

    private static Long nullableLong(ResultSet rs, int column) throws SQLException {
        long v = rs.getLong(column);
        return rs.wasNull() ? null : v;
    }

    private static boolean hasFlowId(Statement s) throws SQLException {
        boolean found = false;
        try (ResultSet rs = s.executeQuery("PRAGMA table_info(audit)")) {
            while (rs.next()) {
                found |= "flow_id".equalsIgnoreCase(rs.getString("name"));
            }
        }
        return found;
    }

    private Connection connection() {
        if (db != null || dbClosed) {
            return db;
        }
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Connection c = DriverManager.getConnection("jdbc:sqlite:" + file);
            try (Statement s = c.createStatement()) {
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA synchronous=NORMAL");
                s.execute("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,"
                        + " source TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, decision TEXT NOT NULL,"
                        + " mode TEXT NOT NULL, override_reason TEXT, entry_id INTEGER, flow_id INTEGER)");
                // v1 -> v2: an audit.db written before flow ids existed gets the column; its rows keep NULL.
                if (!hasFlowId(s)) {
                    // The write lock first, then the column again: another connection may be upgrading the same file.
                    s.execute("BEGIN IMMEDIATE");
                    if (!hasFlowId(s)) {
                        s.execute("ALTER TABLE audit ADD COLUMN flow_id INTEGER");
                    }
                    s.execute("COMMIT");
                }
                s.execute("CREATE TABLE IF NOT EXISTS flow_entry(flow_id INTEGER PRIMARY KEY, entry_id INTEGER NOT NULL)");
                // Ekleme-yalnız: SQLite de güncellemeyi ve silmeyi reddeder.
                s.execute("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit"
                        + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
                s.execute("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit"
                        + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
                s.execute("CREATE TRIGGER IF NOT EXISTS flow_entry_no_update BEFORE UPDATE ON flow_entry"
                        + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
                s.execute("CREATE TRIGGER IF NOT EXISTS flow_entry_no_delete BEFORE DELETE ON flow_entry"
                        + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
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
}
