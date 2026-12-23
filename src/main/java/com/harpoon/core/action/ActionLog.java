package com.harpoon.core.action;

import com.harpoon.core.SqlConnections;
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
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import org.slf4j.LoggerFactory;

/**
 * Append-only trail of everything the {@link ActionDispatcher} sees: the request, the decision at each gate, and the
 * outcome ({@code actions.db} in the project folder, SQLite WAL, its own {@code user_version}). Like
 * {@link com.harpoon.core.AuditLog} it is append-only — no update, no delete, no clear — and SQLite triggers make the
 * database itself refuse UPDATE and DELETE, so the record of who asked for what cannot be rewritten after the fact.
 *
 * <p>Rows never hold request bytes, only the already-rendered preview/detail text, so secrets do not land here. Writes
 * go through one background thread; {@link #append} returns at once.
 */
public final class ActionLog {

    public static final String FILE_NAME = "actions.db";
    static final int SCHEMA_VERSION = 1;
    /** Longest detail text a row keeps; a caller-supplied description must not be able to bloat the audit file. */
    public static final int MAX_DETAIL_CHARS = 4000;

    /** A phase in an action's life. */
    public enum Phase { REQUEST, DECISION, OUTCOME }

    public record Row(long id, long ts, long requestId, String actor, String type, Phase phase, String verdict,
                      String detail) {
    }

    private final Path file;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-actions");
        t.setDaemon(true);
        return t;
    });
    private final List<Row> memory = new CopyOnWriteArrayList<>();
    private long memoryIds;
    private Connection db;
    private volatile boolean closed;

    private ActionLog(Path file) {
        this.file = file;
    }

    public static ActionLog open(Path file) {
        return new ActionLog(file);
    }

    public static ActionLog inMemory() {
        return new ActionLog(null);
    }

    /** Queues one row; returns immediately. */
    public void append(long requestId, Actor actor, ActionType type, Phase phase, String verdict, String detail) {
        if (closed) {
            return;
        }
        Row r = new Row(0, System.currentTimeMillis(), requestId, actor == null ? "" : actor.name(),
                type == null ? "" : type.name(), phase, verdict == null ? "" : verdict, clipDetail(detail));
        worker.execute(() -> write(r));
    }

    /**
     * Writes the {@link Phase#REQUEST} row of a new action and returns the request id it was given: one more than the
     * highest in the log. Id and row are one statement, so another process on the same project never gets the same id.
     *
     * @return 0 when the row could not be written
     */
    long appendRequest(Actor actor, ActionType type, String verdict, String detail) {
        if (closed) {
            return 0;
        }
        Row r = new Row(0, System.currentTimeMillis(), 0, actor == null ? "" : actor.name(),
                type == null ? "" : type.name(), Phase.REQUEST, verdict, clipDetail(detail));
        try {
            return worker.submit(() -> writeRequest(r)).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        } catch (ExecutionException | RejectedExecutionException e) {
            LoggerFactory.getLogger(ActionLog.class).debug("Could not record an action request", e);
            return 0;
        }
    }

    private static String clipDetail(String detail) {
        if (detail == null) {
            return "";
        }
        return detail.length() <= MAX_DETAIL_CHARS ? detail
                : detail.substring(0, MAX_DETAIL_CHARS) + "… [" + detail.length() + " characters, cut]";
    }

    /** Newest first, at most {@code limit} rows. */
    public CompletableFuture<List<Row>> query(int limit) {
        int max = Math.max(1, limit);
        CompletableFuture<List<Row>> out = new CompletableFuture<>();
        if (worker.isShutdown()) {
            out.complete(List.of());
            return out;
        }
        worker.execute(() -> {
            try {
                out.complete(file == null ? queryMemory(max) : queryDb(max));
            } catch (SQLException | RuntimeException e) {
                out.complete(List.of());
            }
        });
        return out;
    }

    /** Writes everything queued and waits for it. */
    public void flush() {
        if (worker.isShutdown()) {
            return;
        }
        try {
            worker.submit(() -> { }).get(15, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort
        }
    }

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
                            // closing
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

    // ---- worker thread ----

    private long writeRequest(Row r) throws SQLException {
        if (file == null) {
            long id = memory.stream().mapToLong(Row::requestId).max().orElse(0) + 1;
            memory.add(new Row(++memoryIds, r.ts(), id, r.actor(), r.type(), r.phase(), r.verdict(), r.detail()));
            return id;
        }
        Connection c = connection();
        if (c == null) {
            return 0;
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO actions(ts, request_id, actor, type, phase,"
                + " verdict, detail) VALUES(?,(SELECT COALESCE(MAX(request_id),0)+1 FROM actions),?,?,?,?,?)")) {
            p.setLong(1, r.ts());
            p.setString(2, r.actor());
            p.setString(3, r.type());
            p.setString(4, r.phase().name());
            p.setString(5, r.verdict());
            p.setString(6, r.detail());
            p.executeUpdate();
        }
        try (Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT request_id FROM actions WHERE id = last_insert_rowid()")) {
            return rs.next() ? rs.getLong(1) : 0;
        }
    }

    private void write(Row r) {
        if (file == null) {
            memory.add(new Row(++memoryIds, r.ts(), r.requestId(), r.actor(), r.type(), r.phase(), r.verdict(),
                    r.detail()));
            return;
        }
        Connection c = connection();
        if (c == null) {
            return;
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO actions(ts, request_id, actor, type, phase,"
                + " verdict, detail) VALUES(?,?,?,?,?,?,?)")) {
            p.setLong(1, r.ts());
            p.setLong(2, r.requestId());
            p.setString(3, r.actor());
            p.setString(4, r.type());
            p.setString(5, r.phase().name());
            p.setString(6, r.verdict());
            p.setString(7, r.detail());
            p.executeUpdate();
        } catch (SQLException ignored) {
            // the next write retries the connection
        }
    }

    private List<Row> queryMemory(int max) {
        List<Row> all = new ArrayList<>(memory);
        List<Row> out = new ArrayList<>();
        for (int i = all.size() - 1; i >= 0 && out.size() < max; i--) {
            out.add(all.get(i));
        }
        return out;
    }

    private List<Row> queryDb(int max) throws SQLException {
        Connection c = connection();
        if (c == null) {
            return List.of();
        }
        List<Row> out = new ArrayList<>();
        try (PreparedStatement p = c.prepareStatement("SELECT id, ts, request_id, actor, type, phase, verdict, detail"
                + " FROM actions ORDER BY id DESC LIMIT ?")) {
            p.setInt(1, max);
            try (ResultSet rs = p.executeQuery()) {
                while (rs.next()) {
                    out.add(new Row(rs.getLong(1), rs.getLong(2), rs.getLong(3), rs.getString(4), rs.getString(5),
                            phaseOf(rs.getString(6)), rs.getString(7), rs.getString(8)));
                }
            }
        }
        return out;
    }

    private static Phase phaseOf(String name) {
        try {
            return Phase.valueOf(name);
        } catch (RuntimeException e) {
            return Phase.OUTCOME;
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
                s.execute("CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,"
                        + " request_id INTEGER NOT NULL, actor TEXT NOT NULL, type TEXT NOT NULL, phase TEXT NOT NULL,"
                        + " verdict TEXT NOT NULL, detail TEXT NOT NULL)");
                s.execute("CREATE TRIGGER IF NOT EXISTS actions_no_update BEFORE UPDATE ON actions"
                        + " BEGIN SELECT RAISE(ABORT, 'actions is append-only'); END");
                s.execute("CREATE TRIGGER IF NOT EXISTS actions_no_delete BEFORE DELETE ON actions"
                        + " BEGIN SELECT RAISE(ABORT, 'actions is append-only'); END");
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
