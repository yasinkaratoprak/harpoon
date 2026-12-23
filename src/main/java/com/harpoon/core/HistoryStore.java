package com.harpoon.core;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * SQLite tabanlı HTTP geçmişi. Yazmalar tek bir arka plan iş parçacığında, WAL + toplu transaction ile yapılır;
 * okumalar da aynı kuyrukta, önceki yazmalardan sonra çalışır (tek yazıcı düzeni).
 *
 * <p>Şema v3 ({@code PRAGMA user_version = 3}, bkz. {@link #SCHEMA_VERSION}):
 * <ul>
 *   <li>v1: yalnızca {@code messages} tablosu (istek/yanıt BLOB'ları).</li>
 *   <li>v2: yanında yalnızca meta verili, indeksli bir {@code meta} tablosu (yöntem, host, yol, durum, uzunluklar,
 *       zaman). Tablo görünümleri ve sayfalama yalnızca {@code meta}'yı okur, BLOB okumaz.</li>
 *   <li>v3: {@code messages.request_ref} / {@code messages.response_ref} sütunları. {@link BodyStore#threshold()}
 *       değerinden büyük bir mesaj diske ({@code bodies/}) yazılır; BLOB'da yalnızca
 *       {@link BodyStore#PREVIEW_BYTES} baytlık önizleme, ref sütununda dosya adı + gerçek boyut (JSON) kalır.
 *       Eşik altındaki mesajlar BLOB'da bütün olarak durur (ref sütunu NULL).</li>
 * </ul>
 * İstek/yanıt gövdeleri her sürümde {@code messages} tablosunda kalır (eski sürümler dosyayı aynen okuyabilir).
 * Açılışta eksik sütunlar eklenir ve {@code meta}'da eksik olan satırlar (v1 dosyası ya da eski bir sürümün eklediği
 * kayıtlar) yazıcı iş parçacığında tamamlanır; arayüz bunu beklemez.
 *
 * <p>Sayfa API'si: {@link #page}, {@link #pageNewest}, {@link #pageNewestBounded}, {@link #pageOldestBounded},
 * {@link #snapshot}, {@link #count}, {@link #get}; dışa aktarma için {@link #iterateFull}. {@link #loadAll()} geriye
 * uyumluluk için durur ama her şeyi belleğe alır; büyük projeler için kullanılmamalıdır.
 */
public final class HistoryStore implements AutoCloseable {

    public static final int SCHEMA_VERSION = 3;

    /** Substring filter over host, path and method (case-insensitive, matched in SQL); blank = everything. */
    public record Filter(String contains) {
        public static final Filter ALL = new Filter(null);

        boolean active() {
            return contains != null && !contains.isBlank();
        }
    }

    /** Entries of one bounded page and the request/response bytes they hold in memory. */
    public record Page(List<Entry> entries, long bytes) {
    }

    /** Row count and newest id read in one step: a stable starting point for a background load. */
    public record Snapshot(long count, long maxId) {
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(HistoryStore.class);
    private static final int MAX_BATCH_SIZE = 500;
    /** Message bytes of one write transaction: a batch is copied while it is written, so it must not grow with the backlog. */
    private static final long MAX_BATCH_BYTES = 16L * 1024 * 1024;
    private static final String INSERT_SQL =
            "INSERT INTO messages(ts,tls,host,port,method,path,status,request,response,duration,request_ref,response_ref) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)";

    /** How long {@link #close} waits for a writer that is still busy after the first few seconds. */
    private static final long CLOSE_WAIT_SECONDS = 120;

    private record PendingAdd(Entry entry, Consumer<Entry> done) {
    }

    private record ClearOp(CompletableFuture<Void> result) {
    }

    private record LoadAllOp(CompletableFuture<List<Entry>> result) {
    }

    /** Any read on the writer thread (after the writes queued before it). */
    private record ReadOp<T>(Function<Connection, T> read, CompletableFuture<T> result) {
        void run(Connection db) {
            try {
                result.complete(read.apply(db));
            } catch (RuntimeException e) {
                result.completeExceptionally(e.getCause() instanceof SQLException se ? se : e);
            } catch (Error e) {     // a body that does not fit in memory, say: the caller must not wait forever
                result.completeExceptionally(e);
            }
        }
    }

    private record MigrateOp() {
    }

    private static final String META_INSERT_SQL =
            "INSERT OR REPLACE INTO meta(id,ts,tls,host,port,method,path,status,duration,req_len,res_len) VALUES (?,?,?,?,?,?,?,?,?,?,?)";
    private static final String META_COLUMNS = "m.id,m.ts,m.tls,m.host,m.port,m.method,m.path,m.status,m.duration";

    public final BodyStore bodies;
    private final Connection db;
    private final ConcurrentLinkedQueue<Object> ops = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean drainScheduled = new AtomicBoolean(false);
    private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "history-writer");
        t.setDaemon(true);
        return t;
    });

    public HistoryStore(Path file) throws SQLException, java.io.IOException {
        // The project folder holds captured cookies, tokens and passwords in plain text (replay needs the exact
        // bytes), so it is owner-only: created 0700, and tightened to 0700 when an existing project is opened.
        CertAuthority.createPrivateDir(file.toAbsolutePath().getParent());
        bodies = new BodyStore(file.getParent());
        db = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement s = db.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            s.execute("PRAGMA synchronous=NORMAL");
            s.execute("""
                    CREATE TABLE IF NOT EXISTS messages (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      ts INTEGER NOT NULL, tls INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                      method TEXT, path TEXT, status INTEGER, request BLOB, response BLOB, duration INTEGER)""");
            s.execute("""
                    CREATE TABLE IF NOT EXISTS meta (
                      id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, tls INTEGER NOT NULL, host TEXT NOT NULL,
                      port INTEGER NOT NULL, method TEXT, path TEXT, status INTEGER, duration INTEGER,
                      req_len INTEGER NOT NULL DEFAULT 0, res_len INTEGER NOT NULL DEFAULT 0)""");
            s.execute("CREATE INDEX IF NOT EXISTS meta_ts ON meta(ts)");
            s.execute("CREATE INDEX IF NOT EXISTS meta_host ON meta(host)");
            s.execute("CREATE INDEX IF NOT EXISTS meta_status ON meta(status)");
            if (!messageColumns(s).containsAll(REFERENCE_COLUMNS)) {
                // The write lock first, then the columns again: another connection may be upgrading the same file.
                s.execute("BEGIN IMMEDIATE");
                java.util.Set<String> columns = messageColumns(s);
                for (String column : REFERENCE_COLUMNS) {
                    if (!columns.contains(column)) {
                        s.execute("ALTER TABLE messages ADD COLUMN " + column + " TEXT");
                    }
                }
                s.execute("COMMIT");
            }
        } catch (SQLException | RuntimeException e) {
            SqlConnections.closeAfterFailure(db, e);
            throw e;
        }
        // v1 -> v2 (ve eski sürümlerin meta'ya yazmadığı kayıtlar): ilk iş olarak yazıcı iş parçacığında tamamlanır.
        ops.add(new MigrateOp());
        scheduleDrain();
    }

    /** The columns schema v3 added to {@code messages}. */
    private static final List<String> REFERENCE_COLUMNS = List.of("request_ref", "response_ref");

    private static java.util.Set<String> messageColumns(Statement s) throws SQLException {
        java.util.Set<String> columns = new java.util.HashSet<>();
        try (ResultSet rs = s.executeQuery("PRAGMA table_info(messages)")) {
            while (rs.next()) {
                columns.add(rs.getString("name"));
            }
        }
        return columns;
    }

    /** {@code PRAGMA user_version} of the file (read on the calling thread; for tests and diagnostics). */
    public int schemaVersion() throws SQLException {
        return read(db -> {
            try (Statement s = db.createStatement(); ResultSet r = s.executeQuery("PRAGMA user_version")) {
                return r.next() ? r.getInt(1) : 0;
            } catch (SQLException e) {
                throw new RuntimeException(e);
            }
        }).join();
    }

    // ---- sayfalı okuma (yazıcı kuyruğunda) ----

    /** Number of entries matching {@code filter}. */
    public CompletableFuture<Long> count(Filter filter) {
        Filter f = filter == null ? Filter.ALL : filter;
        return read(db -> {
            String sql = "SELECT COUNT(*) FROM meta m" + (f.active() ? " WHERE " + FILTER_SQL : "");
            try (PreparedStatement ps = db.prepareStatement(sql)) {
                bindFilter(ps, 1, f);
                try (ResultSet r = ps.executeQuery()) {
                    return r.next() ? r.getLong(1) : 0L;
                }
            } catch (SQLException e) {
                throw new RuntimeException(e);
            }
        });
    }

    /** Up to {@code limit} entries with id greater than {@code afterId}, oldest first, without bodies. */
    public CompletableFuture<List<Entry>> page(long afterId, int limit, Filter filter) {
        Filter f = filter == null ? Filter.ALL : filter;
        return read(db -> query(db, "SELECT " + META_COLUMNS + " FROM meta m WHERE m.id > ?"
                + (f.active() ? " AND " + FILTER_SQL : "") + " ORDER BY m.id ASC LIMIT ?", afterId, limit, f, false));
    }

    /**
     * Up to {@code limit} entries with id below {@code beforeId}, newest first ({@code Long.MAX_VALUE} = from the
     * newest). {@code withBodies} also reads the request/response bytes (the History window needs them).
     */
    public CompletableFuture<List<Entry>> pageNewest(long beforeId, int limit, Filter filter, boolean withBodies) {
        return pageNewest(beforeId, limit, filter, withBodies, withBodies);
    }

    /** Bounded previews and body references for the History window. */
    public CompletableFuture<List<Entry>> pageNewestPreview(long beforeId, int limit, Filter filter, boolean withBodies) {
        return pageNewest(beforeId, limit, filter, withBodies, false);
    }

    /** One read, so that a clear queued behind it cannot delete the bodies between the row and its files. */
    private CompletableFuture<List<Entry>> pageNewest(long beforeId, int limit, Filter filter, boolean withBodies, boolean complete) {
        Filter f = filter == null ? Filter.ALL : filter;
        String sql = withBodies
                ? "SELECT " + META_COLUMNS + ",p.request,p.response,p.request_ref,p.response_ref FROM meta m JOIN messages p ON p.id = m.id WHERE m.id < ?"
                : "SELECT " + META_COLUMNS + " FROM meta m WHERE m.id < ?";
        return read(db -> {
            List<Entry> items = query(db, sql + (f.active() ? " AND " + FILTER_SQL : "") + " ORDER BY m.id DESC LIMIT ?",
                    beforeId, limit, f, withBodies);
            return complete ? items.stream().map(this::materialize).toList() : items;
        });
    }

    private static final String BODY_SELECT = "SELECT " + META_COLUMNS
            + ",p.request,p.response,p.request_ref,p.response_ref FROM meta m JOIN messages p ON p.id = m.id WHERE ";

    /**
     * Like {@link #pageNewestPreview} with bodies, but bounded in bytes as well as rows: reading stops after the row
     * with which the page holds {@code maxBytes} or more of request/response bytes (always at least one row), so a
     * page never materialises more than {@code maxBytes} plus one row. Spooled messages count with their preview.
     */
    public CompletableFuture<Page> pageNewestBounded(long beforeId, int limit, Filter filter, long maxBytes) {
        Filter f = filter == null ? Filter.ALL : filter;
        return read(db -> bounded(db, BODY_SELECT + "m.id < ?" + (f.active() ? " AND " + FILTER_SQL : "")
                + " ORDER BY m.id DESC LIMIT ?", beforeId, limit, f, maxBytes));
    }

    /** The same byte-bounded page, oldest first, for entries with an id above {@code afterId} (streaming exports). */
    public CompletableFuture<Page> pageOldestBounded(long afterId, int limit, Filter filter, long maxBytes) {
        Filter f = filter == null ? Filter.ALL : filter;
        return read(db -> bounded(db, BODY_SELECT + "m.id > ?" + (f.active() ? " AND " + FILTER_SQL : "")
                + " ORDER BY m.id ASC LIMIT ?", afterId, limit, f, maxBytes));
    }

    /** Number of entries and the newest id, read together (0/0 for an empty history). */
    public CompletableFuture<Snapshot> snapshot() {
        return read(db -> {
            try (Statement s = db.createStatement();
                 ResultSet r = s.executeQuery("SELECT COUNT(*), IFNULL(MAX(id), 0) FROM meta")) {
                return r.next() ? new Snapshot(r.getLong(1), r.getLong(2)) : new Snapshot(0, 0);
            } catch (SQLException e) {
                throw new RuntimeException(e);
            }
        });
    }

    /**
     * Every entry in id order with its complete messages (spooled bodies are loaded one entry at a time), read in
     * pages of at most {@code pageRows} rows / about {@code pageBytes} bytes, so the caller never holds more than one
     * page. {@code hasNext()} waits for the database: never call it on the JavaFX thread or a Netty event loop.
     */
    public java.util.Iterator<Entry> iterateFull(int pageRows, long pageBytes) {
        return new java.util.Iterator<>() {
            private java.util.Iterator<Entry> page = java.util.Collections.emptyIterator();
            private long after;
            private boolean exhausted;

            @Override
            public boolean hasNext() {
                while (!page.hasNext() && !exhausted) {
                    List<Entry> next = pageOldestBounded(after, pageRows, Filter.ALL, pageBytes).join().entries();
                    if (next.isEmpty()) {
                        exhausted = true;
                    } else {
                        after = next.get(next.size() - 1).id();
                        page = next.iterator();
                    }
                }
                return page.hasNext();
            }

            @Override
            public Entry next() {
                if (!hasNext()) {
                    throw new java.util.NoSuchElementException();
                }
                Entry e = page.next();
                if (e.requestBody() == null && e.responseBody() == null) {
                    return e;
                }
                Entry full = get(e.id()).join();
                if (full == null) {
                    throw new IllegalStateException("History entry " + e.id() + " disappeared during the read");
                }
                return full;
            }
        };
    }

    /** One entry with its bodies, or {@code null}. */
    public CompletableFuture<Entry> get(long id) { return get(id, true); }

    public CompletableFuture<Entry> getPreview(long id) { return get(id, false); }

    private CompletableFuture<Entry> get(long id, boolean complete) {
        return read(db -> {
            List<Entry> one = query(db, "SELECT " + META_COLUMNS + ",p.request,p.response,p.request_ref,p.response_ref FROM meta m JOIN messages p"
                    + " ON p.id = m.id WHERE m.id = ? AND 1 = 1 ORDER BY m.id LIMIT ?", id, 1, Filter.ALL, true);
            return one.isEmpty() ? null : complete ? materialize(one.get(0)) : one.get(0);
        });
    }

    private static final String FILTER_SQL = "(instr(lower(m.host), ?) > 0 OR instr(lower(m.path), ?) > 0"
            + " OR instr(lower(m.method), ?) > 0)";

    private static int bindFilter(PreparedStatement ps, int at, Filter f) throws SQLException {
        if (!f.active()) {
            return at;
        }
        String q = f.contains().strip().toLowerCase(java.util.Locale.ROOT);
        ps.setString(at++, q);
        ps.setString(at++, q);
        ps.setString(at++, q);
        return at;
    }

    private static List<Entry> query(Connection db, String sql, long bound, int limit, Filter f, boolean withBodies) {
        List<Entry> out = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setLong(1, bound);
            int at = bindFilter(ps, 2, f);
            ps.setInt(at, Math.max(1, limit));
            try (ResultSet r = ps.executeQuery()) {
                while (r.next()) {
                    out.add(new Entry(r.getLong(1), r.getLong(2), r.getInt(3) == 1, r.getString(4), r.getInt(5),
                            r.getString(6), r.getString(7), r.getInt(8), withBodies ? r.getBytes(10) : null,
                            withBodies ? r.getBytes(11) : null, r.getLong(9),
                            withBodies ? reference(r.getString(12)) : null, withBodies ? reference(r.getString(13)) : null));
                }
            }
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
        return out;
    }

    private static Page bounded(Connection db, String sql, long bound, int limit, Filter f, long maxBytes) {
        List<Entry> out = new ArrayList<>();
        long bytes = 0;
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setLong(1, bound);
            int at = bindFilter(ps, 2, f);
            ps.setInt(at, Math.max(1, limit));
            try (ResultSet r = ps.executeQuery()) {
                // Satırlar adım adım okunur: bütçe dolunca kalan satırların BLOB'ları hiç belleğe alınmaz.
                while (r.next()) {
                    byte[] req = r.getBytes(10);
                    byte[] res = r.getBytes(11);
                    bytes += (req == null ? 0 : req.length) + (res == null ? 0 : res.length);
                    out.add(new Entry(r.getLong(1), r.getLong(2), r.getInt(3) == 1, r.getString(4), r.getInt(5),
                            r.getString(6), r.getString(7), r.getInt(8), req, res, r.getLong(9),
                            reference(r.getString(12)), reference(r.getString(13))));
                    if (bytes >= maxBytes) {
                        break;
                    }
                }
            }
        } catch (SQLException e) {
            throw new RuntimeException(e);
        }
        return new Page(out, bytes);
    }

    private static BodyStore.Ref reference(String json) {
        try { return json == null ? null : Json.parse(json.getBytes(java.nio.charset.StandardCharsets.UTF_8), BodyStore.Ref.class); }
        catch (java.io.IOException ex) { throw new IllegalStateException("Invalid body reference", ex); }
    }
    /** Explicit full materialization for existing byte-array consumers, on the history worker. */
    public CompletableFuture<Entry> getFull(long id) { return get(id); }
    private Entry materialize(Entry e) {
        if (e == null) return null;
        try {
            return new Entry(e.id(), e.timeMillis(), e.tls(), e.host(), e.port(), e.method(), e.path(), e.status(),
                    e.requestBody() == null ? e.request() : bodies.load(e.requestBody()),
                    e.responseBody() == null ? e.response() : bodies.load(e.responseBody()), e.durationMillis());
        } catch (java.io.IOException ex) { throw new java.io.UncheckedIOException(ex); }
    }
    private Entry spool(Entry e) {
        if (e.full() == null && e.heldBytes() <= bodies.threshold()) {
            return e;       // both messages stay in the database: nothing to copy
        }
        var req = spool(e.request(), e.requestBody()); var res = spool(e.response(), e.responseBody());
        return new Entry(e.id(), e.timeMillis(), e.tls(), e.host(), e.port(), e.method(), e.path(), e.status(),
                req.preview(), res.preview(), e.durationMillis(), req.reference(), res.reference());
    }
    /** Like proxied traffic, a message that cannot be stored (disk limit, disk error) is kept as a flagged preview. */
    private BodyStore.Stored spool(byte[] wire, BodyStore.Ref reference) {
        if (reference != null || wire == null || wire.length <= bodies.threshold()) return new BodyStore.Stored(wire, reference);
        try { return bodies.store(wire); }
        catch (java.io.IOException ex) {
            LOGGER.warn("HistoryStore: only a preview of a {}-byte message is kept", wire.length, ex);
            return new BodyStore.Stored(BodyStore.incomplete(wire, wire.length, "storage error: " + ex.getMessage()), null);
        }
    }
    private <T> CompletableFuture<T> read(Function<Connection, T> fn) {
        CompletableFuture<T> f = new CompletableFuture<>();
        ops.add(new ReadOp<>(fn, f));
        scheduleDrain();
        return f;
    }

    /** Kaydı arka planda toplu transaction içinde yazar; id atandıktan sonra {@code done} çağrılır. */
    public void add(Entry e, Consumer<Entry> done) {
        ops.add(new PendingAdd(e, done));
        scheduleDrain();
    }

    /**
     * Kaydı yazan {@code writer} iş parçacığıyla AYNI bağlantıyı paylaşan {@code db}'ye güvenli
     * erişim için okuma da aynı tek iş parçacıklı kuyrukta, önceki bekleyen yazmalar tamamlandıktan
     * sonra yapılır.
     */
    public List<Entry> loadAll() throws SQLException {
        CompletableFuture<List<Entry>> future = new CompletableFuture<>();
        ops.add(new LoadAllOp(future));
        scheduleDrain();
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("loadAll interrupted", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof SQLException se) {
                throw se;
            }
            throw new SQLException("loadAll failed", e.getCause());
        }
    }

    @FunctionalInterface public interface BeforeClear { void run() throws Exception; }
    private volatile BeforeClear beforeClear = () -> { };
    public void setBeforeClear(BeforeClear action) { beforeClear = java.util.Objects.requireNonNull(action); }
    public CompletableFuture<Void> barrier() { return read(db -> null); }
    public void clear() { clearAsync(); }
    public CompletableFuture<Void> clearAsync() {
        CompletableFuture<Void> result = new CompletableFuture<>();
        ops.add(new ClearOp(result)); scheduleDrain(); return result;
    }

    private void scheduleDrain() {
        if (drainScheduled.compareAndSet(false, true)) {
            writer.execute(this::drainOps);
        }
    }

    private void drainOps() {
        while (true) {
            Object op;
            while ((op = ops.poll()) != null) {
                try {
                    run(op);
                } catch (Throwable t) {     // the operations behind it still have to run
                    LOGGER.error("HistoryStore: a background operation failed", t);
                }
            }
            drainScheduled.set(false);
            if (ops.isEmpty() || !drainScheduled.compareAndSet(false, true)) {
                return;
            }
        }
    }

    private void run(Object op) {
        if (op instanceof PendingAdd first) {
            List<PendingAdd> batch = new ArrayList<>();
            batch.add(first);
            long bytes = first.entry().heldBytes();
            while (batch.size() < MAX_BATCH_SIZE && bytes < MAX_BATCH_BYTES && ops.peek() instanceof PendingAdd) {
                Object next = ops.poll();
                if (next instanceof PendingAdd pa) {
                    batch.add(pa);
                    bytes += pa.entry().heldBytes();
                }
            }
            insertBatch(batch);
        } else if (op instanceof ClearOp clear) {
            try { beforeClear.run(); executeClear(); clear.result().complete(null); }
            catch (Exception | Error ex) { clear.result().completeExceptionally(ex); }
        } else if (op instanceof LoadAllOp loadOp) {
            executeLoadAll(loadOp.result());
        } else if (op instanceof ReadOp<?> readOp) {
            readOp.run(db);
        } else if (op instanceof MigrateOp) {
            migrate();
        }
    }

    /** Writes the batch in one transaction; if that fails, entry by entry, so only the entry at fault is lost. */
    private void insertBatch(List<PendingAdd> batch) {
        List<Entry> stored = new ArrayList<>(batch.size());
        for (PendingAdd item : batch) {
            stored.add(spool(item.entry()));
        }
        try {
            announce(batch, insert(stored));
            return;
        } catch (SQLException | RuntimeException ex) {
            if (batch.size() > 1) {
                LOGGER.warn("HistoryStore: a batch of {} entries failed, storing them one by one", batch.size(), ex);
            } else {
                logLost(batch.getFirst().entry(), ex);
                return;
            }
        }
        for (int i = 0; i < batch.size(); i++) {
            try {
                announce(List.of(batch.get(i)), insert(List.of(stored.get(i))));
            } catch (SQLException | RuntimeException ex) {
                logLost(batch.get(i).entry(), ex);
            }
        }
    }

    private static void logLost(Entry e, Exception ex) {
        LOGGER.error("HistoryStore: failed to insert an entry (id=" + e.id() + ", host=" + e.host() + ")", ex);
    }

    private static void announce(List<PendingAdd> batch, List<Entry> assigned) {
        for (int i = 0; i < assigned.size(); i++) {
            Consumer<Entry> cb = batch.get(i).done();
            if (cb == null) {
                continue;
            }
            try {
                cb.accept(assigned.get(i));
            } catch (RuntimeException ex) {
                LOGGER.error("HistoryStore: a listener failed for entry " + assigned.get(i).id(), ex);
            }
        }
    }

    /** One transaction: all entries are stored and returned with their ids, or none is. */
    private List<Entry> insert(List<Entry> batch) throws SQLException {
        List<Entry> assigned = new ArrayList<>(batch.size());
        try {
            db.setAutoCommit(false);
            try (PreparedStatement ps = db.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS);
                 PreparedStatement meta = db.prepareStatement(META_INSERT_SQL)) {
                for (Entry e : batch) {
                    ps.setLong(1, e.timeMillis());
                    ps.setInt(2, e.tls() ? 1 : 0);
                    ps.setString(3, e.host());
                    ps.setInt(4, e.port());
                    ps.setString(5, e.method());
                    ps.setString(6, e.path());
                    ps.setInt(7, e.status());
                    ps.setBytes(8, e.request());
                    if (e.response() == null) {
                        ps.setNull(9, Types.BLOB);
                    } else {
                        ps.setBytes(9, e.response());
                    }
                    ps.setLong(10, e.durationMillis());
                    ps.setString(11, e.requestBody() == null ? null : Json.write(e.requestBody()));
                    ps.setString(12, e.responseBody() == null ? null : Json.write(e.responseBody()));
                    ps.executeUpdate();
                    Entry withId;
                    try (ResultSet keys = ps.getGeneratedKeys()) {
                        withId = keys.next() ? e.withId(keys.getLong(1)) : e;
                    }
                    assigned.add(withId);
                    meta.setLong(1, withId.id());
                    meta.setLong(2, e.timeMillis());
                    meta.setInt(3, e.tls() ? 1 : 0);
                    meta.setString(4, e.host());
                    meta.setInt(5, e.port());
                    meta.setString(6, e.method());
                    meta.setString(7, e.path());
                    meta.setInt(8, e.status());
                    meta.setLong(9, e.durationMillis());
                    meta.setLong(10, e.requestBody() != null ? e.requestBody().size() : e.request() == null ? 0 : e.request().length);
                    meta.setLong(11, e.responseSize());
                    meta.executeUpdate();
                }
            }
            db.commit();
            return assigned;
        } catch (SQLException | RuntimeException ex) {
            try {
                db.rollback();
            } catch (SQLException rollbackFailed) {
                ex.addSuppressed(rollbackFailed);
            }
            throw ex;
        } finally {
            try {
                db.setAutoCommit(true);
            } catch (SQLException ex) {
                LOGGER.warn("HistoryStore: could not leave the transaction", ex);
            }
        }
    }

    private void executeClear() throws SQLException, java.io.IOException {
        try (Statement s = db.createStatement()) {
            s.execute("DELETE FROM messages");
            s.execute("DELETE FROM meta");
            // SQLite boşalan sayfaları işletim sistemine iade etmez; dosyayı gerçekten küçültmek için VACUUM şart.
            s.execute("VACUUM");
            // WAL modunda VACUUM sonucu önce WAL'a yazılır; ana dosyanın gerçekten küçülmesi için checkpoint şart.
            s.execute("PRAGMA wal_checkpoint(TRUNCATE)");
            bodies.clear();
        }
    }

    private void executeLoadAll(CompletableFuture<List<Entry>> result) {
        List<Entry> out = new ArrayList<>();
        try (Statement s = db.createStatement();
             ResultSet r = s.executeQuery("SELECT * FROM messages ORDER BY id")) {
            while (r.next()) {
                out.add(materialize(new Entry(r.getLong("id"), r.getLong("ts"), r.getInt("tls") == 1, r.getString("host"),
                        r.getInt("port"), r.getString("method"), r.getString("path"), r.getInt("status"),
                        r.getBytes("request"), r.getBytes("response"), r.getLong("duration"),
                        reference(r.getString("request_ref")), reference(r.getString("response_ref")))));
            }
            result.complete(out);
        } catch (SQLException | RuntimeException | Error ex) {     // a missing body file too: the caller waits for an answer
            result.completeExceptionally(ex);
        }
    }

    /**
     * Fills {@code meta} for every {@code messages} row it lacks (a v1 file, or rows an older Harpoon added) and sets
     * {@code user_version}. Runs once per open on the writer thread; {@code length()} reads blob sizes from the record
     * header, not the blob contents.
     */
    private void migrate() {
        try (Statement s = db.createStatement()) {
            int version;
            try (ResultSet r = s.executeQuery("PRAGMA user_version")) {
                version = r.next() ? r.getInt(1) : 0;
            }
            db.setAutoCommit(false);
            // Yalnızca meta'nın son id'sinden sonraki satırlar: rowid aralığıyla arar, tabloyu taramaz.
            s.execute("INSERT OR IGNORE INTO meta(id,ts,tls,host,port,method,path,status,duration,req_len,res_len)"
                    + " SELECT id,ts,tls,host,port,method,path,status,duration,IFNULL(length(request),0),"
                    + "IFNULL(length(response),0) FROM messages WHERE id > (SELECT IFNULL(MAX(id), 0) FROM meta)");
            if (version < SCHEMA_VERSION) {
                // İlk geçişte bir kez: meta'da olup messages'ta olmayan satırları temizle.
                s.execute("DELETE FROM meta WHERE id NOT IN (SELECT id FROM messages)");
            } else {
                // Eski bir sürüm geçmişi temizlediyse messages'ın son id'si meta'nınkinden küçüktür.
                s.execute("DELETE FROM meta WHERE id > (SELECT IFNULL(MAX(id), 0) FROM messages)");
            }
            s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
            db.commit();
        } catch (SQLException ex) {
            try {
                db.rollback();
            } catch (SQLException ignored) {
            }
            LOGGER.error("HistoryStore: schema migration failed", ex);
        } finally {
            try {
                db.setAutoCommit(true);
            } catch (SQLException ignored) {
            }
        }
    }

    @Override
    public void close() throws Exception {
        scheduleDrain();
        writer.shutdown();
        if (!writer.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS)) {
            // A large backlog, or the backup before a clear: closing the database now would drop what is queued.
            LOGGER.info("HistoryStore: still writing, {} operation(s) queued", ops.size());
            if (!writer.awaitTermination(CLOSE_WAIT_SECONDS, java.util.concurrent.TimeUnit.SECONDS)) {
                LOGGER.error("HistoryStore: closed before the writer was done, {} operation(s) lost", ops.size());
            }
        }
        db.close();
    }
}
