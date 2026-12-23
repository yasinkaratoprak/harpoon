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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Named, ordered groups of saved Requester requests that survive a restart ({@code requester.db} in the project
 * folder, SQLite in WAL mode, own {@code user_version}). Requests are kept as the exact wire bytes the tab
 * sends, so a saved and reloaded request is byte-identical.
 *
 * <p>The model lives in memory and every change schedules one debounced background write of the whole (small)
 * model in a single transaction, like {@link Annotations}. {@link #openInBackground} returns the store at once
 * and fills it from disk on a background thread, so opening a project never waits for the database; writes are
 * held back until that load has finished, and anything created in the meantime is kept after the loaded items.
 */
public final class RequesterCollections {

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(RequesterCollections.class);

    /** Pinned responses kept per saved tab. */
    public static final int MAX_PINNED = 5;
    /** A pinned response larger than this is not stored (the request still is). */
    public static final int MAX_PINNED_BYTES = 1_000_000;
    private static final long DEBOUNCE_MS = 200;
    private static final int SCHEMA_VERSION = 2;

    /**
     * @param applyRewrite         the tab's "Apply Rewrite Rules" toggle
     * @param applyExtensions      its "Apply extensions" toggle
     * @param refreshContentLength its "Refresh Content-Length" toggle
     */
    public record Tab(String name, String host, int port, boolean tls, boolean applySessionRules,
                      byte[] request, List<byte[]> pinned, boolean applyRewrite, boolean applyExtensions,
                      boolean refreshContentLength) {
        /** A tab with the pipeline toggles off (what every tab was before they could be saved). */
        public Tab(String name, String host, int port, boolean tls, boolean applySessionRules,
                   byte[] request, List<byte[]> pinned) {
            this(name, host, port, tls, applySessionRules, request, pinned, false, false, false);
        }

        public Tab {
            name = name == null ? "" : name;
            host = host == null ? "" : host;
            request = request == null ? new byte[0] : request.clone();
            List<byte[]> copy = new ArrayList<>();
            if (pinned != null) {
                for (byte[] p : pinned) {
                    if (p != null && p.length <= MAX_PINNED_BYTES && copy.size() < MAX_PINNED) {
                        copy.add(p.clone());
                    }
                }
            }
            pinned = List.copyOf(copy);
        }

        @Override
        public byte[] request() {
            return request.clone();
        }

        public Tab withName(String newName) {
            return new Tab(newName, host, port, tls, applySessionRules, request, pinned, applyRewrite, applyExtensions,
                    refreshContentLength);
        }

        /** How this tab's request is sent: the same stages the Requester tab had switched on when it was saved. */
        public RequestPipeline.Options options() {
            return new RequestPipeline.Options(applyRewrite, applyExtensions, applySessionRules, refreshContentLength);
        }

        /** True when a pipeline stage is on, so the request must go through {@link RequestPipeline}. */
        public boolean usesPipeline() {
            return applyRewrite || applyExtensions || refreshContentLength;
        }
    }

    /** A collection: name plus its tabs in order. Copies are returned from the store; edit through it. */
    public record Collection(String name, List<Tab> tabs) {
        public Collection {
            tabs = List.copyOf(tabs);
        }
    }

    private final List<String> names = new ArrayList<>();
    private final List<List<Tab>> tabs = new ArrayList<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Path file;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-requester-collections");
        t.setDaemon(true);
        return t;
    });
    private boolean loaded;
    /** The stored data could not be read: saving would replace it with what this session holds. */
    private volatile boolean unreadable;
    private Future<?> pendingSave;
    private long saveGeneration;

    private RequesterCollections(Path file) {
        this.file = file;
        this.loaded = file == null;
    }

    /** In-memory only (tests, tabs built without a project). */
    public static RequesterCollections inMemory() {
        return new RequesterCollections(null);
    }

    /** Returns at once; the file is read on a background thread and listeners fire when it is in. */
    public static RequesterCollections openInBackground(Path file) {
        RequesterCollections store = new RequesterCollections(file);
        store.worker.submit(store::loadNow);
        return store;
    }

    /** Synchronous variant for tests and tools: opens, loads and returns. */
    public static RequesterCollections open(Path file) {
        RequesterCollections store = new RequesterCollections(file);
        store.loadNow();
        return store;
    }

    /** True when the stored data could not be read: changes of this session are not saved, so that it is not replaced. */
    public boolean savingSuspended() {
        return unreadable;
    }

    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    // ---- reading ----

    public synchronized List<Collection> collections() {
        List<Collection> out = new ArrayList<>();
        for (int i = 0; i < names.size(); i++) {
            out.add(new Collection(names.get(i), tabs.get(i)));
        }
        return out;
    }

    public synchronized int size() {
        return names.size();
    }

    public synchronized boolean isLoaded() {
        return loaded;
    }

    // ---- editing (all positions are indexes into the current order) ----

    /** @return the index of the new collection */
    public int addCollection(String name) {
        int index;
        synchronized (this) {
            names.add(cleanName(name, "Collection " + (names.size() + 1)));
            tabs.add(new ArrayList<>());
            index = names.size() - 1;
        }
        changed();
        return index;
    }

    public void renameCollection(int index, String name) {
        synchronized (this) {
            names.set(index, cleanName(name, names.get(index)));
        }
        changed();
    }

    public void deleteCollection(int index) {
        synchronized (this) {
            names.remove(index);
            tabs.remove(index);
        }
        changed();
    }

    /** Moves a collection by {@code delta} places (clamped to the ends); returns its new index. */
    public int moveCollection(int index, int delta) {
        int to;
        synchronized (this) {
            to = Math.max(0, Math.min(names.size() - 1, index + delta));
            String n = names.remove(index);
            List<Tab> t = tabs.remove(index);
            names.add(to, n);
            tabs.add(to, t);
        }
        changed();
        return to;
    }

    /** @return the index of the new tab within the collection */
    public int addTab(int collection, Tab tab) {
        int index;
        synchronized (this) {
            tabs.get(collection).add(tab);
            index = tabs.get(collection).size() - 1;
        }
        changed();
        return index;
    }

    public void replaceTab(int collection, int index, Tab tab) {
        synchronized (this) {
            tabs.get(collection).set(index, tab);
        }
        changed();
    }

    public void renameTab(int collection, int index, String name) {
        synchronized (this) {
            Tab t = tabs.get(collection).get(index);
            tabs.get(collection).set(index, t.withName(cleanName(name, t.name())));
        }
        changed();
    }

    public void deleteTab(int collection, int index) {
        synchronized (this) {
            tabs.get(collection).remove(index);
        }
        changed();
    }

    /** Inserts a copy named "<name> (copy)" right after the original; returns its index. */
    public int duplicateTab(int collection, int index) {
        int at;
        synchronized (this) {
            Tab t = tabs.get(collection).get(index);
            at = index + 1;
            tabs.get(collection).add(at, t.withName(t.name() + " (copy)"));
        }
        changed();
        return at;
    }

    /** Moves a tab within its collection; returns its new index. */
    public int moveTab(int collection, int index, int delta) {
        int to;
        synchronized (this) {
            List<Tab> list = tabs.get(collection);
            to = Math.max(0, Math.min(list.size() - 1, index + delta));
            list.add(to, list.remove(index));
        }
        changed();
        return to;
    }

    private static String cleanName(String name, String fallback) {
        String n = name == null ? "" : name.strip();
        return n.isEmpty() ? fallback : (n.length() > 120 ? n.substring(0, 120) : n);
    }

    // ---- persistence ----

    private void changed() {
        hooks.forEach(Runnable::run);
        scheduleSave();
    }

    private synchronized void scheduleSave() {
        if (file == null || !loaded) {
            return;
        }
        if (pendingSave != null) {
            pendingSave.cancel(false);
        }
        long gen = ++saveGeneration;
        pendingSave = worker.submit(() -> {
            try {
                Thread.sleep(DEBOUNCE_MS);
            } catch (InterruptedException e) {
                return;
            }
            writeNow(gen);
        });
    }

    /** Writes any pending change now and waits for it (shutdown, tests). */
    public void flush() {
        Future<?> f;
        synchronized (this) {
            f = pendingSave;
            if (f != null) {
                f.cancel(false);
            }
        }
        try {
            worker.submit(() -> writeNow(-1)).get(15, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort on shutdown
        }
    }

    private void writeNow(long gen) {
        List<Collection> snapshot;
        synchronized (this) {
            if (file == null || !loaded || unreadable || (gen >= 0 && gen != saveGeneration)) {
                return;
            }
            snapshot = collections();
        }
        try (Connection db = connect()) {
            db.setAutoCommit(false);
            try (Statement s = db.createStatement()) {
                s.execute("DELETE FROM pinned");
                s.execute("DELETE FROM tabs");
                s.execute("DELETE FROM collections");
            }
            try (PreparedStatement c = db.prepareStatement("INSERT INTO collections(id, position, name) VALUES(?,?,?)");
                 PreparedStatement t = db.prepareStatement("INSERT INTO tabs(id, collection_id, position, name, host, port, tls, apply_session, request, apply_rewrite, apply_extensions, refresh_length) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)");
                 PreparedStatement p = db.prepareStatement("INSERT INTO pinned(tab_id, position, response) VALUES(?,?,?)")) {
                long tabId = 0;
                for (int ci = 0; ci < snapshot.size(); ci++) {
                    c.setLong(1, ci + 1);
                    c.setInt(2, ci);
                    c.setString(3, snapshot.get(ci).name());
                    c.executeUpdate();
                    List<Tab> list = snapshot.get(ci).tabs();
                    for (int ti = 0; ti < list.size(); ti++) {
                        Tab tab = list.get(ti);
                        tabId++;
                        t.setLong(1, tabId);
                        t.setLong(2, ci + 1);
                        t.setInt(3, ti);
                        t.setString(4, tab.name());
                        t.setString(5, tab.host());
                        t.setInt(6, tab.port());
                        t.setInt(7, tab.tls() ? 1 : 0);
                        t.setInt(8, tab.applySessionRules() ? 1 : 0);
                        t.setBytes(9, tab.request());
                        t.setInt(10, tab.applyRewrite() ? 1 : 0);
                        t.setInt(11, tab.applyExtensions() ? 1 : 0);
                        t.setInt(12, tab.refreshContentLength() ? 1 : 0);
                        t.executeUpdate();
                        for (int pi = 0; pi < tab.pinned().size(); pi++) {
                            p.setLong(1, tabId);
                            p.setInt(2, pi);
                            p.setBytes(3, tab.pinned().get(pi));
                            p.executeUpdate();
                        }
                    }
                }
            }
            db.commit();
        } catch (SQLException | IOException e) {
            // the in-memory model stays authoritative
            LOGGER.warn("Could not save {}", file, e);
        }
    }

    private Connection connect() throws SQLException, IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        Connection db = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement s = db.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            s.execute("PRAGMA synchronous=NORMAL");
            s.execute("CREATE TABLE IF NOT EXISTS collections(id INTEGER PRIMARY KEY, position INTEGER NOT NULL, name TEXT NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS tabs(id INTEGER PRIMARY KEY, collection_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                    + " name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL,"
                    + " apply_session INTEGER NOT NULL, request BLOB NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS pinned(tab_id INTEGER NOT NULL, position INTEGER NOT NULL, response BLOB NOT NULL)");
            if (userVersion(s) < 2) {
                // The write lock first, then the version again: another connection may be upgrading the same file.
                s.execute("BEGIN IMMEDIATE");
                if (userVersion(s) < 2) {
                    // v2: the Requester tab's pipeline toggles (off for everything saved before)
                    java.util.Set<String> columns = new java.util.HashSet<>();
                    try (ResultSet cols = s.executeQuery("PRAGMA table_info(tabs)")) {
                        while (cols.next()) {
                            columns.add(cols.getString("name"));
                        }
                    }
                    for (String col : List.of("apply_rewrite", "apply_extensions", "refresh_length")) {
                        if (!columns.contains(col)) {
                            s.execute("ALTER TABLE tabs ADD COLUMN " + col + " INTEGER NOT NULL DEFAULT 0");
                        }
                    }
                    s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
                }
                s.execute("COMMIT");
            }
        } catch (SQLException | RuntimeException e) {
            SqlConnections.closeAfterFailure(db, e);
            throw e;
        }
        return db;
    }

    private static int userVersion(Statement s) throws SQLException {
        try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    private void loadNow() {
        List<String> loadedNames = new ArrayList<>();
        List<List<Tab>> loadedTabs = new ArrayList<>();
        if (file != null && Files.isRegularFile(file)) {
            try (Connection db = connect(); Statement s = db.createStatement()) {
                try (ResultSet rs = s.executeQuery("SELECT id, name FROM collections ORDER BY position")) {
                    List<Long> ids = new ArrayList<>();
                    while (rs.next()) {
                        ids.add(rs.getLong(1));
                        loadedNames.add(rs.getString(2));
                    }
                    for (long id : ids) {
                        loadedTabs.add(loadTabs(db, id));
                    }
                }
            } catch (SQLException | IOException e) {
                loadedNames.clear();
                loadedTabs.clear();
                // start empty, never fail the project open
                unreadable = !SqlConnections.moveAsideIfCorrupt(file, e, LOGGER);
                if (unreadable) {
                    LOGGER.warn("{} could not be read and was left untouched; "
                            + "collections of this session are NOT saved", file, e);
                }
            }
        }
        synchronized (this) {
            names.addAll(0, loadedNames);
            tabs.addAll(0, loadedTabs);
            loaded = true;
        }
        hooks.forEach(Runnable::run);
        synchronized (this) {
            if (!names.isEmpty() && names.size() > loadedNames.size()) {
                // something was created while loading: persist the merged result
                scheduleSave();
            }
        }
    }

    private static List<Tab> loadTabs(Connection db, long collectionId) throws SQLException {
        List<Tab> out = new ArrayList<>();
        try (PreparedStatement q = db.prepareStatement(
                "SELECT id, name, host, port, tls, apply_session, request, apply_rewrite, apply_extensions, refresh_length"
                        + " FROM tabs WHERE collection_id=? ORDER BY position");
             PreparedStatement pq = db.prepareStatement("SELECT response FROM pinned WHERE tab_id=? ORDER BY position")) {
            q.setLong(1, collectionId);
            try (ResultSet rs = q.executeQuery()) {
                while (rs.next()) {
                    List<byte[]> pinned = new ArrayList<>();
                    pq.setLong(1, rs.getLong(1));
                    try (ResultSet pr = pq.executeQuery()) {
                        while (pr.next()) {
                            pinned.add(pr.getBytes(1));
                        }
                    }
                    out.add(new Tab(rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5) != 0,
                            rs.getInt(6) != 0, rs.getBytes(7), pinned, rs.getInt(8) != 0, rs.getInt(9) != 0,
                            rs.getInt(10) != 0));
                }
            }
        }
        return out;
    }
}
