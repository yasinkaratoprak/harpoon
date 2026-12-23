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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Pattern;

/**
 * Free-form, multi-valued tags and a bookmark flag for items across tools ({@code tags.db} in the project folder,
 * SQLite WAL, own {@code user_version}). It is additive to {@link Annotations} (one colour + one note per entry),
 * which it does not touch.
 *
 * <p>An item is a {@link Key}: a History entry id, or an Notebook item id for saved requests that have no History
 * entry. {@link #keyFor(Notebook.Saved)} maps an Notebook item that came from History to the History key, so a
 * tag set in History shows up on the same request in Notebook and Site Map, and the other way round.
 *
 * <p>Same persistence style as the other project stores: in-memory model, debounced background write, and
 * {@link #openInBackground} so a project opens without waiting for the database.
 */
public final class TagStore {

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(TagStore.class);

    public enum Kind { HISTORY, NOTEBOOK }

    public record Key(Kind kind, long id) {
    }

    public record TagDef(String name, String colour) {
    }

    public static final int MAX_TAG_LENGTH = 40;
    public static final String DEFAULT_COLOUR = "#8a63d2";
    private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N} _.:/#+-]{1," + MAX_TAG_LENGTH + "}");
    private static final Pattern COLOUR = Pattern.compile("#[0-9a-fA-F]{6}");
    private static final long DEBOUNCE_MS = 200;
    private static final int SCHEMA_VERSION = 1;

    private final Map<String, TagDef> defs = new LinkedHashMap<>();
    private final Map<Key, Set<String>> itemTags = new LinkedHashMap<>();
    private final Set<Key> bookmarks = new HashSet<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Path file;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-tags");
        t.setDaemon(true);
        return t;
    });
    private boolean loaded;
    /** The stored data could not be read: saving would replace it with what this session holds. */
    private volatile boolean unreadable;
    private Future<?> pendingSave;
    private long saveGeneration;

    private TagStore(Path file) {
        this.file = file;
        this.loaded = file == null;
    }

    public static TagStore inMemory() {
        return new TagStore(null);
    }

    public static TagStore openInBackground(Path file) {
        TagStore s = new TagStore(file);
        s.worker.submit(s::loadNow);
        return s;
    }

    public static TagStore open(Path file) {
        TagStore s = new TagStore(file);
        s.loadNow();
        return s;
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

    public static Key history(long entryId) {
        return new Key(Kind.HISTORY, entryId);
    }

    /** History key when the saved request came from History (positive entry id), else its own Notebook key. */
    public static Key keyFor(Notebook.Saved saved) {
        long entryId = saved.entry() == null ? 0 : saved.entry().id();
        return entryId > 0 ? history(entryId) : new Key(Kind.NOTEBOOK, saved.id());
    }

    /** Trimmed and lower-cased, or {@code null} when empty, too long or containing odd characters. */
    public static String normalize(String name) {
        if (name == null) {
            return null;
        }
        String n = name.strip().toLowerCase(Locale.ROOT);
        return NAME.matcher(n).matches() ? n : null;
    }

    // ---- definitions ----

    public synchronized List<TagDef> tags() {
        List<TagDef> out = new ArrayList<>(defs.values());
        out.sort((a, b) -> a.name().compareTo(b.name()));
        return out;
    }

    public synchronized String colour(String name) {
        TagDef d = defs.get(normalize(name));
        return d == null ? DEFAULT_COLOUR : d.colour();
    }

    /** Creates or recolours a tag. @return the normalized name */
    public String define(String name, String colour) {
        String n = normalize(name);
        if (n == null) {
            throw new IllegalArgumentException("Use 1 to " + MAX_TAG_LENGTH + " letters, digits or _ . : / # + - for a tag.");
        }
        String c = colour != null && COLOUR.matcher(colour).matches() ? colour.toLowerCase(Locale.ROOT) : DEFAULT_COLOUR;
        synchronized (this) {
            defs.put(n, new TagDef(n, c));
        }
        changed();
        return n;
    }

    /** Removes a tag definition and every use of it. */
    public boolean deleteTag(String name) {
        String n = normalize(name);
        synchronized (this) {
            if (n == null || defs.remove(n) == null) {
                return false;
            }
            itemTags.values().forEach(set -> set.remove(n));
            itemTags.values().removeIf(Set::isEmpty);
        }
        changed();
        return true;
    }

    // ---- item tags ----

    public synchronized Set<String> tagsOf(Key key) {
        Set<String> s = itemTags.get(key);
        return s == null ? Set.of() : Set.copyOf(new TreeSet<>(s));
    }

    /** Tags an item; a new tag name is defined on the fly with the default colour. */
    public void addTag(Key key, String name) {
        String n = normalize(name);
        if (n == null) {
            throw new IllegalArgumentException("Use 1 to " + MAX_TAG_LENGTH + " letters, digits or _ . : / # + - for a tag.");
        }
        synchronized (this) {
            defs.putIfAbsent(n, new TagDef(n, DEFAULT_COLOUR));
            itemTags.computeIfAbsent(key, k -> new TreeSet<>()).add(n);
        }
        changed();
    }

    public void removeTag(Key key, String name) {
        String n = normalize(name);
        if (n == null) {
            return;     // not a possible tag name
        }
        synchronized (this) {
            Set<String> s = itemTags.get(key);
            if (s == null || !s.remove(n)) {
                return;
            }
            if (s.isEmpty()) {
                itemTags.remove(key);
            }
        }
        changed();
    }

    public synchronized boolean hasTag(Key key, String name) {
        String n = normalize(name);
        Set<String> s = itemTags.get(key);
        return n != null && s != null && s.contains(n);
    }

    /** Every item carrying {@code name}. */
    public synchronized List<Key> itemsWith(String name) {
        String n = normalize(name);
        List<Key> out = new ArrayList<>();
        if (n == null) {
            return out;
        }
        itemTags.forEach((k, s) -> {
            if (s.contains(n)) {
                out.add(k);
            }
        });
        return out;
    }

    // ---- bookmarks ----

    public synchronized boolean isBookmarked(Key key) {
        return bookmarks.contains(key);
    }

    public void setBookmarked(Key key, boolean on) {
        synchronized (this) {
            if (on ? !bookmarks.add(key) : !bookmarks.remove(key)) {
                return;
            }
        }
        changed();
    }

    public void toggleBookmark(Key key) {
        setBookmarked(key, !isBookmarked(key));
    }

    public synchronized boolean isLoaded() {
        return loaded;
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

    public void flush() {
        synchronized (this) {
            if (pendingSave != null) {
                pendingSave.cancel(false);
            }
        }
        try {
            worker.submit(() -> writeNow(-1)).get(15, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort on shutdown
        }
    }

    private void writeNow(long gen) {
        List<TagDef> d;
        Map<Key, Set<String>> it = new LinkedHashMap<>();
        List<Key> bm;
        synchronized (this) {
            if (file == null || !loaded || unreadable || (gen >= 0 && gen != saveGeneration)) {
                return;
            }
            d = new ArrayList<>(defs.values());
            itemTags.forEach((k, v) -> it.put(k, new TreeSet<>(v)));
            bm = new ArrayList<>(bookmarks);
        }
        try (Connection db = connect()) {
            db.setAutoCommit(false);
            try (Statement s = db.createStatement()) {
                s.execute("DELETE FROM item_tags");
                s.execute("DELETE FROM bookmarks");
                s.execute("DELETE FROM tags");
            }
            try (PreparedStatement a = db.prepareStatement("INSERT INTO tags(name, colour) VALUES(?,?)");
                 PreparedStatement b = db.prepareStatement("INSERT INTO item_tags(kind, item_id, tag) VALUES(?,?,?)");
                 PreparedStatement c = db.prepareStatement("INSERT INTO bookmarks(kind, item_id) VALUES(?,?)")) {
                for (TagDef t : d) {
                    a.setString(1, t.name());
                    a.setString(2, t.colour());
                    a.executeUpdate();
                }
                for (Map.Entry<Key, Set<String>> e : it.entrySet()) {
                    for (String tag : e.getValue()) {
                        b.setString(1, e.getKey().kind().name());
                        b.setLong(2, e.getKey().id());
                        b.setString(3, tag);
                        b.executeUpdate();
                    }
                }
                for (Key k : bm) {
                    c.setString(1, k.kind().name());
                    c.setLong(2, k.id());
                    c.executeUpdate();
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
            s.execute("CREATE TABLE IF NOT EXISTS tags(name TEXT PRIMARY KEY, colour TEXT NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS item_tags(kind TEXT NOT NULL, item_id INTEGER NOT NULL, tag TEXT NOT NULL,"
                    + " PRIMARY KEY(kind, item_id, tag))");
            s.execute("CREATE TABLE IF NOT EXISTS bookmarks(kind TEXT NOT NULL, item_id INTEGER NOT NULL, PRIMARY KEY(kind, item_id))");
            try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
                if ((rs.next() ? rs.getInt(1) : 0) < SCHEMA_VERSION) {
                    s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
                }
            }
        } catch (SQLException | RuntimeException e) {
            SqlConnections.closeAfterFailure(db, e);
            throw e;
        }
        return db;
    }

    private void loadNow() {
        Map<String, TagDef> d = new LinkedHashMap<>();
        Map<Key, Set<String>> it = new LinkedHashMap<>();
        Set<Key> bm = new HashSet<>();
        if (file != null && Files.isRegularFile(file)) {
            try (Connection db = connect(); Statement s = db.createStatement()) {
                try (ResultSet rs = s.executeQuery("SELECT name, colour FROM tags")) {
                    while (rs.next()) {
                        d.put(rs.getString(1), new TagDef(rs.getString(1), rs.getString(2)));
                    }
                }
                try (ResultSet rs = s.executeQuery("SELECT kind, item_id, tag FROM item_tags")) {
                    while (rs.next()) {
                        Key k = key(rs.getString(1), rs.getLong(2));
                        if (k != null && d.containsKey(rs.getString(3))) {
                            it.computeIfAbsent(k, x -> new TreeSet<>()).add(rs.getString(3));
                        }
                    }
                }
                try (ResultSet rs = s.executeQuery("SELECT kind, item_id FROM bookmarks")) {
                    while (rs.next()) {
                        Key k = key(rs.getString(1), rs.getLong(2));
                        if (k != null) {
                            bm.add(k);
                        }
                    }
                }
            } catch (SQLException | IOException e) {
                d.clear();
                it.clear();
                bm.clear();
                // start empty, never fail the project open
                unreadable = !SqlConnections.moveAsideIfCorrupt(file, e, LOGGER);
                if (unreadable) {
                    LOGGER.warn("{} could not be read and was left untouched; "
                            + "tags and bookmarks of this session are NOT saved", file, e);
                }
            }
        }
        boolean merged;
        synchronized (this) {
            merged = !defs.isEmpty() || !itemTags.isEmpty() || !bookmarks.isEmpty();
            d.forEach(defs::putIfAbsent);
            it.forEach((k, v) -> itemTags.computeIfAbsent(k, x -> new TreeSet<>()).addAll(v));
            bookmarks.addAll(bm);
            loaded = true;
        }
        hooks.forEach(Runnable::run);
        if (merged) {
            scheduleSave();
        }
    }

    private static Key key(String kind, long id) {
        try {
            return new Key(Kind.valueOf(LegacyNames.tagKind(kind)), id);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
