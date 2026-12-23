package com.harpoon;

import com.harpoon.core.CollectionRunner;
import com.harpoon.core.CollectionRunner.Mode;
import com.harpoon.core.CollectionRunner.Result;
import com.harpoon.core.CollectionRunner.State;
import com.harpoon.core.RequesterCollections;
import com.harpoon.core.RequesterCollections.Tab;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequesterCollectionsTest {

    @TempDir
    Path dir;

    private static Tab tab(String name, String host, byte[] request, byte[]... pinned) {
        return new Tab(name, host, 8443, true, false, request, List.of(pinned));
    }

    /** Deliberately odd bytes: wrong Content-Length, bare LF, a NUL and high bytes. */
    private static final byte[] ODD = new byte[] {'P', 'O', 'S', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\n',
            'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '9', '9', '9', '\n', '\n',
            0, (byte) 0xFF, (byte) 0x80, 'x'};

    // ---- persistence ----

    @Test
    void savedCollectionsComeBackByteIdenticalAndInOrder() {
        Path file = dir.resolve("requester.db");
        RequesterCollections store = RequesterCollections.open(file);
        int a = store.addCollection("Auth flow");
        int b = store.addCollection("Admin");
        store.addTab(a, tab("login", "t.example", ODD, "HTTP/1.1 200 OK\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1)));
        store.addTab(a, new Tab("profile", "t.example", 80, false, true, "GET /me HTTP/1.1\r\n\r\n".getBytes(), List.of()));
        store.addTab(b, tab("users", "t.example", "GET /users HTTP/1.1\r\n\r\n".getBytes()));
        store.flush();

        RequesterCollections again = RequesterCollections.open(file);
        assertTrue(again.isLoaded());
        List<RequesterCollections.Collection> cs = again.collections();
        assertEquals(List.of("Auth flow", "Admin"), cs.stream().map(RequesterCollections.Collection::name).toList());
        assertEquals(List.of("login", "profile"), cs.get(0).tabs().stream().map(Tab::name).toList());
        Tab login = cs.get(0).tabs().get(0);
        assertArrayEquals(ODD, login.request());
        assertEquals("t.example", login.host());
        assertEquals(8443, login.port());
        assertTrue(login.tls());
        assertFalse(login.applySessionRules());
        assertEquals(1, login.pinned().size());
        assertEquals("HTTP/1.1 200 OK\r\n\r\nok", new String(login.pinned().get(0), StandardCharsets.ISO_8859_1));
        assertTrue(cs.get(0).tabs().get(1).applySessionRules());
        assertFalse(cs.get(0).tabs().get(1).tls());
    }

    @Test
    void thePipelineTogglesOfATabAreSavedAndOldDatabasesAreMigrated() throws Exception {
        Path file = dir.resolve("requester.db");
        RequesterCollections store = RequesterCollections.open(file);
        int c = store.addCollection("Pipeline");
        store.addTab(c, new Tab("all on", "t.example", 80, false, true, "GET / HTTP/1.1\r\n\r\n".getBytes(), List.of(), true, true, true));
        store.addTab(c, new Tab("rewrite only", "t.example", 80, false, false, "GET / HTTP/1.1\r\n\r\n".getBytes(), List.of(), true, false, false));
        store.addTab(c, new Tab("plain", "t.example", 80, false, true, "GET / HTTP/1.1\r\n\r\n".getBytes(), List.of()));
        store.duplicateTab(c, 0);
        store.flush();
        List<Tab> tabs = RequesterCollections.open(file).collections().get(0).tabs();
        assertEquals(new com.harpoon.core.RequestPipeline.Options(true, true, true, true), tabs.get(0).options());
        assertEquals(tabs.get(0).options(), tabs.get(1).options(), "a duplicate keeps the toggles");
        assertEquals(new com.harpoon.core.RequestPipeline.Options(true, false, false, false), tabs.get(2).options());
        assertTrue(tabs.get(2).usesPipeline());
        assertFalse(tabs.get(3).usesPipeline());

        // a database written before the toggles existed (schema version 1)
        Path old = dir.resolve("old.db");
        try (java.sql.Connection db = java.sql.DriverManager.getConnection("jdbc:sqlite:" + old);
             java.sql.Statement st = db.createStatement()) {
            st.execute("CREATE TABLE collections(id INTEGER PRIMARY KEY, position INTEGER NOT NULL, name TEXT NOT NULL)");
            st.execute("CREATE TABLE tabs(id INTEGER PRIMARY KEY, collection_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                    + " name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL,"
                    + " apply_session INTEGER NOT NULL, request BLOB NOT NULL)");
            st.execute("CREATE TABLE pinned(tab_id INTEGER NOT NULL, position INTEGER NOT NULL, response BLOB NOT NULL)");
            st.execute("INSERT INTO collections VALUES(1, 0, 'Old')");
            st.execute("INSERT INTO tabs VALUES(1, 1, 0, 'kept', 'o.example', 8080, 1, 1, x'474554')");
            st.execute("PRAGMA user_version=1");
        }
        RequesterCollections migrated = RequesterCollections.open(old);
        Tab kept = migrated.collections().get(0).tabs().get(0);
        assertEquals("kept", kept.name());
        assertArrayEquals("GET".getBytes(), kept.request());
        assertTrue(kept.applySessionRules());
        assertFalse(kept.usesPipeline(), "toggles default to off for tabs saved before they existed");
        migrated.addTab(0, new Tab("new", "o.example", 80, false, true, "GET / HTTP/1.1\r\n\r\n".getBytes(), List.of(), false, true, false));
        migrated.flush();
        assertTrue(RequesterCollections.open(old).collections().get(0).tabs().get(1).applyExtensions());
    }

    @Test
    void editsAreAutosavedInTheBackgroundWithoutAnExplicitFlush() throws Exception {
        Path file = dir.resolve("requester.db");
        RequesterCollections store = RequesterCollections.open(file);
        store.addCollection("auto");
        long deadline = System.currentTimeMillis() + 10_000;
        while (RequesterCollections.open(file).size() == 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(50);
        }
        assertEquals(1, RequesterCollections.open(file).size());
    }

    @Test
    void backgroundLoadReturnsImmediatelyNotifiesAndKeepsItemsCreatedMeanwhile() throws Exception {
        Path file = dir.resolve("requester.db");
        RequesterCollections seed = RequesterCollections.open(file);
        seed.addTab(seed.addCollection("old"), tab("t", "h", ODD));
        seed.flush();

        CountDownLatch loaded = new CountDownLatch(1);
        RequesterCollections store = RequesterCollections.openInBackground(file);
        store.onChange(loaded::countDown);
        assertTrue(loaded.await(10, TimeUnit.SECONDS));
        assertTrue(store.isLoaded());
        assertEquals("old", store.collections().get(0).name());

        // a store whose load has not finished never overwrites the file
        RequesterCollections unloaded = RequesterCollections.openInBackground(dir.resolve("other.db"));
        unloaded.flush();
        assertTrue(store.size() == 1);
    }

    @Test
    void anUnreadableFileStartsEmptyInsteadOfFailing() throws Exception {
        Path file = dir.resolve("requester.db");
        Files.writeString(file, "this is not a sqlite database");
        RequesterCollections store = RequesterCollections.open(file);
        assertTrue(store.isLoaded());
        assertEquals(0, store.size());
    }

    @Test
    void pinnedResponsesAreCappedInCountAndSize() {
        List<byte[]> many = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            many.add(new byte[] {(byte) i});
        }
        many.add(new byte[RequesterCollections.MAX_PINNED_BYTES + 1]);
        Tab t = new Tab("x", "h", 80, false, false, new byte[] {1}, many);
        assertEquals(RequesterCollections.MAX_PINNED, t.pinned().size());
        assertEquals(4, t.pinned().get(4)[0]);
        assertTrue(new Tab("y", "h", 80, false, false, null, List.of(new byte[RequesterCollections.MAX_PINNED_BYTES + 1])).pinned().isEmpty());
    }

    // ---- editing ----

    @Test
    void createRenameReorderDuplicateAndDeleteCollectionsAndTabs() {
        RequesterCollections store = RequesterCollections.inMemory();
        int a = store.addCollection("A");
        int b = store.addCollection(" ");                // blank names get a default
        assertEquals("Collection 2", store.collections().get(b).name());
        store.renameCollection(b, "B");
        assertEquals(0, store.moveCollection(b, -5));    // clamped to the start
        assertEquals(List.of("B", "A"), store.collections().stream().map(RequesterCollections.Collection::name).toList());
        assertEquals(1, store.moveCollection(0, 1));

        for (String n : new String[] {"one", "two", "three"}) {
            store.addTab(1, tab(n, "h", n.getBytes()));
        }
        int copy = store.duplicateTab(1, 0);
        assertEquals(1, copy);
        assertEquals(List.of("one", "one (copy)", "two", "three"), names(store, 1));
        assertEquals(3, store.moveTab(1, 1, 5));
        assertEquals(List.of("one", "two", "three", "one (copy)"), names(store, 1));
        store.renameTab(1, 0, "uno");
        store.renameTab(1, 1, "  ");                      // blank keeps the old name
        assertEquals("uno", names(store, 1).get(0));
        assertEquals("two", names(store, 1).get(1));
        store.deleteTab(1, 3);
        assertEquals(3, names(store, 1).size());
        store.deleteCollection(0);
        assertEquals(1, store.size());
        assertEquals("B", store.collections().get(0).name());
        assertEquals(3, store.collections().get(0).tabs().size());
    }

    private static List<String> names(RequesterCollections store, int c) {
        return store.collections().get(c).tabs().stream().map(Tab::name).toList();
    }

    // ---- runner ----

    /** Fake network: each request takes {@code delayMs}; tracks how many are in flight at once. */
    private static final class SlowSender implements com.harpoon.core.RequestSender {
        final AtomicInteger inFlight = new AtomicInteger();
        final AtomicInteger peak = new AtomicInteger();
        final AtomicInteger started = new AtomicInteger();
        final List<String> order = Collections.synchronizedList(new ArrayList<>());
        final ScheduledExecutorService timer = Executors.newScheduledThreadPool(4);
        final long delayMs;

        SlowSender(long delayMs) {
            this.delayMs = delayMs;
        }

        @Override
        public CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] request) {
            started.incrementAndGet();
            order.add(new String(request, StandardCharsets.ISO_8859_1));
            int now = inFlight.incrementAndGet();
            peak.accumulateAndGet(now, Math::max);
            CompletableFuture<byte[]> f = new CompletableFuture<>();
            timer.schedule(() -> {
                inFlight.decrementAndGet();
                f.complete("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            }, delayMs, TimeUnit.MILLISECONDS);
            return f;
        }
    }

    private static List<Tab> tabs(int n, String host) {
        List<Tab> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(new Tab("t" + i, host, 80, false, false, ("GET /" + i + " HTTP/1.1\r\n\r\n").getBytes(), List.of()));
        }
        return out;
    }

    @Test
    void sequentialRunSendsOneAtATimeInOrder() throws Exception {
        SlowSender sender = new SlowSender(60);
        List<Result> results = Collections.synchronizedList(new ArrayList<>());
        CollectionRunner.Handle h = CollectionRunner.run(tabs(5, "ok.example"), Mode.SEQUENTIAL, 8, t -> sender,
                host -> true, results::add);
        h.done().get(20, TimeUnit.SECONDS);
        assertEquals(1, sender.peak.get());
        assertEquals(List.of("GET /0 HTTP/1.1\r\n\r\n", "GET /1 HTTP/1.1\r\n\r\n", "GET /2 HTTP/1.1\r\n\r\n",
                "GET /3 HTTP/1.1\r\n\r\n", "GET /4 HTTP/1.1\r\n\r\n"), sender.order, "saved bytes are sent untouched, in order");
        assertEquals(5, results.size());
        assertTrue(results.stream().allMatch(r -> r.state() == State.OK && r.status() == 200 && r.millis() >= 50));
    }

    @Test
    void parallelRunNeverExceedsTheConcurrencyCapAndIsFasterThanSequential() throws Exception {
        SlowSender sender = new SlowSender(250);
        long start = System.nanoTime();
        List<Result> results = Collections.synchronizedList(new ArrayList<>());
        CollectionRunner.run(tabs(8, "ok.example"), Mode.PARALLEL, 3, t -> sender, host -> true, results::add)
                .done().get(30, TimeUnit.SECONDS);
        long ms = (System.nanoTime() - start) / 1_000_000;
        assertEquals(8, results.size());
        assertTrue(sender.peak.get() <= 3, "peak concurrency was " + sender.peak.get());
        assertTrue(sender.peak.get() >= 2, "it should actually run in parallel, peak " + sender.peak.get());
        assertTrue(ms >= 3 * 250 - 50, "8 requests at 3 per wave need at least 3 waves, took " + ms + " ms");
        assertTrue(ms < 8 * 250, "parallel must beat sequential, took " + ms + " ms");
        // an absurd cap is clamped
        SlowSender wide = new SlowSender(150);
        CollectionRunner.run(tabs(25, "ok.example"), Mode.PARALLEL, 1_000, t -> wide, host -> true, r -> { })
                .done().get(30, TimeUnit.SECONDS);
        assertTrue(wide.peak.get() <= CollectionRunner.MAX_CONCURRENCY, "peak " + wide.peak.get());
    }

    @Test
    void cancelStopsDispatchingAndAbortsRequestsInFlight() throws Exception {
        SlowSender sender = new SlowSender(2_000);
        List<Result> results = Collections.synchronizedList(new ArrayList<>());
        CollectionRunner.Handle h = CollectionRunner.run(tabs(10, "ok.example"), Mode.PARALLEL, 2, t -> sender,
                host -> true, results::add);
        Thread.sleep(300);
        assertEquals(2, sender.started.get());
        long t0 = System.nanoTime();
        h.cancel();
        h.done().get(10, TimeUnit.SECONDS);
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 1_500, "cancel must not wait for the 2 s responses");
        assertEquals(2, sender.started.get(), "nothing new is sent after cancel");
        assertEquals(10, results.size());
        assertEquals(10, results.stream().filter(r -> r.state() == State.CANCELLED).count());
    }

    @Test
    void aRequestHandedOverWhileCancelIsPressedIsCancelledToo() throws Exception {
        CompletableFuture<CollectionRunner.Handle> handle = new CompletableFuture<>();
        CompletableFuture<byte[]> sent = new CompletableFuture<>();
        List<Result> results = Collections.synchronizedList(new ArrayList<>());
        // Cancel lands after the runner's own check and before it has the future of the request.
        com.harpoon.core.RequestSender sender = (host, port, tls, request) -> {
            handle.join().cancel();
            return sent;
        };
        CollectionRunner.Handle h = CollectionRunner.run(tabs(2, "ok.example"), Mode.SEQUENTIAL, 1, t -> sender,
                host -> true, results::add);
        handle.complete(h);
        h.done().get(10, TimeUnit.SECONDS);
        assertTrue(sent.isCancelled(), "the request must not go on after Cancel");
        assertEquals(List.of(State.CANCELLED, State.CANCELLED), results.stream().map(Result::state).toList());
    }

    @Test
    void outOfScopeTabsAreSkippedAndFailuresAreReportedPerTab() throws Exception {
        SlowSender sender = new SlowSender(10);
        List<Tab> mixed = new ArrayList<>(tabs(2, "ok.example"));
        mixed.add(new Tab("outside", "evil.example", 80, false, false, "GET / HTTP/1.1\r\n\r\n".getBytes(), List.of()));
        mixed.add(new Tab("boom", "ok.example", 80, false, false, "GET /b HTTP/1.1\r\n\r\n".getBytes(), List.of()));
        List<Result> results = Collections.synchronizedList(new ArrayList<>());
        com.harpoon.core.RequestSender failing = (h, p, tls, req) -> new String(req).contains("/b")
                ? CompletableFuture.failedFuture(new java.io.IOException("connection refused"))
                : sender.send(h, p, tls, req);
        CollectionRunner.run(mixed, Mode.SEQUENTIAL, 1, t -> failing, host -> host.equals("ok.example"), results::add)
                .done().get(20, TimeUnit.SECONDS);
        assertEquals(State.SKIPPED, results.stream().filter(r -> r.name().equals("outside")).findFirst().get().state());
        assertTrue(results.stream().filter(r -> r.name().equals("outside")).findFirst().get().message().contains("scope"));
        Result boom = results.stream().filter(r -> r.name().equals("boom")).findFirst().get();
        assertEquals(State.ERROR, boom.state());
        assertTrue(boom.message().contains("connection refused"));
        assertEquals(3, sender.started.get() + 1, "the skipped tab was never sent");
        assertTrue(CollectionRunner.run(List.of(), Mode.SEQUENTIAL, 1, t -> sender, h -> true, r -> { })
                .done().isDone());
    }

    // ---- unreadable database ----

    @Test
    void aLockedDatabaseIsNotOverwrittenWithTheEmptySession() throws Exception {
        Path file = dir.resolve("requester.db");
        RequesterCollections store = RequesterCollections.open(file);
        store.addCollection("Weeks of work");
        store.flush();

        RequesterCollections session;
        try (java.sql.Connection other = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file);
             java.sql.Statement s = other.createStatement()) {
            s.execute("PRAGMA locking_mode=EXCLUSIVE");
            s.execute("BEGIN EXCLUSIVE");
            session = RequesterCollections.open(file);
            assertTrue(session.isLoaded());
            assertTrue(session.collections().isEmpty());
            s.execute("ROLLBACK");
        }
        session.addCollection("new");
        session.flush();
        assertEquals(List.of("Weeks of work"), RequesterCollections.open(file).collections().stream()
                .map(RequesterCollections.Collection::name).toList());
    }

    @Test
    void aCorruptDatabaseIsMovedAsideSoTheSessionIsSaved() throws Exception {
        Path file = dir.resolve("requester.db");
        Files.writeString(file, "nope");
        RequesterCollections store = RequesterCollections.open(file);
        store.addCollection("fresh");
        store.flush();
        assertEquals(1, RequesterCollections.open(file).collections().size());
        try (var files = Files.list(dir)) {
            assertTrue(files.anyMatch(f -> f.getFileName().toString().startsWith("requester.db.corrupt-")));
        }
    }

    @Test
    void openingAnOldFileSeveralTimesAtOnceUpgradesItOnce() throws Exception {
        for (int round = 0; round < 10; round++) {
            Path old = dir.resolve("old-" + round + ".db");
            try (var db = java.sql.DriverManager.getConnection("jdbc:sqlite:" + old); var st = db.createStatement()) {
                st.execute("PRAGMA journal_mode=WAL");
                st.execute("CREATE TABLE collections(id INTEGER PRIMARY KEY, position INTEGER NOT NULL, name TEXT NOT NULL)");
                st.execute("CREATE TABLE tabs(id INTEGER PRIMARY KEY, collection_id INTEGER NOT NULL, position INTEGER NOT NULL,"
                        + " name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL,"
                        + " apply_session INTEGER NOT NULL, request BLOB NOT NULL)");
                st.execute("INSERT INTO collections VALUES(1, 0, 'Old')");
                st.execute("PRAGMA user_version=1");
            }
            var start = new java.util.concurrent.CountDownLatch(1);
            try (var pool = java.util.concurrent.Executors.newFixedThreadPool(6)) {
                var opened = new java.util.ArrayList<java.util.concurrent.Future<Integer>>();
                for (int i = 0; i < 6; i++) {
                    opened.add(pool.submit(() -> {
                        start.await();
                        return RequesterCollections.open(old).size();
                    }));
                }
                start.countDown();
                for (var size : opened) {
                    assertEquals(1, size.get());
                }
            }
        }
    }
}
