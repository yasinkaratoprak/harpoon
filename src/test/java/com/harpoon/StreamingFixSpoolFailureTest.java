package com.harpoon;

import com.harpoon.StreamingFixKeepAliveTest.Origin;
import com.harpoon.StreamingFixKeepAliveTest.Response;
import com.harpoon.core.*;
import io.netty.buffer.PooledByteBufAllocator;
import io.netty.util.ResourceLeakDetector;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.*;

import static org.junit.jupiter.api.Assertions.*;

/** A storage problem never damages proxied traffic; History records what it could, flagged incomplete. */
class StreamingFixSpoolFailureTest {
    @TempDir Path dir;
    private Engine engine;
    private final List<Entry> recorded = new CopyOnWriteArrayList<>();
    private int proxy;
    private Origin origin;
    private final CountDownLatch resume = new CountDownLatch(1), midway = new CountDownLatch(1);
    private final List<String> leaks = new CopyOnWriteArrayList<>();
    private Handler leakHandler;
    private ResourceLeakDetector.Level previousLevel;
    static final int MIB = 1024 * 1024;

    @BeforeEach
    void setUp() throws Exception {
        previousLevel = ResourceLeakDetector.getLevel();
        ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.PARANOID);
        leakHandler = new Handler() {
            @Override public void publish(LogRecord r) { if (r.getMessage() != null && r.getMessage().contains("LEAK")) leaks.add(r.getMessage()); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Logger.getLogger("io.netty.util.ResourceLeakDetector").addHandler(leakHandler);
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), recorded::add);
        proxy = StreamingBodiesTest.freePort();
        engine.startProxy("127.0.0.1", proxy);
        origin = new Origin(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), (head, out) -> {
            String path = head.split(" ", 3)[1];
            byte[] body = StreamingFixKeepAliveTest.pattern(MIB);
            if (path.equals("/truncated")) {
                out.write("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.write(body, 0, 1000);
                out.flush();
                return false; // the target dies mid-body
            }
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + MIB + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            if (path.equals("/paused")) {
                out.write(body, 0, 300_000);
                out.flush();
                midway.countDown();
                resume.await(10, TimeUnit.SECONDS);
                out.write(body, 300_000, MIB - 300_000);
            } else {
                out.write(body);
            }
            out.flush();
            return true;
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        resume.countDown();
        origin.close();
        engine.close();
        // Paranoid detection reports a leaked buffer once it is collected and another buffer is allocated.
        for (int i = 0; i < 5; i++) {
            System.gc();
            Thread.sleep(50);
            PooledByteBufAllocator.DEFAULT.buffer(64).release();
        }
        Logger.getLogger("io.netty.util.ResourceLeakDetector").removeHandler(leakHandler);
        ResourceLeakDetector.setLevel(previousLevel);
        assertEquals(List.of(), leaks);
    }

    private Path bodies() { return engine.projectDir().resolve("bodies"); }

    private Response download(String path) throws IOException {
        try (Socket browser = new Socket("127.0.0.1", proxy)) {
            browser.setSoTimeout(15_000);
            browser.getOutputStream().write(("GET http://127.0.0.1:" + origin.server.getLocalPort() + path
                    + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            return StreamingFixKeepAliveTest.read(new BufferedInputStream(browser.getInputStream()));
        }
    }

    private Entry awaitEntry(String path) throws InterruptedException {
        for (long end = System.currentTimeMillis() + 10_000; System.currentTimeMillis() < end; Thread.sleep(20)) {
            for (Entry e : recorded) if (e.path().equals(path)) return e;
        }
        return fail("no History entry for " + path);
    }

    private void assertNothingLeftBehind() throws Exception {
        for (long end = System.currentTimeMillis() + 5_000; System.currentTimeMillis() < end && engine.history.bodies.used() != 0; ) Thread.sleep(20);
        assertEquals(0, engine.history.bodies.used(), "quota reservation released");
        try (var files = Files.list(bodies())) { assertEquals(List.of(), files.toList(), "no spool files"); }
    }

    private static String text(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }

    @Test
    void quotaExhaustedMidDownloadStillDeliversEveryByteAndRecordsAFlaggedEntry() throws Exception {
        engine.history.bodies.configure(65536, 200_000);
        Response r = download("/quota");
        assertTrue(r.head().contains("Content-Length: " + MIB), r.head());
        assertArrayEquals(StreamingFixKeepAliveTest.pattern(MIB), r.body(), "byte-exact download");
        Entry e = awaitEntry("/quota");
        assertEquals(200, e.status());
        assertNull(e.responseBody(), "nothing spooled");
        String res = text(e.response());
        assertTrue(res.startsWith("HTTP/1.1 200 OK\r\n" + BodyStore.INCOMPLETE_HEADER + ": storage error: Body storage disk limit reached"), res.substring(0, 300));
        int originHead = ("HTTP/1.1 200 OK\r\nContent-Length: " + MIB + "\r\n\r\n").length();
        assertTrue(res.contains("preview of the " + (MIB + originHead) + "-byte message"), res.substring(0, 300));
        assertTrue(e.response().length <= BodyStore.PREVIEW_BYTES, "bounded preview");
        assertNothingLeftBehind();
    }

    @Test
    void unwritableBodiesDirectoryStillDeliversEveryByte() throws Exception {
        engine.history.bodies.configure(65536, 8L * MIB);
        // A chmod would not do: writing a spool re-applies owner-only 0700 to bodies/. A plain file in its place cannot be written into.
        Files.delete(bodies());
        Files.write(bodies(), new byte[0]);
        Response r;
        try {
            r = download("/readonly");
        } finally {
            Files.delete(bodies());
            Files.createDirectory(bodies());
        }
        assertArrayEquals(StreamingFixKeepAliveTest.pattern(MIB), r.body());
        Entry e = awaitEntry("/readonly");
        assertEquals(200, e.status());
        assertTrue(text(e.response()).contains(BodyStore.INCOMPLETE_HEADER + ": storage error"), text(e.response()).substring(0, 200));
        assertNothingLeftBehind();
    }

    @Test
    void clearingTheBodyStoreMidStreamStillDeliversAndRecordsNothing() throws Exception {
        // The store-level clear (HistoryStore.executeClear -> BodyStore.clear). Engine's "Clear history" also
        // cancels live streams first, by design; this checks that the store side alone never breaks the download.
        engine.history.bodies.configure(65536, 8L * MIB);
        CompletableFuture<Response> r = CompletableFuture.supplyAsync(() -> {
            try { return download("/paused"); } catch (IOException ex) { throw new CompletionException(ex); }
        });
        assertTrue(midway.await(10, TimeUnit.SECONDS));
        for (long end = System.currentTimeMillis() + 5_000; engine.history.bodies.used() == 0 && System.currentTimeMillis() < end; ) Thread.sleep(10);
        assertTrue(engine.history.bodies.used() > 0, "the stream is spooling");
        engine.history.bodies.clear();
        resume.countDown();
        assertArrayEquals(StreamingFixKeepAliveTest.pattern(MIB), r.get(15, TimeUnit.SECONDS).body());
        Thread.sleep(500);
        assertTrue(recorded.stream().noneMatch(e -> e.path().equals("/paused")), "a clear cannot bring the exchange back");
        assertNothingLeftBehind();
    }

    @Test
    void targetDyingAfterTheHeadStillLeavesAFlaggedEntry() throws Exception {
        Response r;
        try (Socket browser = new Socket("127.0.0.1", proxy)) {
            browser.setSoTimeout(15_000);
            browser.getOutputStream().write(("GET http://127.0.0.1:" + origin.server.getLocalPort()
                    + "/truncated HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            InputStream in = browser.getInputStream();
            String head = StreamingBodiesTest.readHead(in);
            r = new Response(head, in.readAllBytes());
        }
        assertEquals(1000, r.body().length, "the client sees the truncation (connection closed)");
        Entry e = awaitEntry("/truncated");
        assertEquals(200, e.status());
        String res = text(e.response());
        assertTrue(res.contains(BodyStore.INCOMPLETE_HEADER + ": response not received completely"), res.substring(0, 200));
        assertNothingLeftBehind();
    }

    @Test
    void orphanChunkFilesFromACrashedCaptureAreRemovedAtOpen() throws Exception {
        Path project = dir.resolve("crashed");
        Path spool = Files.createDirectories(project.resolve("bodies"));
        String kept = UUID.randomUUID().toString(), orphan = UUID.randomUUID().toString();
        Files.write(spool.resolve(kept + ".wire"), new byte[100]);
        Files.write(spool.resolve(kept + ".chunks"), new byte[16]);
        Files.write(spool.resolve(orphan + ".part"), new byte[10]);
        Files.write(spool.resolve(orphan + ".chunks"), new byte[8]);
        BodyStore store = new BodyStore(project);
        assertTrue(Files.exists(spool.resolve(kept + ".wire")) && Files.exists(spool.resolve(kept + ".chunks")));
        assertFalse(Files.exists(spool.resolve(orphan + ".part")) || Files.exists(spool.resolve(orphan + ".chunks")));
        assertEquals(116, store.used());
    }
}
