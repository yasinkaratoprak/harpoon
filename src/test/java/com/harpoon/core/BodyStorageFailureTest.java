package com.harpoon.core;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BodyStorageFailureTest {

    private static final int LARGE = 2 * 1024 * 1024;

    @TempDir
    Path dir;

    private List<Path> bodies() throws IOException {
        try (var files = Files.list(dir.resolve("bodies"))) {
            return files.toList();
        }
    }

    private Entry large(BodyStore store) throws IOException {
        BodyStore.Stored body = store.store(new byte[LARGE]);
        return new Entry(0, 1, false, "a.example", 80, "GET", "/", 200, "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                body.preview(), 1, null, body.reference());
    }

    @Test
    void oneFileThatCannotBeDeletedDoesNotStopTheClear() throws Exception {
        BodyStore store = new BodyStore(dir);
        for (int i = 0; i < 6; i++) {
            store.store(new byte[LARGE]);
        }
        // Like a file another program has open on Windows: deleting it fails.
        Path stuck = Files.createDirectory(dir.resolve("bodies/00000000-0000-0000-0000-000000000000.wire"));
        Files.writeString(stuck.resolve("x"), "x");
        store.clear();
        assertEquals(List.of(stuck), bodies());
        assertTrue(store.used() < LARGE, "used: " + store.used());
    }

    @Test
    void aCaptureWhoseFileCannotBeClosedGivesItsSpaceBack() throws Exception {
        BodyStore store = new BodyStore(dir);
        BodyStore.Capture capture = store.capture();
        capture.append(new byte[LARGE]);
        var out = BodyStore.Capture.class.getDeclaredField("out");
        out.setAccessible(true);
        OutputStream real = (OutputStream) out.get(capture);
        out.set(capture, new FilterOutputStream(real) {
            @Override
            public void close() throws IOException {
                super.close();
                throw new IOException("No space left on device");
            }
        });
        assertThrows(IOException.class, capture::close);
        assertEquals(0, store.used());
        assertEquals(List.of(), bodies());
    }

    @Test
    void loadingAProjectWithoutItsBodyFilesFailsInsteadOfWaitingForever() throws Exception {
        try (HistoryStore history = new HistoryStore(dir.resolve("history.db"))) {
            history.add(large(history.bodies), null);
            history.count(null).get(10, TimeUnit.SECONDS);
            for (Path p : bodies()) {
                Files.delete(p);
            }
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThrows(SQLException.class, history::loadAll));
        }
    }

    @Test
    void aReadQueuedBeforeAClearReturnsTheCompleteEntry() throws Exception {
        try (HistoryStore history = new HistoryStore(dir.resolve("history.db"))) {
            history.add(large(history.bodies), null);
            history.count(null).get(10, TimeUnit.SECONDS);
            var writer = HistoryStore.class.getDeclaredField("writer");
            writer.setAccessible(true);
            CountDownLatch gate = new CountDownLatch(1);
            ((ExecutorService) writer.get(history)).submit(() -> gate.await(20, TimeUnit.SECONDS));
            var one = history.get(1);
            var page = history.pageNewest(Long.MAX_VALUE, 10, null, true);
            var cleared = history.clearAsync();
            gate.countDown();
            assertArrayEquals(new byte[LARGE], one.get(20, TimeUnit.SECONDS).response());
            assertEquals(LARGE, page.get(20, TimeUnit.SECONDS).getFirst().response().length);
            cleared.get(20, TimeUnit.SECONDS);
            assertFalse(bodies().stream().anyMatch(Files::exists));
        }
    }

    @Test
    void aCollectorBehindAPathPrefixIsReachedThere() throws Exception {
        List<String> paths = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            paths.add(exchange.getRequestURI().getPath());
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            for (String end : List.of("", "/", "//")) {
                RemoteOobClient client = new RemoteOobClient("oob.example", "http://127.0.0.1:" + server.getAddress().getPort() + "/oob" + end, "k");
                try {
                    client.start();
                } finally {
                    client.stop();
                }
            }
        } finally {
            server.stop(0);
        }
        assertFalse(paths.isEmpty());
        assertTrue(paths.stream().allMatch(p -> p.startsWith("/oob/api/")), paths.toString());
    }

    @Test
    void theSchemeOfACollectorMayBeUpperCase() {
        RemoteOobClient client = new RemoteOobClient("oob.example", "HTTPS://oob.example", "k");
        assertEquals(443, client.httpPort());
        assertTrue(client.httpUrl(null, "t").startsWith("https://"), client.httpUrl(null, "t"));
    }
}
