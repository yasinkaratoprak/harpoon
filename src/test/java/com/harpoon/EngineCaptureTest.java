package com.harpoon;

import com.harpoon.core.CapturePolicy;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Gerçek bir {@link Engine} + proxy üzerinden, kayıt politikasının History'ye yazmayı gerçekten kapıladığını
 * doğrular: hedef her durumda yanıt verir, yalnızca kayıt değişir. Aynı host ("127.0.0.1"), kapsam kuralları
 * değiştirilerek kapsam içi/dışı yapılır (DNS ya da çoklu adres bağımlılığı yok).
 */
class EngineCaptureTest {

    @TempDir
    Path dir;

    private Engine engine;
    private HttpServer origin;
    private int originPort;
    private int proxyPort;

    @BeforeEach
    void setUp() throws Exception {
        origin = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        origin.createContext("/", exchange -> {
            byte[] body = "ok".getBytes(StandardCharsets.ISO_8859_1);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        origin.start();
        originPort = origin.getAddress().getPort();
        engine = openEngine();
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        origin.stop(0);
    }

    private Engine openEngine() throws Exception {
        Engine e = new Engine(dir.resolve("global"), dir.resolve("project"), x -> { });
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            proxyPort = probe.getLocalPort();
        }
        e.startProxy("127.0.0.1", proxyPort);
        return e;
    }

    @Test
    void defaultModeRecordsEveryRequestEvenWithAnEmptyScope() throws Exception {
        assertEquals(CapturePolicy.Mode.ALL, engine.capture.mode());
        assertTrue(engine.scope.isEmpty());
        assertServed(get("/a"));
        assertServed(get("/b"));
        assertRecorded(List.of("/a", "/b"));
    }

    @Test
    void inScopeOnlyDoesNotRecordOutOfScopeRequestsButStillServesThem() throws Exception {
        engine.capture.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        engine.scope.add("127.0.0.1");
        assertServed(get("/in-scope"));

        engine.scope.remove("127.0.0.1");
        engine.scope.add("example.com");           // 127.0.0.1 is now out of scope
        assertServed(get("/out-of-scope"));        // the browser still gets its response

        engine.capture.setMode(CapturePolicy.Mode.ALL);   // regression: "record all" writes it again, no restart
        assertServed(get("/record-all"));

        assertRecorded(List.of("/in-scope", "/record-all"));
    }

    @Test
    void inScopeOnlyWithAnEmptyScopeRecordsNothing() throws Exception {
        engine.capture.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        assertServed(get("/nothing"));

        engine.capture.setMode(CapturePolicy.Mode.ALL);
        assertServed(get("/sentinel"));

        assertRecorded(List.of("/sentinel"));
    }

    @Test
    void captureModeSurvivesReopeningTheProject() throws Exception {
        engine.capture.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        engine.close();
        engine = openEngine();
        assertEquals(CapturePolicy.Mode.IN_SCOPE_ONLY, engine.capture.mode());
    }

    // ---- yardımcılar ----

    /** Proxy üzerinden mutlak-biçimli bir GET gönderir ve ham yanıtı döner. */
    private String get(String path) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", proxyPort)) {
            socket.setSoTimeout(10_000);
            String request = "GET http://127.0.0.1:" + originPort + path + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + originPort + "\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    private static void assertServed(String response) {
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.endsWith("ok"), response);
    }

    /** History yazımı arka planda olduğundan beklenen yol listesine ulaşılana kadar yoklar, sonra tam eşitliği doğrular. */
    private void assertRecorded(List<String> expectedPaths) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000;
        List<String> paths = recordedPaths();
        while (!paths.equals(expectedPaths) && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
            paths = recordedPaths();
        }
        assertEquals(expectedPaths, paths);
    }

    private List<String> recordedPaths() throws Exception {
        return engine.history.loadAll().stream().map(Entry::path).toList();
    }
}
