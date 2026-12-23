package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.OobApiKeyStore;
import com.harpoon.core.OobBackend;
import com.harpoon.core.OobEvent;
import com.harpoon.core.OobServer;
import com.harpoon.core.RemoteOobClient;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression coverage for the remote OOB collector feature: {@link OobEvent} wire codec, the
 * parametrized DNS answer IP (+ silent fallback), the bearer-protected {@code /api/*} endpoints,
 * {@link OobServer#enableRemoteApi} lifecycle, the {@link RemoteOobClient} happy path + error
 * paths, and {@link ActiveScanner}'s {@code Supplier<OobBackend>} freshness. Everything runs on
 * free loopback ports; no external network is used.
 */
class OobRemoteQaTest {

    private static final HttpClient HC = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();

    // ---------- OobEvent.toLine / fromLine ----------

    @Test
    void eventCodecRoundTripsTabsNewlinesBackslashesAndEmpties() {
        assertRoundTrip(new OobEvent("a\tb", "dns\tx", "1.2.3.4", 123L, "detail\twith\ttabs"));
        assertRoundTrip(new OobEvent("tok", "http", "::1", 999L, "line1\nline2\r\nline3"));
        assertRoundTrip(new OobEvent("t\\ok", "ht\\tp", "host\\", 42L, "a\\b\\\\c\\"));
        assertRoundTrip(new OobEvent("", "", "", 0L, ""));
        assertRoundTrip(new OobEvent("x\\ty", "\\n", "\\\\", 7L, "end\\"));
    }

    @Test
    void encodedLineNeverContainsRealNewlineSoMultiRecordWireSurvives() {
        OobEvent e1 = new OobEvent("t1", "dns", "1.1.1.1", 1L, "q\twith\ntab-and-newline");
        OobEvent e2 = new OobEvent("t2", "http", "2.2.2.2", 2L, "plain");
        assertFalse(e1.toLine().contains("\n"), "escaped line must not contain a real newline");
        String body = e1.toLine() + "\n" + e2.toLine();
        List<OobEvent> parsed = body.lines().map(OobEvent::fromLine).filter(x -> x != null).toList();
        assertEquals(2, parsed.size());
        assertEquals(e1.detail(), parsed.get(0).detail());
        assertEquals(e2.token(), parsed.get(1).token());
    }

    @Test
    void fromLineReturnsNullForMalformedLinesInsteadOfThrowing() {
        assertNull(OobEvent.fromLine(""));
        assertNull(OobEvent.fromLine("a\tb\tc"));
        assertNull(OobEvent.fromLine("a\tb\tc\t123"));
        assertNull(OobEvent.fromLine("a\tb\tc\tNOTNUM\te"));
        assertNotNull(OobEvent.fromLine("a\tb\tc\t123\te"));
    }

    private static void assertRoundTrip(OobEvent e) {
        OobEvent back = OobEvent.fromLine(e.toLine());
        assertNotNull(back);
        assertEquals(e, back);
    }

    // ---------- OobApiKeyStore ----------

    @Test
    void apiKeyStoreSavesLoadsAndRestrictsPermissions() throws Exception {
        Path dir = Files.createTempDirectory("qa-oob-keystore");
        Path f = OobApiKeyStore.file(dir);
        assertEquals("", OobApiKeyStore.load(dir));
        OobApiKeyStore.save(dir, "super-secret-key-123");
        assertEquals("super-secret-key-123", OobApiKeyStore.load(dir));
        try {
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(f));
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX FS: skip
        }
        OobApiKeyStore.save(dir, "");
        assertFalse(Files.exists(f), "empty key must delete the file");
        assertEquals("", OobApiKeyStore.load(dir));
    }

    // ---------- enableRemoteApi lifecycle ----------

    @Test
    void enableRemoteApiRejectsBlankAndMustPrecedeStart() throws Exception {
        OobServer s = new OobServer("oob.test.local", freeUdp(), freeTcp());
        assertThrows(IllegalArgumentException.class, () -> s.enableRemoteApi(null));
        assertThrows(IllegalArgumentException.class, () -> s.enableRemoteApi("  "));

        OobServer started = new OobServer("oob.test.local", freeUdp(), freeTcp());
        started.start();
        try {
            assertThrows(IllegalStateException.class, () -> started.enableRemoteApi("k"));
        } finally {
            started.stop();
        }
    }

    @Test
    void localModeDoesNotRegisterApiContext() throws Exception {
        int httpPort = freeTcp();
        OobServer local = new OobServer("oob.test.local", freeUdp(), httpPort);
        assertFalse(local.remoteApiEnabled());
        local.start();
        try {
            assertEquals(404, http("GET", "http://127.0.0.1:" + httpPort + "/api/health", "any").statusCode());
            assertEquals(200, http("GET", "http://127.0.0.1:" + httpPort + "/oob/xyz", null).statusCode());
        } finally {
            local.stop();
        }
    }

    // ---------- /api auth matrix ----------

    @Test
    void apiRequiresBearerKeyAndAuthorizesBeforeRouting() throws Exception {
        String key = "test-key-123";
        int httpPort = freeTcp();
        OobServer server = new OobServer("oob.test.local", freeUdp(), httpPort, "10.11.12.13");
        server.enableRemoteApi(key);
        server.start();
        String base = "http://127.0.0.1:" + httpPort;
        try {
            assertEquals(401, http("GET", base + "/api/health", null).statusCode());
            assertEquals(401, http("GET", base + "/api/health", "wrong").statusCode());
            assertEquals(200, http("GET", base + "/api/health", key).statusCode());
            assertEquals(404, http("POST", base + "/api/health", key).statusCode());
            assertEquals(404, http("PUT", base + "/api/events", key).statusCode());
            assertEquals(404, http("GET", base + "/api/nope", key).statusCode());
            // auth is checked before routing: even unknown paths are 401 without a key (no info leak)
            assertEquals(401, http("GET", base + "/api/nope", null).statusCode());
        } finally {
            server.stop();
        }
    }

    // ---------- DNS answer IP parametrization ----------

    @Test
    void dnsAnswersConfiguredIpv4() throws Exception {
        assertDnsAnswer("203.0.113.9", "203.0.113.9");
        assertDnsAnswer("10.20.30.40", "10.20.30.40");
    }

    @Test
    void dnsSilentlyFallsBackToLoopbackOnInvalidIpAndKeepsServing() throws Exception {
        assertDnsAnswer("not-an-ip", "127.0.0.1");
        assertDnsAnswer("999.999.999.999", "127.0.0.1");
        assertDnsAnswer("", "127.0.0.1");
        assertDnsAnswer("1.2.3", "127.0.0.1");
    }

    private static void assertDnsAnswer(String answerIp, String expected) throws Exception {
        int dnsPort = freeUdp();
        OobServer server = new OobServer("oob.test.local", dnsPort, freeTcp(), answerIp);
        server.start();
        try {
            byte[] resp = dnsQuery(dnsPort, dnsQuery("tok123456789.oob.test.local"));
            assertNotNull(resp, "server must respond (no crash) for answerIp=" + answerIp);
            assertEquals(expected, lastFourAsIp(resp), "A-record RDATA for answerIp=" + answerIp);
            // still alive for a second query
            assertNotNull(dnsQuery(dnsPort, dnsQuery("second.oob.test.local")));
        } finally {
            server.stop();
        }
    }

    // ---------- RemoteOobClient happy path + clear ----------

    @Test
    void remoteClientRoundTripsAnEventAndClearsBothSides() throws Exception {
        String key = "test-key-123";
        int httpPort = freeTcp();
        OobServer server = new OobServer("oob.test.local", freeUdp(), httpPort, "10.11.12.13");
        server.enableRemoteApi(key);
        server.start();
        String base = "http://127.0.0.1:" + httpPort;
        RemoteOobClient client = new RemoteOobClient("oob.test.local", base, key);
        try {
            client.start();
            assertTrue(client.isRunning());
            assertEquals(httpPort, client.httpPort());
            assertEquals(53, client.dnsPort());

            String token = client.newToken();
            assertEquals(16, token.length());
            assertEquals("http://" + token + ".oob.test.local:" + httpPort + "/oob/" + token,
                    client.httpUrl("ignored", token));

            assertEquals(200, http("GET", base + "/oob/" + token, null).statusCode());

            List<OobEvent> evs = List.of();
            for (int i = 0; i < 40 && evs.isEmpty(); i++) {
                evs = client.events(token);
                if (evs.isEmpty()) Thread.sleep(50);
            }
            assertFalse(evs.isEmpty(), "events(token) must show the HTTP callback");
            assertEquals("http", evs.get(0).type());
            assertEquals(token, evs.get(0).token());

            client.clear();
            Thread.sleep(200);
            assertTrue(server.events(token).isEmpty(), "clear() must wipe the server side");
            assertTrue(client.events(token).isEmpty());
        } finally {
            client.stop();
            server.stop();
        }
    }

    // ---------- RemoteOobClient derivations + error paths ----------

    @Test
    void remoteClientDerivesPortAndSchemeFromApiBaseUrl() {
        assertEquals(80, new RemoteOobClient("d", "http://host", "k").httpPort());
        assertEquals(443, new RemoteOobClient("d", "https://host", "k").httpPort());
        assertEquals(8888, new RemoteOobClient("d", "http://host:8888", "k").httpPort());
        assertEquals("http://TOK.oob.ex.com/oob/TOK",
                new RemoteOobClient("oob.ex.com", "http://1.2.3.4", "k").httpUrl("x", "TOK"));
        assertEquals("https://TOK.oob.ex.com/oob/TOK",
                new RemoteOobClient("oob.ex.com", "https://1.2.3.4", "k").httpUrl("x", "TOK"));
    }

    @Test
    void remoteClientStartThrowsIoExceptionWhenUnreachable() throws Exception {
        int deadPort = freeTcp(); // nothing listening
        RemoteOobClient dead = new RemoteOobClient("d", "http://127.0.0.1:" + deadPort, "k");
        assertThrows(java.io.IOException.class, dead::start);
        assertFalse(dead.isRunning());
        assertTrue(dead.events("t").isEmpty());
        assertTrue(dead.allEvents().isEmpty());
    }

    @Test
    void remoteClientStartThrowsOn401AndOnDoubleStart() throws Exception {
        int httpPort = freeTcp();
        OobServer server = new OobServer("d", freeUdp(), httpPort, "127.0.0.1");
        server.enableRemoteApi("right-key");
        server.start();
        try {
            RemoteOobClient wrong = new RemoteOobClient("d", "http://127.0.0.1:" + httpPort, "wrong-key");
            assertThrows(java.io.IOException.class, wrong::start);

            RemoteOobClient good = new RemoteOobClient("d", "http://127.0.0.1:" + httpPort, "right-key");
            good.start();
            try {
                assertThrows(IllegalStateException.class, good::start);
            } finally {
                good.stop();
            }
        } finally {
            server.stop();
        }
    }

    // ---------- ActiveScanner + Supplier<OobBackend> ----------

    @Test
    void activeScannerAlwaysUsesTheCurrentBackendFromSupplier() throws Exception {
        RequestSender fake = (host, port, tls, wire) -> CompletableFuture.completedFuture(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        AtomicReference<OobBackend> ref = new AtomicReference<>();
        ActiveScanner scanner = new ActiveScanner(fake, scope).withOob(ref::get, "127.0.0.1");

        // null and not-running backends are silently skipped (no exception)
        ref.set(null);
        assertNotNull(scanner.scan(oobEntry()).get());
        CountingBackend stopped = new CountingBackend(false);
        ref.set(stopped);
        scanner.scan(oobEntry()).get();
        assertEquals(0, stopped.newTokenCalls.get());

        // running backend A is used
        CountingBackend a = new CountingBackend(true);
        ref.set(a);
        scanner.scan(oobEntry()).get();
        assertTrue(a.newTokenCalls.get() >= 1);

        // swap to B -> B used, A not touched again (supplier is re-read every scan)
        CountingBackend b = new CountingBackend(true);
        int aBefore = a.newTokenCalls.get();
        ref.set(b);
        scanner.scan(oobEntry()).get();
        assertTrue(b.newTokenCalls.get() >= 1);
        assertEquals(aBefore, a.newTokenCalls.get());
    }

    private static Entry oobEntry() {
        byte[] req = "GET /p?url=x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", 9, "GET", "/p?url=x", 0, req, null, 0);
    }

    private static final class CountingBackend implements OobBackend {
        final AtomicInteger newTokenCalls = new AtomicInteger();
        volatile boolean running;
        CountingBackend(boolean running) { this.running = running; }
        public void start() { running = true; }
        public void stop() { running = false; }
        public boolean isRunning() { return running; }
        public String baseDomain() { return "stub.local"; }
        public int dnsPort() { return 53; }
        public int httpPort() { return 80; }
        public String newToken() { newTokenCalls.incrementAndGet(); return "tok"; }
        public String dnsHost(String token) { return token + ".stub.local"; }
        public String httpUrl(String bindHost, String token) { return "http://" + bindHost + "/oob/" + token; }
        public List<OobEvent> events(String token) { return List.of(); }
        public List<OobEvent> allEvents() { return List.of(); }
        public void clear() { }
    }

    // ---------- helpers ----------

    private static HttpResponse<String> http(String method, String url, String bearer) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(3))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (bearer != null) b.header("Authorization", "Bearer " + bearer);
        return HC.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] dnsQuery(String qname) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12); out.write(0x34);
        out.write(0x01); out.write(0x00);
        out.write(0x00); out.write(0x01);
        out.write(0x00); out.write(0x00);
        out.write(0x00); out.write(0x00);
        out.write(0x00); out.write(0x00);
        for (String label : qname.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0x00);
        out.write(0x00); out.write(0x01); // QTYPE A
        out.write(0x00); out.write(0x01); // QCLASS IN
        return out.toByteArray();
    }

    private static byte[] dnsQuery(int port, byte[] packet) throws Exception {
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(3000);
            s.send(new DatagramPacket(packet, packet.length, InetAddress.getByName("127.0.0.1"), port));
            byte[] buf = new byte[512];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            try {
                s.receive(resp);
            } catch (java.net.SocketTimeoutException e) {
                return null;
            }
            byte[] got = new byte[resp.getLength()];
            System.arraycopy(buf, 0, got, 0, resp.getLength());
            return got;
        }
    }

    private static String lastFourAsIp(byte[] resp) {
        int n = resp.length;
        return (resp[n - 4] & 0xFF) + "." + (resp[n - 3] & 0xFF) + "." + (resp[n - 2] & 0xFF) + "." + (resp[n - 1] & 0xFF);
    }

    private static int freeTcp() throws Exception {
        // Not port 0: those ports are also given to outgoing connections, which can take it before the server starts.
        while (true) {
            int port = java.util.concurrent.ThreadLocalRandom.current().nextInt(20_000, 32_000);
            try (ServerSocket s = new ServerSocket(port)) {
                return s.getLocalPort();
            } catch (java.net.BindException taken) {
                // the next one
            }
        }
    }

    private static int freeUdp() throws Exception {
        while (true) {
            int port = java.util.concurrent.ThreadLocalRandom.current().nextInt(20_000, 32_000);
            try (DatagramSocket s = new DatagramSocket(port)) {
                return s.getLocalPort();
            } catch (java.net.BindException taken) {
                // the next one
            }
        }
    }
}
