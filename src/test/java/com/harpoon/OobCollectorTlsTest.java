package com.harpoon;

import com.harpoon.core.OobEvent;
import com.harpoon.core.OobServer;
import com.harpoon.core.OobTls;
import com.harpoon.core.RemoteOobClient;
import com.harpoon.core.RemoteOobClientAccess;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SR-02: the remote collector's API over HTTPS with a pinned certificate, and its command line. */
class OobCollectorTlsTest {

    private static final String KEY = "0123456789abcdef0123456789abcdef";

    @TempDir
    Path dir;

    // ---------- certificate store ----------

    @Test
    void serverIdentityIsCreatedOnceAndReused() throws Exception {
        OobTls.ServerIdentity first = OobTls.loadOrCreateServerIdentity(dir, List.of("127.0.0.1", "oob.test.local"));
        OobTls.ServerIdentity again = OobTls.loadOrCreateServerIdentity(dir, List.of("127.0.0.1"));
        assertEquals(first.fingerprint(), again.fingerprint(), "a restart must keep the pinned certificate");
        assertTrue(first.fingerprint().matches("([0-9A-F]{2}:){31}[0-9A-F]{2}"));
        assertTrue(Files.exists(dir.resolve("oob-api-tls.p12")));
        assertTrue(Files.exists(dir.resolve("oob-api-tls.pass")));
    }

    @Test
    void identityIsRecreatedWhenTheStoreIsGone() throws Exception {
        String fp = OobTls.loadOrCreateServerIdentity(dir, List.of()).fingerprint();
        Files.delete(dir.resolve("oob-api-tls.p12"));
        assertNotEquals(fp, OobTls.loadOrCreateServerIdentity(dir, List.of()).fingerprint());
    }

    @Test
    void fingerprintsAreNormalisedAndValidated() {
        String hex = "ab".repeat(32);
        String colons = String.join(":", java.util.Collections.nCopies(32, "AB"));
        assertEquals(hex, OobTls.normalizeFingerprint(colons));
        assertEquals(hex, OobTls.normalizeFingerprint("SHA256:" + colons));
        assertEquals(hex, OobTls.normalizeFingerprint(" sha-256/ " + hex.toUpperCase() + " "));
        assertThrows(IllegalArgumentException.class, () -> OobTls.normalizeFingerprint("abcd"));
        assertThrows(IllegalArgumentException.class, () -> OobTls.normalizeFingerprint("zz".repeat(32)));
        assertThrows(IllegalArgumentException.class, () -> OobTls.normalizeFingerprint(null));
    }

    // ---------- HTTPS API ----------

    @Test
    void pinnedClientRoundTripsOverHttps() throws Exception {
        OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(dir, List.of("127.0.0.1"));
        int httpPort = freeTcp();
        OobServer server = new OobServer("oob.test.local", freeUdp(), httpPort, "127.0.0.1");
        server.enableRemoteApi(KEY);
        server.enableApiTls(0, id.context());
        server.start();
        int apiPort = server.apiPort();
        assertTrue(apiPort > 0);
        RemoteOobClient client = new RemoteOobClient("oob.test.local", "https://127.0.0.1:" + apiPort, KEY,
                id.fingerprint(), false);
        try {
            assertTrue(client.isPinned());
            client.start();
            assertEquals(httpPort, client.httpPort(), "callbacks still go to the plain HTTP port");

            String token = client.newToken();
            assertEquals("http://" + token + ".oob.test.local:" + httpPort + "/oob/" + token,
                    client.httpUrl("ignored", token), "payload URLs point at the plain callback port");
            assertEquals(200, plainGet("http://127.0.0.1:" + httpPort + "/oob/" + token).statusCode());
            List<OobEvent> evs = List.of();
            for (int i = 0; i < 40 && evs.isEmpty(); i++) {
                evs = client.events(token);
                if (evs.isEmpty()) {
                    Thread.sleep(50);
                }
            }
            assertFalse(evs.isEmpty(), "the HTTPS API must return the plain HTTP callback");
            assertEquals(token, evs.get(0).token());
        } finally {
            client.stop();
            server.stop();
        }
        assertEquals(-1, server.apiPort());
    }

    @Test
    void apiIsNotServedOnThePlainPortWhenTlsIsOn() throws Exception {
        OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(dir, List.of());
        int httpPort = freeTcp();
        OobServer server = new OobServer("d", freeUdp(), httpPort, "127.0.0.1");
        server.enableRemoteApi(KEY);
        server.enableApiTls(0, id.context());
        server.start();
        try {
            HttpResponse<String> r = plainGet("http://127.0.0.1:" + httpPort + "/api/health");
            assertEquals(404, r.statusCode(), "the API key must never be accepted over plain HTTP");
        } finally {
            server.stop();
        }
    }

    @Test
    void wrongFingerprintIsRejected() throws Exception {
        OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(dir, List.of("127.0.0.1"));
        OobServer server = new OobServer("d", freeUdp(), freeTcp(), "127.0.0.1");
        server.enableRemoteApi(KEY);
        server.enableApiTls(0, id.context());
        server.start();
        try {
            RemoteOobClient client = new RemoteOobClient("d", "https://127.0.0.1:" + server.apiPort(), KEY,
                    "00".repeat(32), false);
            assertThrows(IOException.class, client::start);
            assertFalse(client.isRunning());
        } finally {
            server.stop();
        }
    }

    @Test
    void unpinnedHttpsClientDoesNotTrustTheSelfSignedCertificate() throws Exception {
        OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(dir, List.of("127.0.0.1"));
        OobServer server = new OobServer("d", freeUdp(), freeTcp(), "127.0.0.1");
        server.enableRemoteApi(KEY);
        server.enableApiTls(0, id.context());
        server.start();
        try {
            RemoteOobClient client = new RemoteOobClient("d", "https://127.0.0.1:" + server.apiPort(), KEY);
            assertFalse(client.isPinned());
            assertThrows(IOException.class, client::start);
        } finally {
            server.stop();
        }
    }

    @Test
    void enableApiTlsValidatesItsArguments() throws Exception {
        OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(dir, List.of());
        OobServer server = new OobServer("d", 0, 0, "127.0.0.1");
        assertThrows(IllegalArgumentException.class, () -> server.enableApiTls(70000, id.context()));
        assertThrows(NullPointerException.class, () -> server.enableApiTls(0, null));
        assertEquals(-1, server.apiPort());
    }

    // ---------- client safeguards ----------

    @Test
    void reportedCallbackPortIsParsedDefensively() {
        assertEquals(8888, RemoteOobClientAccess.parse("ok oob.example.com\nhttp-port 8888"));
        assertEquals(-1, RemoteOobClientAccess.parse("ok oob.example.com"));
        assertEquals(-1, RemoteOobClientAccess.parse("ok d\nhttp-port 99999"));
        assertEquals(-1, RemoteOobClientAccess.parse("ok d\nhttp-port abc"));
        assertEquals(-1, RemoteOobClientAccess.parse(null));
    }

    @Test
    void plainHttpToARemoteHostIsRefusedUnlessAllowed() {
        RemoteOobClient refused = new RemoteOobClient("d", "http://203.0.113.9:8888", KEY);
        IOException e = assertThrows(IOException.class, refused::start);
        assertTrue(e.getMessage().contains("plain HTTP"));
        assertFalse(refused.isRunning());
    }

    @Test
    void fingerprintNeedsHttpsAndUrlNeedsAKnownScheme() {
        String fp = "ab".repeat(32);
        assertThrows(IllegalArgumentException.class,
                () -> new RemoteOobClient("d", "http://203.0.113.9:8443", KEY, fp, false));
        assertThrows(IllegalArgumentException.class,
                () -> new RemoteOobClient("d", "ftp://203.0.113.9", KEY));
        assertThrows(IllegalArgumentException.class,
                () -> new RemoteOobClient("d", "https://203.0.113.9:8443", KEY, "not-a-fingerprint", false));
        assertTrue(new RemoteOobClient("d", "https://203.0.113.9:8443", KEY, fp, false).isPinned());
    }

    // ---------- collector command line ----------

    @Test
    void keyComesFromTheEnvironment() throws Exception {
        OobServerMain.Options o = OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9"},
                Map.of(OobServerMain.API_KEY_ENV, " " + KEY + " "));
        assertEquals(KEY, o.apiKey());
        assertEquals(OobServerMain.DEFAULT_API_PORT, o.apiPort());
        assertFalse(o.plainApi());
        assertTrue(o.warnings().isEmpty());
    }

    @Test
    void keyFileWinsAndOptionsAreRead() throws Exception {
        Path keyFile = dir.resolve("key");
        Files.writeString(keyFile, KEY + "\nignored\n");
        OobServerMain.Options o = OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9",
                "--api-key-file", keyFile.toString(), "--api-port", "9443", "--tls-dir", dir.toString()},
                Map.of(OobServerMain.API_KEY_ENV, "from-env-should-not-win"));
        assertEquals(KEY, o.apiKey());
        assertEquals(9443, o.apiPort());
        assertEquals(dir, o.tlsDir());
    }

    @Test
    void legacyPositionalKeyStillWorksWithAWarning() throws Exception {
        OobServerMain.Options o = OobServerMain.parse(
                new String[] {"oob.example.com", "53", "80", "203.0.113.9", KEY}, Map.of());
        assertEquals(KEY, o.apiKey());
        assertEquals(1, o.warnings().size());
        assertTrue(o.warnings().get(0).contains("command line"));
    }

    @Test
    void shortKeyAndPlainApiWarn() throws Exception {
        OobServerMain.Options o = OobServerMain.parse(
                new String[] {"oob.example.com", "53", "80", "203.0.113.9", "--plain-api"},
                Map.of(OobServerMain.API_KEY_ENV, "short"));
        assertTrue(o.plainApi());
        assertEquals(2, o.warnings().size());
    }

    @Test
    void badCommandLinesAreRejected() {
        Map<String, String> env = Map.of(OobServerMain.API_KEY_ENV, KEY);
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9"}, Map.of()));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "not-an-ip"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9", "--api-port", "80"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9", "--plain-api", "--api-port", "9443"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9", "--bogus"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9", "--api-port"}, env));
        assertThrows(OobServerMain.UsageException.class,
                () -> OobServerMain.parse(new String[] {"oob.example.com", "53", "80", "203.0.113.9"},
                        Map.of(OobServerMain.API_KEY_ENV, "   ")));
    }

    // ---------- helpers ----------

    private static HttpResponse<String> plainGet(String url) throws Exception {
        try (HttpClient hc = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build()) {
            return hc.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(3)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    private static int freeTcp() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private static int freeUdp() throws Exception {
        try (DatagramSocket s = new DatagramSocket(0)) {
            return s.getLocalPort();
        }
    }
}
