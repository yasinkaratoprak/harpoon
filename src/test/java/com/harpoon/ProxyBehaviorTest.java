package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.ProxyServer;
import com.harpoon.core.RawHttp;
import com.harpoon.core.WsFrame;
import io.netty.buffer.Unpooled;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * QA taramasında "düzeltildi" diye işaretlenen proxy/WebSocket davranışlarını gerçek bir
 * {@link Engine} + ham soket hedefleriyle uçtan uca doğrular (o düzeltmelerin kendi testi yoktu).
 */
@SuppressWarnings({"resource", "unused"})
class ProxyBehaviorTest {

    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    @TempDir
    Path dir;

    private Engine engine;
    private int proxyPort;
    private final List<WsFrame> wsFrames = new CopyOnWriteArrayList<>();
    private final List<Target> targets = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), e -> { });
        engine.setWsFrameListener(wsFrames::add);
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            proxyPort = probe.getLocalPort();
        }
        engine.startProxy("127.0.0.1", proxyPort);
    }

    @AfterEach
    void tearDown() throws Exception {
        for (Target t : targets) {
            t.close();
        }
        engine.close();
    }

    // ---- WebSocket: büyük frame, başlıklar, ret yanıtı, parçalı mesaj, sıra, close, ping ----

    @Test
    void largeServerFramesPassThroughTheTunnel() throws Exception {
        for (int size : new int[] {65_537, 1_000_000}) {
            byte[] big = new byte[size];
            for (int i = 0; i < size; i++) {
                big[i] = (byte) ('a' + (i % 26));
            }
            Target target = wsTarget((s, head) -> {
                s.getOutputStream().write(frame(1, true, big, false));
                s.getOutputStream().flush();
                Thread.sleep(500);
            });
            try (Socket client = connectWs(target.port(), "/chat", "")) {
                Frame f = readFrame(client.getInputStream());
                assertNotNull(f, "client got EOF instead of the " + size + " byte frame");
                assertEquals(1, f.opcode());
                assertArrayEquals(big, f.payload(), "payload corrupted for size " + size);
            }
        }
    }

    @Test
    void upgradeHeadersReachTheTarget() throws Exception {
        Target target = wsTarget((s, head) -> Thread.sleep(300));
        try (Socket client = connectWs(target.port(), "/chat",
                "Origin: http://evil.example\r\nAuthorization: Bearer abc123\r\nUser-Agent: QA-Agent/1.0\r\nX-Custom: yes\r\n")) {
            assertTrue(client.isConnected());
            assertTrue(target.await(), "target never saw the handshake");
            String head = target.requests.get(0).toLowerCase();
            assertTrue(head.contains("origin: http://evil.example"), head);
            assertTrue(head.contains("authorization: bearer abc123"), head);
            assertTrue(head.contains("user-agent: qa-agent/1.0"), head);
            assertTrue(head.contains("x-custom: yes"), head);
        }
    }

    @Test
    void rawBracketAndBraceCharactersInThePathDoNotBreakTheHandshake() throws Exception {
        Target target = wsTarget((s, head) -> Thread.sleep(300));
        try (Socket client = connectWs(target.port(), "/chat?q=[1]{2}|3^4", "")) {
            assertTrue(client.isConnected());
            assertTrue(target.await(), "target never saw the handshake");
            assertTrue(target.requests.get(0).startsWith("GET /chat?q="), target.requests.get(0));
        }
    }

    @Test
    void rejectedHandshakeIsForwardedToTheClientWithBody() throws Exception {
        Target target = new Target((s, head) -> {
            byte[] resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nX-Reason: nope\r\nConnection: close\r\n\r\nnope"
                    .getBytes(StandardCharsets.ISO_8859_1);
            s.getOutputStream().write(resp);
            s.getOutputStream().flush();
        });
        try (Socket client = rawClient()) {
            client.getOutputStream().write(upgradeRequest(target.port(), "/chat", "").getBytes(StandardCharsets.ISO_8859_1));
            client.getOutputStream().flush();
            String all = readUntil(client.getInputStream(), "nope");
            assertTrue(all.startsWith("HTTP/1.1 401"), all);
            assertTrue(all.endsWith("nope"), all);
        }
    }

    @Test
    void fragmentedTextMessageIsLabelledTextInHistory() throws Exception {
        Target target = wsTarget((s, head) -> {
            s.getOutputStream().write(frame(1, false, "Hel".getBytes(), false));
            s.getOutputStream().write(frame(0, true, "lo".getBytes(), false));
            s.getOutputStream().flush();
            Thread.sleep(500);
        });
        try (Socket client = connectWs(target.port(), "/chat", "")) {
            Frame a = readFrame(client.getInputStream());
            Frame b = readFrame(client.getInputStream());
            assertEquals("Hel", new String(a.payload()));
            assertEquals(0, b.opcode());
            assertEquals("lo", new String(b.payload()));
        }
        awaitFrames(2);
        List<WsFrame> s2c = wsFrames.stream().filter(f -> "S2C".equals(f.direction())).toList();
        assertEquals(List.of("TEXT", "TEXT"), s2c.stream().map(WsFrame::opcode).toList());
    }

    @Test
    void framesWrittenTogetherKeepTheirOrder() throws Exception {
        Target target = wsTarget((s, head) -> {
            ByteArrayOutputStream burst = new ByteArrayOutputStream();
            for (int i = 1; i <= 20; i++) {
                burst.write(frame(1, true, ("m" + i).getBytes(), false));
            }
            s.getOutputStream().write(burst.toByteArray());
            s.getOutputStream().flush();
            Thread.sleep(500);
        });
        try (Socket client = connectWs(target.port(), "/chat", "")) {
            for (int i = 1; i <= 20; i++) {
                assertEquals("m" + i, new String(readFrame(client.getInputStream()).payload()));
            }
        }
        awaitFrames(20);
        List<String> seen = wsFrames.stream().filter(f -> "S2C".equals(f.direction()))
                .map(f -> new String(f.payload())).toList();
        for (int i = 1; i <= 20; i++) {
            assertEquals("m" + i, seen.get(i - 1), "history order broken at " + i);
        }
    }

    @Test
    void aSlowWebSocketExtensionKeepsFrameOrderWithoutParkingTheEventLoop() throws Exception {
        CountDownLatch inHook = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        engine.extensions.register(new com.harpoon.core.HarpoonExtensionV2() {
            @Override
            public String name() {
                return "slow-ws";
            }

            @Override
            public byte[] onWebSocketFrame(String opcode, byte[] payload, com.harpoon.core.ExtensionContext ctx) {
                String text = new String(payload, StandardCharsets.ISO_8859_1);
                try {
                    if (text.equals("m1")) {
                        inHook.countDown();
                        release.await(50, TimeUnit.MILLISECONDS);    // slow, but well inside the 250 ms deadline (CI runners are slow)
                    } else if (text.equals("m3")) {
                        Thread.sleep(5_000);                         // misses the deadline: passes through unchanged
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return (text + "!").getBytes(StandardCharsets.ISO_8859_1);
            }
        });
        Target target = wsTarget((s, head) -> {
            ByteArrayOutputStream burst = new ByteArrayOutputStream();
            for (int i = 1; i <= 5; i++) {
                burst.write(frame(1, true, ("m" + i).getBytes(), false));
            }
            burst.write(frame(9, true, "ping".getBytes(), false));
            s.getOutputStream().write(burst.toByteArray());
            s.getOutputStream().flush();
            Thread.sleep(1_500);
        });
        try (Socket client = connectWs(target.port(), "/chat", "")) {
            assertTrue(inHook.await(5, TimeUnit.SECONDS), "the extension never saw the first frame");
            // While the hook is busy, no relay handler may be waiting for it on a Netty event loop.
            for (var e : Thread.getAllStackTraces().entrySet()) {
                boolean relay = false;
                boolean joining = false;
                for (StackTraceElement f : e.getValue()) {
                    relay |= f.getClassName().contains("WebSocketTunnel$WsRelayHandler");
                    joining |= f.getClassName().equals("java.util.concurrent.CompletableFuture")
                            && (f.getMethodName().equals("join") || f.getMethodName().equals("get"));
                }
                assertFalse(relay && joining, "event loop thread " + e.getKey().getName() + " is blocked on an extension hook");
            }
            long start = System.nanoTime();
            List<String> got = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                got.add(new String(readFrame(client.getInputStream()).payload()));
            }
            assertEquals(List.of("m1!", "m2!", "m3", "m4!", "m5!", "ping"), got,
                    "order is kept, the timed-out frame passes through unchanged, control frames stay behind data");
            assertTrue((System.nanoTime() - start) / 1_000_000 < 3_000, "the 5 s hook stalled the tunnel");
        }
    }

    @Test
    void controlFramesAreForwardedAndCloseHandshakeCompletesBothWays() throws Exception {
        CountDownLatch targetSawClose = new CountDownLatch(1);
        Target target = wsTarget((s, head) -> {
            s.getOutputStream().write(frame(9, true, "hb".getBytes(), false)); // PING
            s.getOutputStream().flush();
            Frame f = readFrame(s.getInputStream()); // client'ın CLOSE'u (PONG proxy'den geçmediyse bile)
            while (f != null && f.opcode() != 8) {
                f = readFrame(s.getInputStream());
            }
            if (f != null) {
                targetSawClose.countDown();
                s.getOutputStream().write(frame(8, true, new byte[] {0x03, (byte) 0xE8}, false));
                s.getOutputStream().flush();
            }
            Thread.sleep(300);
        });
        try (Socket client = connectWs(target.port(), "/chat", "")) {
            Frame ping = readFrame(client.getInputStream());
            assertEquals(9, ping.opcode());
            assertEquals("hb", new String(ping.payload()));
            client.getOutputStream().write(frame(8, true, new byte[] {0x03, (byte) 0xE8}, true));
            client.getOutputStream().flush();
            assertTrue(targetSawClose.await(5, TimeUnit.SECONDS), "target never received the Close frame");
            Frame close = readFrame(client.getInputStream());
            assertNotNull(close, "client never received the Close reply");
            assertEquals(8, close.opcode());
            // Close el sıkışması bitince bağlantı kapanmalı (EOF).
            assertEquals(-1, client.getInputStream().read());
        }
    }

    // ---- HTTP tarafı ----

    @Test
    void oversizedHeaderAndOversizedRequestLineAreRejectedWith400() throws Exception {
        // Codec sınırları: başlık bloğu 32 KiB, istek satırı 16 KiB. İkisini de aşan istekler hedefe gitmemeli.
        String[] requests = {
                "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nX-Big: " + "a".repeat(40_000) + "\r\n\r\n",
                "GET http://127.0.0.1:1/" + "a".repeat(20_000) + " HTTP/1.1\r\nHost: x\r\n\r\n"
        };
        for (String req : requests) {
            try (Socket client = rawClient()) {
                client.getOutputStream().write(req.getBytes(StandardCharsets.ISO_8859_1));
                client.getOutputStream().flush();
                String resp = readUntil(client.getInputStream(), "\r\n");
                assertTrue(resp.startsWith("HTTP/1.1 400"), resp);
            }
        }
    }

    @Test
    void connectWithInvalidPortIsRejectedWith400() throws Exception {
        try (Socket client = rawClient()) {
            client.getOutputStream().write("CONNECT example.com:notaport HTTP/1.1\r\nHost: example.com\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
            client.getOutputStream().flush();
            String resp = readUntil(client.getInputStream(), "\r\n");
            assertTrue(resp.startsWith("HTTP/1.1 400"), resp);
        }
    }

    @Test
    void absoluteProxyUriAcceptsBrowserValidShapes() {
        var raw = ProxyServer.parseAbsoluteProxyUri("http://example.com/p?x=[1]{2}|3^4`");
        assertNotNull(raw);
        assertEquals("example.com", raw.host());
        assertEquals(80, raw.port());
        assertTrue(raw.originFormUri().startsWith("/p?x=[1]{2}|3^4"), raw.originFormUri());

        var underscore = ProxyServer.parseAbsoluteProxyUri("http://my_host.local:8080/");
        assertNotNull(underscore);
        assertEquals("my_host.local", underscore.host());
        assertEquals(8080, underscore.port());

        var v6 = ProxyServer.parseAbsoluteProxyUri("https://[::1]:8443/x");
        assertNotNull(v6);
        assertEquals("::1", v6.host());
        assertEquals(8443, v6.port());
        assertTrue(v6.tls());

        assertNull(ProxyServer.parseAbsoluteProxyUri("http://h:abc/"));
        assertNull(ProxyServer.parseAbsoluteProxyUri("/relative"));
        assertNull(ProxyServer.parseAbsoluteProxyUri("http:///nohost"));
    }

    @Test
    void interimOneXxResponsesAreSkippedUntilTheFinalResponse() throws Exception {
        Target target = new Target((s, head) -> {
            s.getOutputStream().write("HTTP/1.1 100 Continue\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            Thread.sleep(100);
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
        });
        byte[] wire = engine.upstream.send("127.0.0.1", target.port(), false,
                "GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1)).get(10, TimeUnit.SECONDS);
        String text = new String(wire, StandardCharsets.ISO_8859_1);
        assertTrue(text.startsWith("HTTP/1.1 200"), text);
        assertTrue(text.endsWith("ok"), text);
    }

    @Test
    void syntheticHttp2HeadersNeverLeakIntoWireOrParsedMessages() {
        var res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                Unpooled.wrappedBuffer("hi".getBytes()));
        res.headers().add("x-http2-stream-id", "3");
        res.headers().add("Content-Length", "2");
        String wire = new String(RawHttp.toWire(res), StandardCharsets.ISO_8859_1);
        assertFalse(wire.toLowerCase().contains("x-http2"), wire);

        var parsed = RawHttp.parseResponse(
                "HTTP/1.1 200 OK\r\nx-http2-scheme: https\r\nContent-Length: 2\r\n\r\nhi".getBytes(StandardCharsets.ISO_8859_1));
        assertNull(parsed.headers().get("x-http2-scheme"));
    }

    // ---- Rewrite Rules gövdeyi değiştirince Content-Length tutarlı kalmalı (HATA-01/02) ----

    @Test
    void responseBodyRewriteKeepsContentLengthConsistentForTheBrowser() throws Exception {
        engine.rewriteRules.add(new com.harpoon.core.RewriteRule(true, com.harpoon.core.RewriteRule.Target.RESPONSE,
                "hello", "hello, much longer world"));
        Target target = new Target((s, head) -> {
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
        });
        try (Socket client = rawClient()) {
            client.getOutputStream().write(("GET http://127.0.0.1:" + target.port() + "/ HTTP/1.1\r\nHost: x\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            client.getOutputStream().flush();
            String resp = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(resp.toLowerCase().contains("content-length: 24"), resp);
            assertTrue(resp.endsWith("\r\n\r\nhello, much longer world"), resp);
        }
    }

    @Test
    void requestBodyRewriteKeepsContentLengthConsistentForTheTarget() throws Exception {
        engine.rewriteRules.add(new com.harpoon.core.RewriteRule(true, com.harpoon.core.RewriteRule.Target.REQUEST,
                "hello", "hello, much longer world"));
        List<String> bodies = new CopyOnWriteArrayList<>();
        Target target = new Target((s, head) -> {
            Matcher m = Pattern.compile("(?i)content-length:\\s*(\\d+)").matcher(head);
            int declared = m.find() ? Integer.parseInt(m.group(1)) : 0;
            bodies.add(declared + ":" + new String(s.getInputStream().readNBytes(declared), StandardCharsets.ISO_8859_1));
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
        });
        try (Socket client = rawClient()) {
            client.getOutputStream().write(("POST http://127.0.0.1:" + target.port() + "/ HTTP/1.1\r\nHost: x\r\n"
                    + "Content-Length: 5\r\nConnection: close\r\n\r\nhello").getBytes(StandardCharsets.ISO_8859_1));
            client.getOutputStream().flush();
            client.getInputStream().readAllBytes();
        }
        assertTrue(target.await());
        long deadline = System.currentTimeMillis() + 5_000;
        while (bodies.isEmpty() && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(List.of("24:hello, much longer world"), bodies);
    }

    // ---- manuel araçlar: çerçeveleme dokunulmadan gitmeli ----

    @Test
    void manualToolsCanStillSendADeliberatelyWrongContentLength() throws Exception {
        // Requester/Fuzzer (ör. Content-Length fuzzing, desync probe'ları) yazılanı AYNEN göndermeli.
        Target target = new Target((s, head) -> Thread.sleep(300));
        byte[] wire = "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 99999\r\nConnection: close\r\n\r\nhello"
                .getBytes(StandardCharsets.ISO_8859_1);
        engine.upstream.send("127.0.0.1", target.port(), false, wire);
        assertTrue(target.await(), "target never received the request");
        assertTrue(target.requests.get(0).toLowerCase().contains("content-length: 99999"),
                "Content-Length was silently rewritten: " + target.requests.get(0));
    }

    @Test
    void plainHttpThroughARejectingUpstreamProxyReportsTheRealCause() throws Exception {
        // Üst proxy CONNECT'e 407 döner: hata mesajı gerçek nedeni (407) taşımalı, genel "bağlantı kapandı" değil.
        CountDownLatch clientClosedConnection = new CountDownLatch(1);
        Target fakeProxy = new Target((s, head) -> {
            s.getOutputStream().write("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            // İstemci bağlantıyı kapatmalı (soket sızıntısı olmamalı): EOF gelene kadar oku.
            while (s.getInputStream().read() >= 0) {
                // yut
            }
            clientClosedConnection.countDown();
        });
        engine.setUpstreamProxy(com.harpoon.core.UpstreamProxyConfig.http("127.0.0.1", fakeProxy.port(), "", ""));
        try {
            var future = engine.upstream.send("example.invalid", 80, false,
                    "GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            var ex = org.junit.jupiter.api.Assertions.assertThrows(java.util.concurrent.ExecutionException.class,
                    () -> future.get(10, TimeUnit.SECONDS));
            String chain = rootChain(ex);
            assertTrue(chain.contains("407"), "real cause (407) missing from: " + chain);
            assertTrue(clientClosedConnection.await(5, TimeUnit.SECONDS),
                    "the connection to the rejecting upstream proxy was never closed (socket leak)");
        } finally {
            engine.setUpstreamProxy(com.harpoon.core.UpstreamProxyConfig.none());
        }
    }

    private static String rootChain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null; c = c.getCause()) {
            sb.append(c).append(" | ");
        }
        return sb.toString();
    }

    // ---- yardımcılar ----

    @FunctionalInterface
    private interface Script {
        void run(Socket socket, String requestHead) throws Exception;
    }

    private final class Target implements AutoCloseable {
        private final ServerSocket server;
        final List<String> requests = new CopyOnWriteArrayList<>();
        private final CountDownLatch handshakeSeen = new CountDownLatch(1);

        Target(Script script) throws IOException {
            server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
            targets.add(this);
            Thread t = new Thread(() -> {
                try (Socket s = server.accept()) {
                    s.setSoTimeout(10_000);
                    String head = readHead(s.getInputStream());
                    requests.add(head);
                    handshakeSeen.countDown();
                    script.run(s, head);
                } catch (Exception ignored) {
                    // test tarafı zaten sonucu doğrular
                }
            }, "test-target");
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return server.getLocalPort();
        }

        boolean await() throws InterruptedException {
            return handshakeSeen.await(5, TimeUnit.SECONDS);
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    /** WebSocket hedefi: el sıkışmayı 101 ile kabul eder, ardından script'i çalıştırır. */
    private Target wsTarget(Script afterHandshake) throws IOException {
        return new Target((s, head) -> {
            Matcher m = Pattern.compile("(?i)sec-websocket-key:\\s*(\\S+)").matcher(head);
            assertTrue(m.find(), "no Sec-WebSocket-Key reached the target: " + head);
            String accept = Base64.getEncoder().encodeToString(
                    MessageDigest.getInstance("SHA-1").digest((m.group(1) + WS_GUID).getBytes(StandardCharsets.ISO_8859_1)));
            s.getOutputStream().write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            afterHandshake.run(s, head);
        });
    }

    private Socket rawClient() throws IOException {
        Socket c = new Socket("127.0.0.1", proxyPort);
        c.setSoTimeout(10_000);
        return c;
    }

    private static String upgradeRequest(int targetPort, String path, String extraHeaders) {
        return "GET http://127.0.0.1:" + targetPort + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + targetPort + "\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                + "Sec-WebSocket-Version: 13\r\n" + extraHeaders + "\r\n";
    }

    /** Proxy üzerinden WebSocket el sıkışmasını yapar ve 101 yanıtını doğrular. */
    private Socket connectWs(int targetPort, String path, String extraHeaders) throws IOException {
        Socket c = rawClient();
        c.getOutputStream().write(upgradeRequest(targetPort, path, extraHeaders).getBytes(StandardCharsets.ISO_8859_1));
        c.getOutputStream().flush();
        String head = readHead(c.getInputStream());
        assertTrue(head.startsWith("HTTP/1.1 101"), "handshake failed: " + head);
        return c;
    }

    private void awaitFrames(int count) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline
                && wsFrames.stream().filter(f -> "S2C".equals(f.direction())).count() < count) {
            Thread.sleep(25);
        }
    }

    private static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0;
        while (state < 4) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("EOF before end of HTTP head: " + buf.toString(StandardCharsets.ISO_8859_1));
            }
            buf.write(b);
            state = (b == '\r' && (state == 0 || state == 2)) ? state + 1
                    : (b == '\n' && (state == 1 || state == 3)) ? state + 1
                    : (b == '\r' ? 1 : 0);
        }
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    /** {@code marker} görülene (ya da EOF/zaman aşımına) kadar okur. */
    private static String readUntil(InputStream in, String marker) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try {
            int b;
            while ((b = in.read()) >= 0) {
                buf.write(b);
                if (buf.toString(StandardCharsets.ISO_8859_1).contains(marker) && marker.equals("\r\n")) {
                    break;
                }
                if (!marker.equals("\r\n") && buf.toString(StandardCharsets.ISO_8859_1).endsWith(marker)) {
                    break;
                }
            }
        } catch (java.net.SocketTimeoutException e) {
            // elde olanı döndür
        }
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    private record Frame(int opcode, boolean fin, byte[] payload) {
    }

    private static Frame readFrame(InputStream in) throws IOException {
        int b0 = in.read();
        if (b0 < 0) {
            return null;
        }
        int b1 = in.read();
        boolean masked = (b1 & 0x80) != 0;
        long len = b1 & 0x7f;
        if (len == 126) {
            len = (in.read() << 8) | in.read();
        } else if (len == 127) {
            len = 0;
            for (int i = 0; i < 8; i++) {
                len = (len << 8) | in.read();
            }
        }
        byte[] mask = masked ? in.readNBytes(4) : null;
        byte[] payload = in.readNBytes((int) len);
        if (payload.length != len) {
            throw new EOFException("short frame: " + payload.length + "/" + len);
        }
        if (masked) {
            for (int i = 0; i < payload.length; i++) {
                payload[i] ^= mask[i % 4];
            }
        }
        return new Frame(b0 & 0x0f, (b0 & 0x80) != 0, payload);
    }

    private static byte[] frame(int opcode, boolean fin, byte[] payload, boolean mask) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((fin ? 0x80 : 0) | opcode);
        int maskBit = mask ? 0x80 : 0;
        if (payload.length < 126) {
            out.write(maskBit | payload.length);
        } else if (payload.length < 65_536) {
            out.write(maskBit | 126);
            out.write(payload.length >> 8);
            out.write(payload.length & 0xff);
        } else {
            out.write(maskBit | 127);
            for (int i = 7; i >= 0; i--) {
                out.write((int) (((long) payload.length >> (8 * i)) & 0xff));
            }
        }
        if (mask) {
            byte[] key = {1, 2, 3, 4};
            out.write(key, 0, 4);
            for (int i = 0; i < payload.length; i++) {
                out.write(payload[i] ^ key[i % 4]);
            }
        } else {
            out.write(payload, 0, payload.length);
        }
        return out.toByteArray();
    }
}
