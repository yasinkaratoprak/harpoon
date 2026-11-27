package com.harpoon;

import com.harpoon.core.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

import static org.junit.jupiter.api.Assertions.*;

/** Streamed proxy responses keep the browser's HTTP/1.1 connection open when the answer is self-delimited. */
class StreamingFixKeepAliveTest {
    @TempDir Path dir;
    private Engine engine;
    private final List<Entry> recorded = new CopyOnWriteArrayList<>();
    private int proxy;
    private Origin origin;
    private final CountDownLatch releaseEvents = new CountDownLatch(1);

    @BeforeEach
    void setUp() throws Exception {
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), recorded::add);
        proxy = StreamingBodiesTest.freePort();
        engine.startProxy("127.0.0.1", proxy);
        origin = new Origin(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), this::answer);
    }

    @AfterEach
    void tearDown() throws Exception {
        releaseEvents.countDown();
        origin.close();
        engine.close();
    }

    /** Origin behaviour by path; returns false when the origin closes the connection itself. */
    private boolean answer(String head, OutputStream out) throws Exception {
        String path = head.split(" ", 3)[1];
        if (path.startsWith("/small")) {
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".getBytes(StandardCharsets.ISO_8859_1));
        } else if (path.equals("/slow")) {
            Thread.sleep(300);
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nslow-body".getBytes(StandardCharsets.ISO_8859_1));
        } else if (path.equals("/chunked")) {
            out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        } else if (path.equals("/close")) {
            out.write("HTTP/1.1 200 OK\r\n\r\nclose-delimited".getBytes(StandardCharsets.ISO_8859_1));
            return false;
        } else if (path.equals("/large")) {
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + LARGE + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(pattern(LARGE));
        } else if (path.equals("/events")) {
            out.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nd\r\ndata: hello\n\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            releaseEvents.await(10, TimeUnit.SECONDS);
            return false;
        }
        out.flush();
        return true;
    }

    static final int LARGE = 2 * 1024 * 1024 + 17;

    @Test
    void twoThenFiveSequentialRequestsAndAChunkedOneShareOneClientConnection() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            for (int i = 0; i < 2; i++) assertKeptOpen(exchange(browser, in, "/small/" + i), "0123456789");
            for (int i = 2; i < 7; i++) assertKeptOpen(exchange(browser, in, "/small/" + i), "0123456789");
            Response chunked = exchange(browser, in, "/chunked");
            assertTrue(chunked.head().toLowerCase(Locale.ROOT).contains("transfer-encoding: chunked"), chunked.head());
            assertKeptOpen(chunked, "hello world");
            assertKeptOpen(exchange(browser, in, "/small/after-chunked"), "0123456789");
        }
        assertEquals(9, origin.heads.size());
        for (String head : origin.heads) assertFalse(head.toLowerCase(Locale.ROOT).contains("connection: close"), "injected upstream: " + head);
        awaitRecorded(9);
    }

    @Test
    void pipelinedRequestsAreAnsweredInOrder() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            browser.getOutputStream().write((request("/slow", "") + request("/small/second", "")).getBytes(StandardCharsets.ISO_8859_1));
            assertKeptOpen(read(in), "slow-body");
            assertKeptOpen(read(in), "0123456789");
            assertKeptOpen(exchange(browser, in, "/small/third"), "0123456789");
        }
    }

    @Test
    void closeDelimitedUpstreamResponseStillCloses() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            Response r = exchange(browser, in, "/close");
            assertTrue(r.head().toLowerCase(Locale.ROOT).contains("connection: close"), r.head());
            assertEquals("close-delimited", r.text());
            assertEquals(-1, in.read(), "the proxy closes after a close-delimited body");
        }
    }

    @Test
    void clientConnectionCloseStillCloses() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            browser.getOutputStream().write(request("/small/bye", "Connection: close\r\n").getBytes(StandardCharsets.ISO_8859_1));
            Response r = read(in);
            assertEquals("0123456789", r.text());
            assertTrue(r.head().toLowerCase(Locale.ROOT).contains("connection: close"), r.head());
            assertEquals(-1, in.read());
        }
    }

    @Test
    void largeSpooledBodyThenSmallRequestOnTheSameConnection() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            Response large = exchange(browser, in, "/large");
            assertFalse(large.head().toLowerCase(Locale.ROOT).contains("connection: close"), large.head());
            assertArrayEquals(pattern(LARGE), large.body());
            assertKeptOpen(exchange(browser, in, "/small/after-large"), "0123456789");
        }
        awaitRecorded(2);
        Entry large = recorded.stream().filter(e -> e.path().equals("/large")).findFirst().orElseThrow();
        assertNotNull(large.responseBody(), "the large body is spooled");
        assertTrue(large.responseSize() > LARGE);
        assertArrayEquals(pattern(LARGE), Arrays.copyOfRange(engine.history.bodies.load(large.responseBody()),
                (int) large.responseSize() - LARGE, (int) large.responseSize()));
    }

    @Test
    void sseOnAKeepAliveConnectionStillArrivesIncrementallyAndCancelCloses() throws Exception {
        try (Socket browser = browser()) {
            InputStream in = new BufferedInputStream(browser.getInputStream());
            assertKeptOpen(exchange(browser, in, "/small/first"), "0123456789");
            browser.getOutputStream().write(request("/events", "").getBytes(StandardCharsets.ISO_8859_1));
            StreamingBodiesTest.readHead(in);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            LiveStreams.Stream live = null;
            while (System.nanoTime() < deadline) {
                live = engine.liveStreams.snapshot().stream().filter(s -> s.target.endsWith("/events")).findFirst().orElse(null);
                if (live != null && live.preview().contains("data: hello")) break;
                Thread.sleep(10);
            }
            assertNotNull(live);
            assertTrue(live.preview().contains("data: hello"));
            assertFalse(live.complete());
            live.cancel();
            assertTrue(live.complete());
            assertEquals("Cancelled", live.status());
            byte[] rest = in.readAllBytes(); // EOF: a cancelled stream closes the connection
            assertTrue(new String(rest, StandardCharsets.ISO_8859_1).contains("data: hello") || rest.length == 0);
        }
    }

    @Test
    void mitmConnectKeepsTheTlsConnectionForSequentialRequests() throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("origin", cert.privateKey(), "pw".toCharArray(), new Certificate[] {cert.certificate()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "pw".toCharArray());
        SSLContext server = SSLContext.getInstance("TLS");
        server.init(kmf.getKeyManagers(), null, null);
        try (Origin tlsOrigin = new Origin(server.getServerSocketFactory().createServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), this::answer);
             Socket raw = browser()) {
            int port = tlsOrigin.server.getLocalPort();
            raw.getOutputStream().write(("CONNECT localhost:" + port + " HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            assertTrue(StreamingBodiesTest.readHead(raw.getInputStream()).startsWith("HTTP/1.1 200"));
            SSLSocket tls = trustAll(raw, "localhost", port);
            InputStream in = new BufferedInputStream(tls.getInputStream());
            for (String path : List.of("/small/1", "/small/2", "/chunked", "/small/3")) {
                tls.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                Response r = read(in);
                assertKeptOpen(r, path.equals("/chunked") ? "hello world" : "0123456789");
            }
        }
        awaitRecorded(4);
        assertTrue(recorded.stream().allMatch(Entry::tls));
    }

    // ---- helpers (also used by StreamingFixSpoolFailureTest) ----

    record Response(String head, byte[] body) {
        String text() { return new String(body, StandardCharsets.ISO_8859_1); }
    }

    private static void assertKeptOpen(Response r, String body) {
        assertTrue(r.head().startsWith("HTTP/1.1 200"), r.head());
        assertFalse(r.head().toLowerCase(Locale.ROOT).contains("connection: close"), "injected close: " + r.head());
        assertEquals(body, r.text());
    }

    private Socket browser() throws IOException {
        Socket s = new Socket("127.0.0.1", proxy);
        s.setSoTimeout(10_000);
        return s;
    }

    private String request(String path, String extra) {
        return "GET http://127.0.0.1:" + origin.server.getLocalPort() + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + extra + "\r\n";
    }

    private Response exchange(Socket browser, InputStream in, String path) throws IOException {
        browser.getOutputStream().write(request(path, "").getBytes(StandardCharsets.ISO_8859_1));
        browser.getOutputStream().flush();
        return read(in);
    }

    private void awaitRecorded(int n) throws InterruptedException {
        for (long end = System.currentTimeMillis() + 10_000; recorded.size() < n && System.currentTimeMillis() < end; ) Thread.sleep(20);
        assertTrue(recorded.size() >= n, "recorded " + recorded.size());
    }

    /** Reads exactly one response: Content-Length, chunked (decoded) or close-delimited. */
    static Response read(InputStream in) throws IOException {
        String head = StreamingBodiesTest.readHead(in);
        String lower = head.toLowerCase(Locale.ROOT);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        Matcher length = Pattern.compile("(?m)^content-length:\\s*(\\d+)").matcher(lower);
        if (lower.contains("transfer-encoding: chunked")) {
            for (int size; (size = Integer.parseInt(line(in).split(";", 2)[0].strip(), 16)) > 0; line(in)) body.write(in.readNBytes(size));
            while (!line(in).isEmpty()) { } // trailers
        } else if (length.find()) {
            body.write(in.readNBytes(Integer.parseInt(length.group(1))));
        } else {
            body.write(in.readAllBytes());
        }
        return new Response(head, body.toByteArray());
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        for (int c; (c = in.read()) != '\n'; ) { if (c < 0) throw new EOFException(); if (c != '\r') line.write(c); }
        return line.toString(StandardCharsets.ISO_8859_1);
    }

    static byte[] pattern(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) bytes[i] = (byte) (i % 251);
        return bytes;
    }

    static SSLSocket trustAll(Socket raw, String host, int port) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) { }
            public void checkServerTrusted(X509Certificate[] c, String a) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
        var params = s.getSSLParameters();
        params.setApplicationProtocols(new String[] {"http/1.1"});
        s.setSSLParameters(params);
        s.startHandshake();
        return s;
    }

    @FunctionalInterface
    interface Script { boolean answer(String head, OutputStream out) throws Exception; }

    /** Accepts any number of connections; each answers one request, then stays open until the peer closes. */
    static final class Origin implements AutoCloseable {
        final ServerSocket server;
        final List<String> heads = new CopyOnWriteArrayList<>();

        Origin(ServerSocket server, Script script) {
            this.server = server;
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        Thread.ofVirtual().start(() -> {
                            try (s) {
                                s.setSoTimeout(15_000);
                                InputStream in = s.getInputStream();
                                String head = StreamingBodiesTest.readHead(in);
                                heads.add(head);
                                if (script.answer(head, s.getOutputStream())) while (in.read() >= 0) { }
                            } catch (Exception ignored) {
                                // the test asserts what the browser side saw
                            }
                        });
                    } catch (IOException closed) {
                        return;
                    }
                }
            });
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
