package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.PacEndpoint;
import com.sun.net.httpserver.HttpServer;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

class SocksAndPacTest {
    @TempDir Path tmp;
    private Engine engine;
    private HttpServer plain;
    private EventLoopGroup tlsGroup;
    private Channel tlsServer;
    private final List<Entry> history = Collections.synchronizedList(new ArrayList<>());
    private int proxy;

    @BeforeEach
    void setUp() throws Exception {
        plain = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        plain.createContext("/", ex -> {
            byte[] body = ("plain " + ex.getRequestURI()).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        plain.start();
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate()).build();
        tlsGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        tlsServer = new ServerBootstrap().group(tlsGroup).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(ssl.newHandler(ch.alloc()), new HttpServerCodec(), new HttpObjectAggregator(65536),
                                new SimpleChannelInboundHandler<FullHttpRequest>() {
                                    @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest r) {
                                        byte[] body = ("secure " + r.uri()).getBytes(StandardCharsets.UTF_8);
                                        var res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                        res.headers().set(HttpHeaderNames.CONTENT_LENGTH, body.length);
                                        ctx.writeAndFlush(res);
                                    }
                                });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), history::add);
        proxy = freePort();
        engine.startProxy("127.0.0.1", proxy);
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        plain.stop(0);
        tlsServer.close().sync();
        tlsGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS);
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) { return s.getLocalPort(); }
    }

    private int plainPort() { return plain.getAddress().getPort(); }
    private int tlsPort() { return ((InetSocketAddress) tlsServer.localAddress()).getPort(); }

    // ---- a hand-rolled SOCKS5 client (RFC 1928 / 1929) ----

    private static Socket socksConnect(int socksPort, String host, int port, String user, String pass) throws Exception {
        Socket s = new Socket("127.0.0.1", socksPort);
        s.setSoTimeout(10_000);
        OutputStream out = s.getOutputStream();
        DataInputStream in = new DataInputStream(s.getInputStream());
        out.write(user == null ? new byte[] {5, 1, 0} : new byte[] {5, 1, 2});
        assertEquals(5, in.read());
        int method = in.read();
        assertEquals(user == null ? 0 : 2, method, "method chosen by the server");
        if (user != null) {
            ByteArrayOutputStream auth = new ByteArrayOutputStream();
            auth.write(1); auth.write(user.length()); auth.write(user.getBytes(StandardCharsets.UTF_8));
            auth.write(pass.length()); auth.write(pass.getBytes(StandardCharsets.UTF_8));
            out.write(auth.toByteArray());
            assertEquals(1, in.read());
            assertEquals(0, in.read(), "auth accepted");
        }
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(new byte[] {5, 1, 0, 3, (byte) host.length()});
        req.write(host.getBytes(StandardCharsets.US_ASCII));
        req.write(port >> 8); req.write(port & 0xff);
        out.write(req.toByteArray());
        byte[] reply = new byte[10];
        in.readFully(reply);
        assertEquals(5, reply[0]);
        assertEquals(0, reply[1], "CONNECT succeeded");
        return s;
    }

    private static String exchange(Socket s, String request) throws Exception {
        s.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
        s.getOutputStream().flush();
        InputStream in = s.getInputStream();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        in.transferTo(out);
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    private static SSLSocket tls(Socket raw, String host, int port) throws Exception {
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

    private Entry awaitHistory(int n) throws InterruptedException {
        for (long end = System.currentTimeMillis() + 10_000; history.size() < n && System.currentTimeMillis() < end; ) Thread.sleep(20);
        assertTrue(history.size() >= n, "history entries: " + history.size());
        return history.get(n - 1);
    }

    private static List<Object> shape(Entry e) {
        String res = new String(e.response(), StandardCharsets.ISO_8859_1);
        return List.of(e.host(), e.port(), e.tls(), e.method(), e.path(), e.status(), res.substring(res.indexOf("\r\n\r\n")));
    }

    @Test
    void socksConnectTrafficLandsInHistoryExactlyLikeHttpConnect() throws Exception {
        int socks = engine.startSocks(0, null, null);
        assertTrue(socks > 0 && socks == engine.socksPort());

        // HTTPS: HTTP CONNECT through the proxy, then the same through SOCKS5
        try (Socket s = new Socket("127.0.0.1", proxy)) {
            s.setSoTimeout(10_000);
            s.getOutputStream().write(("CONNECT localhost:" + tlsPort() + " HTTP/1.1\r\nHost: localhost:" + tlsPort() + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            byte[] head = new byte[1024];
            int n = s.getInputStream().read(head);
            assertTrue(new String(head, 0, n, StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 200"));
            String res = exchange(tls(s, "localhost", tlsPort()), "GET /secure?a=1 HTTP/1.1\r\nHost: localhost:" + tlsPort() + "\r\nConnection: close\r\n\r\n");
            assertTrue(res.endsWith("secure /secure?a=1"), res);
        }
        try (Socket s = socksConnect(socks, "localhost", tlsPort(), null, null)) {
            String res = exchange(tls(s, "localhost", tlsPort()), "GET /secure?a=1 HTTP/1.1\r\nHost: localhost:" + tlsPort() + "\r\nConnection: close\r\n\r\n");
            assertTrue(res.endsWith("secure /secure?a=1"), res);
        }
        Entry viaConnect = awaitHistory(1), viaSocks = awaitHistory(2);
        assertEquals(shape(viaConnect), shape(viaSocks), "same History entry for the same HTTPS request");
        assertTrue(viaSocks.tls());

        // Plain HTTP: absolute-form through the HTTP proxy, then a SOCKS5 tunnel to port N carrying origin-form
        try (Socket s = new Socket("127.0.0.1", proxy)) {
            s.setSoTimeout(10_000);
            exchange(s, "GET http://127.0.0.1:" + plainPort() + "/p HTTP/1.1\r\nHost: 127.0.0.1:" + plainPort() + "\r\nConnection: close\r\n\r\n");
        }
        try (Socket s = socksConnect(socks, "127.0.0.1", plainPort(), null, null)) {
            String res = exchange(s, "GET /p HTTP/1.1\r\nHost: 127.0.0.1:" + plainPort() + "\r\nConnection: close\r\n\r\n");
            assertTrue(res.startsWith("HTTP/1.1 200") && res.endsWith("plain /p"), res);
        }
        assertEquals(shape(awaitHistory(3)), shape(awaitHistory(4)), "same History entry for the same plain request");
        assertFalse(awaitHistory(4).tls());
    }

    @Test
    void authenticationAndUnsupportedCommandsAreRefused() throws Exception {
        int socks = engine.startSocks(0, "tester", "s3cret-pass");
        assertTrue(engine.socksAuthenticated());
        try (Socket s = new Socket("127.0.0.1", socks)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(new byte[] {5, 1, 0});
            assertArrayEquals(new byte[] {5, (byte) 0xff}, s.getInputStream().readNBytes(2), "no-auth is not accepted when a password is set");
        }
        try (Socket s = new Socket("127.0.0.1", socks)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(new byte[] {5, 1, 2, 1, 6, 't', 'e', 's', 't', 'e', 'r', 5, 'w', 'r', 'o', 'n', 'g'});
            assertArrayEquals(new byte[] {5, 2}, s.getInputStream().readNBytes(2));
            byte[] status = s.getInputStream().readNBytes(2);
            assertEquals(1, status[0]);
            assertNotEquals(0, status[1], "a wrong password fails");
        }
        try (Socket s = socksConnect(socks, "127.0.0.1", plainPort(), "tester", "s3cret-pass")) {
            assertTrue(exchange(s, "GET /auth HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").endsWith("plain /auth"));
        }
        engine.stopSocks();
        int open = engine.startSocks(0, null, null);
        try (Socket s = new Socket("127.0.0.1", open)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(new byte[] {5, 1, 0});
            s.getInputStream().readNBytes(2);
            s.getOutputStream().write(new byte[] {5, 3, 0, 1, 127, 0, 0, 1, 0, 53});   // UDP ASSOCIATE
            byte[] reply = s.getInputStream().readNBytes(2);
            assertEquals(7, reply[1], "command not supported");
        }
        assertThrows(IllegalArgumentException.class, () -> engine.startSocks(0, "", "x"));
    }

    @Test
    void thePacEndpointServesFindProxyForUrlForThisProxy() throws Exception {
        engine.setPacEnabled(true);
        assertEquals("http://127.0.0.1:" + proxy + "/proxy.pac", engine.pacUrl());
        String res = rawGet(proxy, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assertTrue(res.startsWith("HTTP/1.1 200"), res);
        assertTrue(res.contains("content-type: " + PacEndpoint.CONTENT_TYPE) || res.contains("Content-Type: " + PacEndpoint.CONTENT_TYPE), res);
        Matcher m = Pattern.compile("function FindProxyForURL\\(url, host\\) \\{\\s*return \"([^\"]*)\";\\s*}").matcher(res);
        assertTrue(m.find(), res);
        assertEquals("PROXY 127.0.0.1:" + proxy, m.group(1), "every URL goes through this proxy");
        String head = rawGet(proxy, "HEAD /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200") && head.endsWith("\r\n\r\n"), "HEAD has no body");
        assertTrue(history.isEmpty(), "the PAC file is Harpoon's own endpoint, not recorded traffic");

        int moved = freePort();
        engine.startProxy("127.0.0.1", moved);
        assertTrue(rawGet(moved, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").contains("PROXY 127.0.0.1:" + moved),
                "the script follows the proxy to its new port");
    }

    @Test
    void withBothOffTheHttpProxyBehavesExactlyAsBefore() throws Exception {
        assertEquals(-1, engine.socksPort());
        assertFalse(engine.pacEnabled());
        assertTrue(rawGet(proxy, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").startsWith("HTTP/1.1 400"), "no PAC unless switched on");
        String res = rawGet(proxy, "GET http://127.0.0.1:" + plainPort() + "/r HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assertTrue(res.endsWith("plain /r"), res);
        assertEquals("/r", awaitHistory(1).path());

        int socks = engine.startSocks(0, null, null);
        engine.stopSocks();
        // The port is free again: binding it fails while a listener still holds it. Connecting to a just-closed
        // ephemeral port proves nothing: on Linux the client may be given that very port and connect to itself.
        try (ServerSocket probe = new ServerSocket(socks, 1, InetAddress.getByName("127.0.0.1"))) {
            assertEquals(socks, probe.getLocalPort(), "the listener is really closed");
        }
        engine.setPacEnabled(true);
        engine.setPacEnabled(false);
        assertTrue(rawGet(proxy, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").startsWith("HTTP/1.1 400"));
        assertTrue(rawGet(proxy, "GET http://127.0.0.1:" + plainPort() + "/r2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").endsWith("plain /r2"));
    }

    private static String rawGet(int port, String request) throws Exception {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(10_000);
            return exchange(s, request);
        }
    }
}
