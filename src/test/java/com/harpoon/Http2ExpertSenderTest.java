package com.harpoon;

import com.harpoon.core.AuditLog;
import com.harpoon.core.CertAuthority;
import com.harpoon.core.Http2ExpertSender;
import com.harpoon.core.Http2ExpertSender.Header;
import com.harpoon.core.Scope;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.buffer.UnpooledByteBufAllocator;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http2.DefaultHttp2DataFrame;
import io.netty.handler.codec.http2.DefaultHttp2GoAwayFrame;
import io.netty.handler.codec.http2.DefaultHttp2Headers;
import io.netty.handler.codec.http2.DefaultHttp2HeadersFrame;
import io.netty.handler.codec.http2.DefaultHttp2ResetFrame;
import io.netty.handler.codec.http2.Http2DataFrame;
import io.netty.handler.codec.http2.Http2Error;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2FrameStream;
import io.netty.handler.codec.http2.Http2Headers;
import io.netty.handler.codec.http2.Http2HeadersFrame;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslHandler;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.ResourceLeakDetector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The HTTP/2 expert sender against a local Netty h2 server (cleartext prior knowledge and TLS+ALPN). */
class Http2ExpertSenderTest {

    @TempDir
    Path tmp;

    private MultiThreadIoEventLoopGroup group;
    private Channel h2cServer;
    private Channel tlsServer;
    private int h2cPort;
    private int tlsPort;
    private final AtomicInteger tlsConnections = new AtomicInteger();
    /** Every header block the server received, in wire order. */
    private final List<List<String>> received = new CopyOnWriteArrayList<>();
    private final List<String> leaks = new CopyOnWriteArrayList<>();
    /** Counted down when the server side of a connection that asked for /hang goes inactive. */
    private final java.util.concurrent.CountDownLatch hangArrived = new java.util.concurrent.CountDownLatch(1);
    private final java.util.concurrent.CountDownLatch hangClosed = new java.util.concurrent.CountDownLatch(1);
    private Handler leakHandler;
    private ResourceLeakDetector.Level previousLevel;

    @BeforeEach
    void setUp() throws Exception {
        previousLevel = ResourceLeakDetector.getLevel();
        ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.PARANOID);
        leakHandler = new Handler() {
            @Override
            public void publish(LogRecord r) {
                if (r.getMessage() != null && r.getMessage().contains("LEAK")) {
                    leaks.add(r.getMessage());
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger.getLogger("io.netty.util.ResourceLeakDetector").addHandler(leakHandler);

        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        h2cServer = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(Http2FrameCodecBuilder.forServer().build(), new ServerHandler());
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        h2cPort = ((java.net.InetSocketAddress) h2cServer.localAddress()).getPort();

        CertAuthority ca = CertAuthority.loadOrCreate(tmp.resolve("ca"));
        var sslCtx = ca.serverContext("localhost");
        tlsServer = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        tlsConnections.incrementAndGet();
                        SslHandler ssl = sslCtx.newHandler(ch.alloc());
                        ch.pipeline().addLast(ssl);
                        ssl.handshakeFuture().addListener(f -> {
                            if (f.isSuccess() && ApplicationProtocolNames.HTTP_2.equals(ssl.applicationProtocol())) {
                                ch.pipeline().addLast(Http2FrameCodecBuilder.forServer().build(), new ServerHandler());
                            } else {
                                ch.close();
                            }
                        });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        tlsPort = ((java.net.InetSocketAddress) tlsServer.localAddress()).getPort();
    }

    @AfterEach
    void tearDown() throws Exception {
        h2cServer.close().sync();
        tlsServer.close().sync();
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).sync();
        Logger.getLogger("io.netty.util.ResourceLeakDetector").removeHandler(leakHandler);
        ResourceLeakDetector.setLevel(previousLevel);
    }

    /** Answers by path: /rst resets the stream, /goaway sends GOAWAY, anything else 200 + body + trailers. */
    private final class ServerHandler extends ChannelInboundHandlerAdapter {
        private boolean hanging;

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            if (hanging) {
                hangClosed.countDown();
            }
            super.channelInactive(ctx);
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            try {
                if (msg instanceof Http2HeadersFrame hf) {
                    List<String> block = new ArrayList<>();
                    hf.headers().forEach(e -> block.add(e.getKey() + ": " + e.getValue()));
                    received.add(block);
                    if (hf.isEndStream()) {
                        answer(ctx, hf.stream(), hf.headers());
                    } else {
                        ctx.channel().attr(io.netty.util.AttributeKey.<Http2Headers>valueOf("h")).set(hf.headers());
                    }
                } else if (msg instanceof Http2DataFrame df && df.isEndStream()) {
                    answer(ctx, df.stream(), ctx.channel().attr(io.netty.util.AttributeKey.<Http2Headers>valueOf("h")).get());
                }
            } finally {
                ReferenceCountUtil.release(msg);
            }
        }

        private void answer(ChannelHandlerContext ctx, Http2FrameStream stream, Http2Headers req) {
            String path = req.path() == null ? "" : req.path().toString();
            if (path.equals("/rst")) {
                ctx.writeAndFlush(new DefaultHttp2ResetFrame(Http2Error.CANCEL).stream(stream));
                return;
            }
            if (path.equals("/hang")) { // never answers
                hanging = true;
                hangArrived.countDown();
                return;
            }
            if (path.equals("/big")) { // 5 x 1000 bytes
                ctx.write(new DefaultHttp2HeadersFrame(new DefaultHttp2Headers().status("200")).stream(stream));
                for (int i = 0; i < 5; i++) {
                    byte[] chunk = new byte[1000];
                    java.util.Arrays.fill(chunk, (byte) ('a' + i));
                    ctx.write(new DefaultHttp2DataFrame(Unpooled.wrappedBuffer(chunk), i == 4).stream(stream));
                }
                ctx.flush();
                return;
            }
            if (path.equals("/goaway")) {
                ctx.writeAndFlush(new DefaultHttp2GoAwayFrame(Http2Error.ENHANCE_YOUR_CALM,
                        Unpooled.copiedBuffer("calm down", StandardCharsets.UTF_8))).addListener(f -> ctx.close());
                return;
            }
            if (path.equals("/settings")) { // a later SETTINGS frame changes one value only
                ctx.write(new io.netty.handler.codec.http2.DefaultHttp2SettingsFrame(
                        new io.netty.handler.codec.http2.Http2Settings().maxConcurrentStreams(7)));
                ctx.write(new io.netty.handler.codec.http2.DefaultHttp2SettingsFrame(
                        new io.netty.handler.codec.http2.Http2Settings().headerTableSize(0)));
            }
            Http2Headers h = new DefaultHttp2Headers().status("200").add("content-type", "text/plain")
                    .add("x-seen-authority", req.authority() == null ? "" : req.authority());
            ctx.write(new DefaultHttp2HeadersFrame(h).stream(stream));
            ctx.write(new DefaultHttp2DataFrame(Unpooled.copiedBuffer("hello " + path, StandardCharsets.UTF_8)).stream(stream));
            ctx.writeAndFlush(new DefaultHttp2HeadersFrame(new DefaultHttp2Headers().add("grpc-status", "0"), true).stream(stream));
        }
    }

    private static List<Header> headers(String authority, String path) {
        return List.of(new Header(":method", "POST"), new Header(":scheme", "http"), new Header(":authority", authority),
                new Header(":path", path), new Header("x-first", "1"), new Header("accept", "*/*"), new Header("x-last", "2"));
    }

    private Http2ExpertSender.Result send(Http2ExpertSender s, boolean tls, String authority, String path, byte[] body)
            throws Exception {
        return s.send(new Http2ExpertSender.Request("127.0.0.1", tls ? tlsPort : h2cPort, tls, !tls,
                headers(authority, path), body, true), 10_000).get(15, TimeUnit.SECONDS);
    }

    @Test
    void editedPseudoHeadersArriveAsEditedAndTheFrameLogMatches() throws Exception {
        Http2ExpertSender s = new Http2ExpertSender(group, null);
        Http2ExpertSender.Result r = send(s, false, "edited.example:8443", "/edited/path?x=1",
                "body!".getBytes(StandardCharsets.UTF_8));
        assertTrue(r.ok(), r.error());
        assertEquals(200, r.status());
        assertEquals("hello /edited/path?x=1", new String(r.body(), StandardCharsets.UTF_8));
        assertEquals(List.of(new Header("grpc-status", "0")), r.trailers(), "trailers are shown separately");
        assertTrue(r.headers().contains(new Header("x-seen-authority", "edited.example:8443")));

        List<String> block = received.get(0);
        assertEquals(List.of(":method: POST", ":scheme: http", ":authority: edited.example:8443", ":path: /edited/path?x=1",
                "x-first: 1", "accept: */*", "x-last: 2"), block, "pseudo-headers and header order arrive as typed");

        List<String> out = r.frames().stream().filter(f -> f.direction() == Http2ExpertSender.Direction.OUT)
                .map(f -> f.type() + "/" + f.streamId() + "/" + f.flags()).toList();
        assertTrue(out.contains("HEADERS/3/END_HEADERS") && out.contains("DATA/3/END_STREAM"), out.toString());
        List<String> in = r.frames().stream().filter(f -> f.direction() == Http2ExpertSender.Direction.IN)
                .map(f -> f.type() + "/" + f.streamId() + "/" + f.flags()).toList();
        assertTrue(in.contains("SETTINGS/0/"), in.toString());
        int h = in.indexOf("HEADERS/3/END_HEADERS");
        int d = in.indexOf("DATA/3/");
        int t = in.indexOf("HEADERS/3/END_STREAM END_HEADERS");
        assertTrue(h >= 0 && d > h && t > d, "response HEADERS, DATA, trailer HEADERS in order: " + in);
        Http2ExpertSender.Frame data = r.frames().stream().filter(f -> f.type().equals("DATA")
                && f.direction() == Http2ExpertSender.Direction.OUT).findFirst().orElseThrow();
        assertEquals(5, data.length());
        assertFalse(r.frames().stream().anyMatch(f -> f.detail().contains("edited.example")),
                "the frame log lists header names, not values");
        assertFalse(r.localSettings().isEmpty());
        assertFalse(r.remoteSettings().isEmpty() && r.frames().stream().noneMatch(f -> f.type().equals("SETTINGS")));
    }

    @Test
    void tlsForcesAlpnH2OnADedicatedConnectionAndLeavesThePoolAlone() throws Exception {
        Upstream upstream = new Upstream(group);
        byte[] get = ("GET /pooled HTTP/1.1\r\nHost: 127.0.0.1:" + tlsPort + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        upstream.send("127.0.0.1", tlsPort, true, get).get(10, TimeUnit.SECONDS);
        upstream.send("127.0.0.1", tlsPort, true, get).get(10, TimeUnit.SECONDS);
        assertEquals(1, tlsConnections.get(), "Upstream pools its h2 connection");

        Http2ExpertSender s = new Http2ExpertSender(group, null);
        Http2ExpertSender.Result r = send(s, true, "tls.example", "/expert", new byte[0]);
        assertTrue(r.ok(), r.error());
        assertEquals("hello /expert", new String(r.body(), StandardCharsets.UTF_8));
        assertEquals(2, tlsConnections.get(), "the expert send uses its own connection");

        upstream.send("127.0.0.1", tlsPort, true, get).get(10, TimeUnit.SECONDS);
        assertEquals(2, tlsConnections.get(), "pooled proxy traffic still reuses its connection");
    }

    @Test
    void aLaterSettingsFrameKeepsTheValuesItDoesNotName() throws Exception {
        Http2ExpertSender.Result r = send(new Http2ExpertSender(group, null), false, "x", "/settings", new byte[0]);
        assertTrue(r.ok(), r.error());
        assertEquals(7L, r.remoteSettings().get("MAX_CONCURRENT_STREAMS"), r.remoteSettings().toString());
        assertEquals(0L, r.remoteSettings().get("HEADER_TABLE_SIZE"), r.remoteSettings().toString());
    }

    @Test
    void rstStreamAndGoAwayAreSurfaced() throws Exception {
        Http2ExpertSender s = new Http2ExpertSender(group, null);
        Http2ExpertSender.Result rst = send(s, false, "x", "/rst", new byte[0]);
        assertFalse(rst.ok());
        assertEquals(Http2Error.CANCEL.code(), rst.resetCode());
        assertEquals("CANCEL", rst.resetName());
        assertTrue(rst.error().contains("RST_STREAM CANCEL"), rst.error());
        assertTrue(rst.frames().stream().anyMatch(f -> f.type().equals("RST_STREAM") && f.direction() == Http2ExpertSender.Direction.IN));

        Http2ExpertSender.Result ga = send(s, false, "x", "/goaway", new byte[0]);
        assertFalse(ga.ok());
        assertNotNull(ga.goAway());
        assertEquals("ENHANCE_YOUR_CALM", ga.goAway().errorName());
        assertEquals("calm down", ga.goAway().debug());
        assertTrue(ga.frames().stream().anyMatch(f -> f.type().equals("GOAWAY") && f.direction() == Http2ExpertSender.Direction.IN));
    }

    @Test
    void validationScopeAndCleartextChoiceAreExplicit() throws Exception {
        Http2ExpertSender s = new Http2ExpertSender(group, null);
        List<Header> upper = List.of(new Header(":method", "GET"), new Header(":scheme", "http"),
                new Header(":authority", "x"), new Header(":path", "/"), new Header("X-Upper", "1"));
        Http2ExpertSender.Result invalid = s.send(new Http2ExpertSender.Request("127.0.0.1", h2cPort, false, true, upper,
                null, true), 5000).get(10, TimeUnit.SECONDS);
        assertFalse(invalid.ok());
        assertTrue(invalid.error().startsWith("Header validation failed"), invalid.error());
        assertTrue(received.isEmpty(), "nothing is sent when validation fails");

        Http2ExpertSender.Result noPrior = s.send(new Http2ExpertSender.Request("127.0.0.1", h2cPort, false, false,
                headers("x", "/"), null, true), 5000).get(10, TimeUnit.SECONDS);
        assertTrue(noPrior.error().contains("prior knowledge"), noPrior.error());

        Scope scope = new Scope();
        ScopeGuard guard = ScopeGuard.inMemory(scope, AuditLog.inMemory());
        guard.setMode(ScopeGuard.Mode.BLOCK);
        Http2ExpertSender guarded = new Http2ExpertSender(group, guard);
        Http2ExpertSender.Result blocked = send(guarded, false, "x", "/", new byte[0]);
        assertTrue(blocked.error().startsWith("Blocked: host is out of scope"), blocked.error());
        assertTrue(received.isEmpty(), "the scope guard applies before connecting");
        scope.add("127.0.0.1");
        assertTrue(send(guarded, false, "x", "/", new byte[0]).ok());
    }

    @Test
    void noByteBufLeaksUnderTheParanoidDetector() throws Exception {
        Http2ExpertSender s = new Http2ExpertSender(group, null);
        for (int i = 0; i < 10; i++) {
            send(s, false, "a", "/leak" + i, ("payload-" + i).getBytes(StandardCharsets.UTF_8));
            send(s, false, "a", "/rst", new byte[0]);
            send(s, true, "a", "/tls" + i, new byte[0]);
        }
        send(s, false, "a", "/goaway", new byte[0]);
        // Truncated bodies, cancelled sends and proxied sends (accepted and refused) release everything too.
        Http2ExpertSender small = com.harpoon.core.Http2ExpertAccess.withMaxBody(group, 1500);
        try (ConnectProxy ok = new ConnectProxy(false); ConnectProxy refusing = new ConnectProxy(true)) {
            Upstream upstream = new Upstream(group);
            Http2ExpertSender proxied = new Http2ExpertSender(group, null, upstream);
            for (int i = 0; i < 5; i++) {
                send(small, false, "a", "/big", new byte[0]);
                var hang = s.send(new Http2ExpertSender.Request("127.0.0.1", h2cPort, false, true, headers("a", "/hang"),
                        ("cancel-" + i).getBytes(StandardCharsets.UTF_8), true), 20_000);
                if (i % 2 == 0) {
                    Thread.sleep(50);
                }
                hang.cancel(true);
                upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", ok.port(), "", ""));
                assertTrue(send(proxied, i % 2 == 0, "a", "/proxied" + i, ("p" + i).getBytes(StandardCharsets.UTF_8)).ok());
                upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", refusing.port(), "", ""));
                assertFalse(send(proxied, i % 2 == 0, "a", "/refused" + i, ("p" + i).getBytes(StandardCharsets.UTF_8)).ok());
            }
        }
        // Sızıntılar GC'den sonra yeni tahsislerde raporlanır.
        for (int round = 0; round < 5; round++) {
            System.gc();
            Thread.sleep(50);
            for (int k = 0; k < 200; k++) {
                ByteBuf b = UnpooledByteBufAllocator.DEFAULT.directBuffer(64);
                b.release();
                ByteBuf p = io.netty.buffer.PooledByteBufAllocator.DEFAULT.buffer(64);
                p.release();
            }
        }
        assertTrue(leaks.isEmpty(), "ByteBuf leaks reported: " + leaks);
        assertNull(null);
    }

    /**
     * A minimal HTTP CONNECT proxy: records every request line and Proxy-Authorization it saw and tunnels the bytes
     * to 127.0.0.1:(port of the CONNECT target), whatever the target name is; {@code refuse} answers 403 instead.
     */
    private static final class ConnectProxy implements AutoCloseable {
        final java.net.ServerSocket server = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress());
        final List<String> requestLines = new CopyOnWriteArrayList<>();
        final List<String> heads = new CopyOnWriteArrayList<>();
        final List<java.net.Socket> sockets = new CopyOnWriteArrayList<>();
        final boolean refuse;

        ConnectProxy(boolean refuse) throws Exception {
            this.refuse = refuse;
            daemon(() -> {
                while (!server.isClosed()) {
                    java.net.Socket client = server.accept();
                    sockets.add(client);
                    daemon(() -> serve(client));
                }
            });
        }

        int port() {
            return server.getLocalPort();
        }

        private void serve(java.net.Socket client) throws Exception {
            java.io.InputStream in = client.getInputStream();
            java.io.ByteArrayOutputStream head = new java.io.ByteArrayOutputStream();
            int b;
            while ((b = in.read()) >= 0) {
                head.write(b);
                byte[] h = head.toByteArray();
                int n = h.length;
                if (n >= 4 && h[n - 4] == '\r' && h[n - 3] == '\n' && h[n - 2] == '\r' && h[n - 1] == '\n') {
                    break;
                }
            }
            String text = head.toString(StandardCharsets.ISO_8859_1);
            heads.add(text);
            String line = text.lines().findFirst().orElse("");
            requestLines.add(line);
            if (refuse || !line.startsWith("CONNECT ")) {
                client.getOutputStream().write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                client.close();
                return;
            }
            String target = line.split(" ")[1];
            int port = Integer.parseInt(target.substring(target.lastIndexOf(':') + 1));
            java.net.Socket up = new java.net.Socket("127.0.0.1", port);
            sockets.add(up);
            client.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            client.getOutputStream().flush();
            daemon(() -> pump(up, client));
            pump(client, up);
        }

        private static void pump(java.net.Socket from, java.net.Socket to) throws Exception {
            try {
                from.getInputStream().transferTo(to.getOutputStream());
            } finally {
                from.close();
                to.close();
            }
        }

        private interface Job {
            void run() throws Exception;
        }

        private static void daemon(Job job) {
            Thread t = new Thread(() -> {
                try {
                    job.run();
                } catch (Exception closed) {
                    // socket closed: the tunnel is over
                }
            }, "test-connect-proxy");
            t.setDaemon(true);
            t.start();
        }

        @Override
        public void close() throws Exception {
            server.close();
            for (java.net.Socket s : sockets) {
                s.close();
            }
        }
    }

    @Test
    void theConfiguredUpstreamProxyIsUsedAndReadPerSend() throws Exception {
        try (ConnectProxy proxy = new ConnectProxy(false)) {
            Upstream upstream = new Upstream(group);
            Http2ExpertSender s = new Http2ExpertSender(group, null, upstream);
            assertNull(s.proxyLabel());
            // No proxy configured yet: direct.
            Http2ExpertSender.Result direct = send(s, false, "x", "/direct", new byte[0]);
            assertTrue(direct.ok(), direct.error());
            assertNull(direct.viaProxy());
            assertTrue(proxy.requestLines.isEmpty());

            upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "", ""));
            assertEquals("127.0.0.1:" + proxy.port(), s.proxyLabel());

            // TLS + ALPN h2 end to end through the tunnel; the name is not resolved locally (it cannot be).
            int before = tlsConnections.get();
            Http2ExpertSender.Result tls = s.send(new Http2ExpertSender.Request("expert-target.invalid", tlsPort, true, false,
                    headers("tls.example", "/via-proxy"), "p".getBytes(StandardCharsets.UTF_8), true), 10_000)
                    .get(15, TimeUnit.SECONDS);
            assertTrue(tls.ok(), tls.error());
            assertEquals(200, tls.status());
            assertEquals("hello /via-proxy", new String(tls.body(), StandardCharsets.UTF_8));
            assertEquals("127.0.0.1:" + proxy.port(), tls.viaProxy());
            assertEquals(List.of("CONNECT expert-target.invalid:" + tlsPort + " HTTP/1.1"), List.copyOf(proxy.requestLines));
            assertEquals(before + 1, tlsConnections.get(), "the target saw the tunnelled TLS connection");
            assertTrue(tls.frames().stream().anyMatch(f -> f.type().equals("HEADERS") && f.direction() == Http2ExpertSender.Direction.IN));

            // Cleartext prior knowledge through the same proxy.
            Http2ExpertSender.Result h2c = s.send(new Http2ExpertSender.Request("expert-h2c.invalid", h2cPort, false, true,
                    headers("x", "/h2c-via-proxy"), null, true), 10_000).get(15, TimeUnit.SECONDS);
            assertTrue(h2c.ok(), h2c.error());
            assertEquals("hello /h2c-via-proxy", new String(h2c.body(), StandardCharsets.UTF_8));
            assertEquals("CONNECT expert-h2c.invalid:" + h2cPort + " HTTP/1.1", proxy.requestLines.get(1));

            // The scope guard still judges the real target, before anything reaches the proxy.
            Scope scope = new Scope();
            ScopeGuard guard = ScopeGuard.inMemory(scope, AuditLog.inMemory());
            guard.setMode(ScopeGuard.Mode.BLOCK);
            Http2ExpertSender guarded = new Http2ExpertSender(group, guard, upstream);
            Http2ExpertSender.Result blocked = guarded.send(new Http2ExpertSender.Request("expert-target.invalid", tlsPort, true,
                    false, headers("x", "/blocked"), null, true), 10_000).get(15, TimeUnit.SECONDS);
            assertTrue(blocked.error().startsWith("Blocked: host is out of scope"), blocked.error());
            assertEquals(2, proxy.requestLines.size(), "a blocked send never reaches the proxy");

            // Back to direct at runtime.
            upstream.setProxyConfig(UpstreamProxyConfig.none());
            assertTrue(send(s, false, "x", "/direct-again", new byte[0]).ok());
            assertEquals(2, proxy.requestLines.size());
        }
    }

    @Test
    void aRefusingUpstreamProxyIsReportedWithoutCredentials() throws Exception {
        try (ConnectProxy proxy = new ConnectProxy(true)) {
            Upstream upstream = new Upstream(group);
            upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "proxy-user", "s3cr3t-proxy-pw"));
            Http2ExpertSender s = new Http2ExpertSender(group, null, upstream);
            for (boolean tls : new boolean[] {true, false}) {
                Http2ExpertSender.Result r = s.send(new Http2ExpertSender.Request("expert-target.invalid", tls ? tlsPort : h2cPort,
                        tls, !tls, headers("x", "/refused"), null, true), 10_000).get(15, TimeUnit.SECONDS);
                assertFalse(r.ok());
                assertTrue(r.error().startsWith("Upstream proxy connect failed"), r.error());
                String all = r.error() + r.viaProxy() + r.frames() + s.proxyLabel();
                assertFalse(all.contains("s3cr3t-proxy-pw") || all.contains("proxy-user"), all);
                assertFalse(all.contains(java.util.Base64.getEncoder().encodeToString(
                        "proxy-user:s3cr3t-proxy-pw".getBytes(StandardCharsets.UTF_8))), all);
            }
            assertTrue(proxy.heads.get(0).toLowerCase(java.util.Locale.ROOT).contains("proxy-authorization: basic "),
                    "the credentials do go to the proxy");
            assertTrue(received.isEmpty(), "nothing reached the target");
        }
    }

    @Test
    void aBodyOverTheLimitIsCutAtTheLimitAndFlagged() throws Exception {
        Http2ExpertSender small = com.harpoon.core.Http2ExpertAccess.withMaxBody(group, 2500);
        Http2ExpertSender.Result cut = send(small, false, "x", "/big", new byte[0]);
        assertTrue(cut.ok(), cut.error());
        assertTrue(cut.truncated());
        assertEquals(2500, cut.body().length);
        assertEquals('a', cut.body()[0]);
        assertEquals('c', cut.body()[2499]);
        assertEquals(5000, cut.frames().stream().filter(f -> f.type().equals("DATA")
                && f.direction() == Http2ExpertSender.Direction.IN).mapToInt(Http2ExpertSender.Frame::length).sum(),
                "the frame log still shows the whole stream");

        Http2ExpertSender.Result whole = send(new Http2ExpertSender(group, null), false, "x", "/big", new byte[0]);
        assertTrue(whole.ok(), whole.error());
        assertFalse(whole.truncated());
        assertEquals(5000, whole.body().length);
        Http2ExpertSender.Result exact = send(com.harpoon.core.Http2ExpertAccess.withMaxBody(group, 5000), false, "x", "/big",
                new byte[0]);
        assertFalse(exact.truncated(), "a body of exactly the limit is complete");
        assertEquals(5000, exact.body().length);
    }

    @Test
    void cancellingTheFutureClosesTheDedicatedConnection() throws Exception {
        Http2ExpertSender s = new Http2ExpertSender(group, null);
        var f = s.send(new Http2ExpertSender.Request("127.0.0.1", h2cPort, false, true, headers("x", "/hang"), null, true),
                20_000);
        assertTrue(hangArrived.await(10, TimeUnit.SECONDS), "the request reached the server");
        assertFalse(f.isDone());
        long t0 = System.nanoTime();
        assertTrue(f.cancel(true));
        assertTrue(hangClosed.await(5, TimeUnit.SECONDS), "the server sees the connection close");
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < 5000);
        assertTrue(f.isCancelled());

        // A cancel that arrives before the connection is up closes it too: nothing is ever sent.
        int before = received.size();
        var early = s.send(new Http2ExpertSender.Request("127.0.0.1", h2cPort, false, true, headers("x", "/early"), null, true),
                20_000);
        early.cancel(true);
        Thread.sleep(500);
        assertTrue(early.isCancelled());
        assertTrue(received.stream().skip(before).noneMatch(b -> b.contains(":path: /early")), received.toString());
        // The sender is still usable afterwards.
        assertTrue(send(s, false, "x", "/after-cancel", new byte[0]).ok());
    }

    @Test
    void http1TextIsTurnedIntoPseudoHeaders() {
        List<Header> h = Http2ExpertSender.fromHttp1(
                "POST /api?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nContent-Length: 3\r\nX-Token: t\r\n\r\nabc", true);
        assertEquals(List.of(new Header(":method", "POST"), new Header(":scheme", "https"), new Header(":authority", "example.com"),
                new Header(":path", "/api?a=1"), new Header("x-token", "t")), h);
        assertEquals("abc", Http2ExpertSender.bodyOf("GET / HTTP/1.1\nHost: a\n\nabc"));
        // Line breaks inside the body are part of it (multipart delimiters are CRLF), whatever ends the header lines.
        String multipart = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n";
        assertEquals(multipart, Http2ExpertSender.bodyOf("POST / HTTP/1.1\r\nHost: a\r\n\r\n" + multipart));
        assertEquals(multipart, Http2ExpertSender.bodyOf("POST / HTTP/1.1\nHost: a\n\n" + multipart));
        assertEquals("", Http2ExpertSender.bodyOf("GET / HTTP/1.1\r\nHost: a\r\n"));
    }
}
