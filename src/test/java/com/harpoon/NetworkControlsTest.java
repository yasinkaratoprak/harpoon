package com.harpoon;

import com.harpoon.core.*;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.ssl.SniHandler;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class NetworkControlsTest {
    /** Reserved TLD (RFC 2606): never resolves, so a successful connection proves the override was used. */
    private static final String STAGING = "staging.harpoon.test";

    @TempDir Path dir;

    private static byte[] get(String host) {
        return ("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    // ---- hosts.txt ----

    @Test
    void hostsFileLinesAreParsedStrictlyAndRoundTrip() throws Exception {
        var parsed = NetworkControls.parse("""
                # staging
                Staging.Example.COM.   10.0.0.5
                ::1 v6.example.test v6-alias.example.test
                api.example.test [2001:db8::7]   # trailing comment
                broken.example.test
                10.0.0.9 10.0.0.10
                bad host 10.0.0.1
                name.example.test not-an-ip
                """);
        assertEquals(List.of("staging.example.com", "v6.example.test", "v6-alias.example.test", "api.example.test"),
                parsed.overrides().stream().map(NetworkControls.HostOverride::host).toList());
        assertEquals("2001:db8::7", parsed.overrides().get(3).address());
        assertEquals(4, parsed.errors().size(), parsed.errors().toString());

        NetworkControls c = new NetworkControls(dir);
        c.apply(parsed.overrides());
        c.setShaping(new NetworkShapingProfile(true, 2048, 1024, 150, 20));
        c.save();
        NetworkControls loaded = NetworkControls.load(dir);
        assertEquals(c.overrides(), loaded.overrides());
        assertEquals(c.shaping(), loaded.shaping());
        assertEquals(InetAddress.ofLiteral("10.0.0.5"), loaded.overrideFor("STAGING.example.com."));
        assertEquals("staging.example.com", loaded.overrideFor("staging.example.com").getHostName(), "no reverse lookup");
        assertNull(loaded.overrideFor("other.example.com"));
        assertTrue(loaded.summary().contains("DNS overrides: 4") && loaded.summary().contains("Shaping:"), loaded.summary());

        assertEquals(NetworkShapingProfile.OFF, NetworkControls.load(dir.resolve("absent")).shaping());
        Files.writeString(dir.resolve(NetworkControls.SHAPING_FILE), "enabled=true\nlatencyMs=-5\n");
        assertEquals(NetworkShapingProfile.OFF, NetworkControls.load(dir).shaping(), "an invalid file means shaping off");
        assertFalse(new NetworkControls(null).active());
    }

    // ---- the correctness property: only the IP changes ----

    @Test
    void anOverriddenHostConnectsToTheOverrideIpButKeepsHostSniAndCertificateName() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());
        TestCert.SelfSigned cert = TestCert.selfSigned(STAGING);
        AtomicReference<String> sni = new AtomicReference<>(), hostHeader = new AtomicReference<>();
        try {
            SslContext ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate()).build();
            Channel server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(new SniHandler(name -> { sni.set(name); return ssl; }));
                            ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(65536), new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                                    hostHeader.set(req.headers().get(HttpHeaderNames.HOST));
                                    var res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.copiedBuffer("ok", StandardCharsets.US_ASCII));
                                    res.headers().set(HttpHeaderNames.CONTENT_LENGTH, 2);
                                    ctx.writeAndFlush(res);
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();
            int port = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            Upstream upstream = new Upstream(group, 5);
            assertThrows(ExecutionException.class, () -> upstream.send(STAGING, port, true, get(STAGING)).get(10, TimeUnit.SECONDS),
                    "without the override the reserved name does not resolve");

            NetworkControls network = new NetworkControls(null);
            upstream.setNetwork(network);
            network.apply(List.of(new NetworkControls.HostOverride(STAGING, "127.0.0.1")));
            String response = new String(upstream.send(STAGING, port, true, get(STAGING)).get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertEquals(STAGING, sni.get(), "SNI carries the original host name, not the IP");
            assertEquals(STAGING, hostHeader.get(), "the Host header is the request's own");
            assertTrue(upstream.tlsContexts().certificate(STAGING, port).contains("SHA-256:"),
                    "the TLS layer saw the connection as " + STAGING);

            // The optional certificate check is bound to the same name the handler is built with: with validation off
            // the self-signed server is accepted, with it on the same server is rejected for its certificate.
            upstream.tlsContexts().configure(List.of(new TlsProfile(STAGING, "Any", null, "", "", false)), null);
            assertTrue(new String(upstream.send(STAGING, port, true, get(STAGING)).get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1)
                    .startsWith("HTTP/1.1 200"), "validation off accepts the self-signed server");
            upstream.tlsContexts().configure(List.of(new TlsProfile(STAGING, "Any", null, "", "", true)), null);
            var handler = upstream.tlsContexts().handler(io.netty.buffer.UnpooledByteBufAllocator.DEFAULT, STAGING, port, false);
            assertEquals(STAGING, handler.engine().getPeerHost());
            handler.engine().closeOutbound();
            var rejected = assertThrows(ExecutionException.class, () -> upstream.send(STAGING, port, true, get(STAGING)).get(10, TimeUnit.SECONDS));
            assertTrue(rejected.getCause().getMessage().startsWith("TLS profile " + STAGING + ": target certificate validation rejected"),
                    "validation ran for the name: " + rejected);
            server.close().sync();
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    @Test
    void theOverrideIsSkippedWhenAnUpstreamProxyIsConfigured() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        AtomicReference<String> connectLine = new AtomicReference<>();
        AtomicInteger trapHits = new AtomicInteger();
        try (ServerSocket proxy = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
             ServerSocket trap = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> { try (Socket s = trap.accept()) { if (s.getPort() > 0) trapHits.incrementAndGet(); } catch (IOException ignored) { } });
            Thread.ofVirtual().start(() -> {
                try (Socket s = proxy.accept()) {
                    var in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.ISO_8859_1));
                    connectLine.set(in.readLine());
                    while (!in.readLine().isEmpty()) { }
                    OutputStream out = s.getOutputStream();
                    out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    while (!in.readLine().isEmpty()) { }
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    Thread.sleep(500);
                } catch (Exception ignored) { }
            });
            Upstream upstream = new Upstream(group, 5);
            NetworkControls network = new NetworkControls(null);
            network.apply(List.of(new NetworkControls.HostOverride(STAGING, "127.0.0.1")));
            upstream.setNetwork(network);
            upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.getLocalPort(), "", ""));
            String response = new String(upstream.send(STAGING, trap.getLocalPort(), false, get(STAGING)).get(10, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertEquals("CONNECT " + STAGING + ":" + trap.getLocalPort() + " HTTP/1.1", connectLine.get(),
                    "the proxy receives the unresolved name and does its own DNS");
            Thread.sleep(200);
            assertEquals(0, trapHits.get(), "nothing connected to the override address directly");
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    // ---- shaping ----

    private static Channel bodyServer(EventLoopGroup group, int bytes, AtomicInteger requests) throws InterruptedException {
        byte[] body = new byte[bytes];
        return new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(65536), new SimpleChannelInboundHandler<FullHttpRequest>() {
                            @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                                requests.incrementAndGet();
                                var res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                res.headers().set(HttpHeaderNames.CONTENT_LENGTH, body.length);
                                ctx.writeAndFlush(res);
                            }
                        });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
    }

    @Test
    void theBandwidthCapIsApproximatelyRespectedOnATimedTransfer() throws Exception {
        EventLoopGroup serverGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory()), clientGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        try {
            Channel server = bodyServer(serverGroup, 256 * 1024, new AtomicInteger());
            int port = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            Upstream upstream = new Upstream(clientGroup, 20);
            NetworkControls network = new NetworkControls(null);
            upstream.setNetwork(network);
            long t0 = System.nanoTime();
            assertTrue(upstream.send("127.0.0.1", port, false, get("127.0.0.1")).get(10, TimeUnit.SECONDS).length > 256 * 1024);
            long unshaped = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);

            network.setShaping(new NetworkShapingProfile(true, 128 * 1024, 0, 0, 0));
            t0 = System.nanoTime();
            byte[] response = upstream.send("127.0.0.1", port, false, get("127.0.0.1")).get(20, TimeUnit.SECONDS);
            long shaped = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            assertTrue(new String(response, 0, 15, StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 200"));
            // 256 KiB at 128 KiB/s: about 2 s; the shaper may let the first interval through early.
            assertTrue(shaped >= 1300 && shaped <= 8000, "shaped transfer took " + shaped + " ms (unshaped " + unshaped + " ms)");
            assertTrue(unshaped < 1300, "unshaped transfer took " + unshaped + " ms");
            server.close().sync();
        } finally {
            serverGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS);
            clientGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    @Test
    void latencyIsScheduledAndNeverBlocksTheEventLoop() throws Exception {
        EventLoopGroup serverGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup oneThread = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory()); // both clients share this single event-loop thread
        try {
            Channel server = bodyServer(serverGroup, 16, new AtomicInteger());
            int port = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            Upstream slow = new Upstream(oneThread, 10), fast = new Upstream(oneThread, 10);
            NetworkControls slowNet = new NetworkControls(null);
            slowNet.setShaping(new NetworkShapingProfile(true, 0, 0, 1500, 0));
            slow.setNetwork(slowNet);

            long t0 = System.nanoTime();
            CompletableFuture<byte[]> delayed = slow.send("127.0.0.1", port, false, get("127.0.0.1"));
            Thread.sleep(150); // the delayed write is now queued on the shared event loop
            assertNotNull(fast.send("127.0.0.1", port, false, get("127.0.0.1")).get(1, TimeUnit.SECONDS),
                    "an unrelated request on the same event loop does not wait for the delayed one");
            long fastDone = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            long loopLag = System.nanoTime();
            oneThread.next().submit(() -> { }).get(1, TimeUnit.SECONDS);
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - loopLag) < 500, "event loop stayed responsive");
            assertFalse(delayed.isDone(), "the delayed request is still waiting");
            assertNotNull(delayed.get(5, TimeUnit.SECONDS));
            long slowDone = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            assertTrue(fastDone < 1200, "fast request took " + fastDone + " ms");
            assertTrue(slowDone >= 1400, "delayed request took " + slowDone + " ms");
            server.close().sync();
        } finally {
            serverGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS);
            oneThread.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    @Test
    void jitterNeverReordersWritesAndCloseWaitsForThem() {
        NetworkControls network = new NetworkControls(null);
        network.setShaping(new NetworkShapingProfile(true, 0, 0, 10, 200));
        EmbeddedChannel ch = new EmbeddedChannel();
        ch.freezeTime();
        network.shape(ch.pipeline());
        for (int i = 0; i < 50; i++) ch.write(Unpooled.copiedBuffer(new byte[]{(byte) i}));
        ch.flush();
        ch.pipeline().close(); // EmbeddedChannel.close() itself would cancel the scheduled writes
        assertNull(ch.readOutbound(), "nothing leaves before the latency");
        ch.advanceTimeBy(1, TimeUnit.SECONDS);
        ch.runScheduledPendingTasks();
        for (int i = 0; i < 50; i++) {
            ByteBuf b = ch.readOutbound();
            assertNotNull(b, "write " + i);
            assertEquals(i, b.readByte());
            b.release();
        }
        assertFalse(ch.isOpen());
        assertTrue(network.shaping().summary().contains("+10±200 ms"));
    }
}
