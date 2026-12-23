package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.InterceptManager;
import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2HeadersFrame;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProxyEdgeCasesTest {

    @TempDir
    Path dir;
    private final List<Entry> recorded = new CopyOnWriteArrayList<>();
    private final MultiThreadIoEventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
    private Engine engine;
    private StreamingKeepAliveTest.Origin origin;
    private int proxy;

    @BeforeEach
    void setUp() throws Exception {
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), recorded::add);
        proxy = StreamingBodiesTest.freePort();
        engine.startProxy("127.0.0.1", proxy);
        origin = new StreamingKeepAliveTest.Origin(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), (head, out) -> {
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            return true;
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        origin.close();
        engine.close();
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
    }

    private Socket browser() throws Exception {
        Socket s = new Socket("127.0.0.1", proxy);
        s.setSoTimeout(5_000);
        return s;
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private Entry onlyEntry() throws Exception {
        for (int i = 0; i < 100 && recorded.isEmpty(); i++) {
            Thread.sleep(50);
        }
        assertEquals(1, recorded.size());
        return recorded.getFirst();
    }

    private void editInIntercept(int port) {
        engine.intercept.setListener((InterceptManager.Held h) ->
                h.forward(bytes("PUT /admin?id=2 HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n")));
        engine.intercept.setEnabled(true);
    }

    @Test
    void historyShowsTheRequestAsItWasEditedInIntercept() throws Exception {
        int port = origin.server.getLocalPort();
        editInIntercept(port);
        try (Socket s = browser()) {
            s.getOutputStream().write(bytes("GET http://127.0.0.1:" + port + "/user/1 HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(new BufferedInputStream(s.getInputStream())).text());
        }
        Entry e = onlyEntry();
        assertEquals("PUT /admin?id=2", e.method() + " " + e.path());
        assertTrue(new String(e.request(), StandardCharsets.ISO_8859_1).startsWith("PUT /admin?id=2 "));
    }

    @Test
    void anEditedRequestThatFailsIsRecordedAsEdited() throws Exception {
        int closed = StreamingBodiesTest.freePort();
        // A rule for the target needs the whole answer, so the request takes the path without streaming.
        engine.sessionRules.add(new com.harpoon.core.SessionRule(true, com.harpoon.core.SessionRule.TriggerType.STATUS_CODE, "401",
                "127.0.0.1", "login", "s", com.harpoon.core.SessionRule.InjectTarget.HEADER, "X"));
        editInIntercept(closed);
        try (Socket s = browser()) {
            s.getOutputStream().write(bytes("GET http://127.0.0.1:" + closed + "/user/1 HTTP/1.1\r\nHost: 127.0.0.1:" + closed + "\r\n\r\n"));
            assertTrue(StreamingKeepAliveTest.read(new BufferedInputStream(s.getInputStream())).head().contains(" 502 "));
        }
        Entry e = onlyEntry();
        assertEquals("PUT /admin?id=2", e.method() + " " + e.path());
        assertTrue(new String(e.request(), StandardCharsets.ISO_8859_1).startsWith("PUT /admin?id=2 "));
    }

    @Test
    void aTunnelOpenedBehindAPipelinedRequestIsRead() throws Exception {
        String target = "127.0.0.1:" + origin.server.getLocalPort();
        try (Socket s = browser()) {
            InputStream in = new BufferedInputStream(s.getInputStream());
            s.getOutputStream().write(bytes("GET http://" + target + "/a HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
                    + "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(in).text());
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) {
                head.append((char) in.read());
            }
            assertTrue(head.toString().contains(" 200 "), head.toString());
            s.getOutputStream().write(bytes("GET /b HTTP/1.1\r\nHost: " + target + "\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(in).text());
        }
    }

    /** An HTTP/2 server that never answers. */
    private Channel silentServer(AtomicInteger requests) throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        SslContext ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                .applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, "h2")).build();
        return new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(ssl.newHandler(ch.alloc()), Http2FrameCodecBuilder.forServer().build(),
                                new ChannelInboundHandlerAdapter() {
                                    @Override
                                    public void channelRead(ChannelHandlerContext ctx, Object msg) {
                                        if (msg instanceof Http2HeadersFrame) {
                                            requests.incrementAndGet();
                                        }
                                        ReferenceCountUtil.release(msg);
                                    }
                                });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
    }

    @Test
    void aSilentHttp2TargetGetsOneRetryOnly() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        Channel server = silentServer(requests);
        try {
            var sent = new Upstream(group, 1).send("localhost", ((InetSocketAddress) server.localAddress()).getPort(), true,
                    bytes("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"));
            assertThrows(Exception.class, () -> sent.get(20, TimeUnit.SECONDS));
            Thread.sleep(300);  // a second retry would have been sent together with the first
            assertEquals(2, requests.get());
        } finally {
            server.close().sync();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void aRequestThatFindsAClosedPooledConnectionOpensANewOne() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        Channel server = silentServer(requests);
        try {
            int port = ((InetSocketAddress) server.localAddress()).getPort();
            Upstream upstream = new Upstream(group, 1);
            Class<?> key = Class.forName("com.harpoon.core.Upstream$H2Key");
            var of = key.getDeclaredMethod("of", String.class, int.class, UpstreamProxyConfig.class, long.class);
            of.setAccessible(true);
            var contexts = Upstream.class.getDeclaredField("tlsContexts");
            contexts.setAccessible(true);
            var revision = contexts.get(upstream).getClass().getDeclaredMethod("revision");
            revision.setAccessible(true);
            var pool = Upstream.class.getDeclaredField("h2Connections");
            pool.setAccessible(true);
            EmbeddedChannel closed = new EmbeddedChannel();
            closed.close();
            ((Map<Object, Object>) pool.get(upstream)).put(of.invoke(null, "localhost", port, UpstreamProxyConfig.NONE,
                    revision.invoke(contexts.get(upstream))), CompletableFuture.completedFuture(closed));
            var sent = upstream.send("localhost", port, true, bytes("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\nx"));
            assertThrows(Exception.class, () -> sent.get(20, TimeUnit.SECONDS));   // the server never answers
            assertEquals(1, requests.get(), "the unsent POST goes out on a new connection");
        } finally {
            server.close().sync();
        }
    }
}
