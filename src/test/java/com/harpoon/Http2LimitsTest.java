package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http2.Http2FrameCodec;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2Settings;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** HTTP/2 limits a target or a browser runs into: concurrent streams and the size of the header list. */
class Http2LimitsTest {
    private static final int BIG = 20_000; // above HTTP/2's customary 8 KiB, below the 32 KiB the HTTP/1.1 side allows

    @TempDir
    Path dir;
    private final EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
    private final List<Entry> recorded = new CopyOnWriteArrayList<>();
    private final AtomicInteger open = new AtomicInteger();
    private final AtomicInteger mostOpen = new AtomicInteger();
    /** How much the target may send before it has to wait, for one response and for all of a connection. */
    private final AtomicInteger streamWindow = new AtomicInteger();
    private final AtomicInteger connectionWindow = new AtomicInteger();
    private Engine engine;
    private Channel server;

    @BeforeEach
    void setUp() throws Exception {
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), recorded::add);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) {
            server.close().syncUninterruptibly();
        }
        engine.close();
        group.shutdownGracefully(0, 5, TimeUnit.SECONDS).syncUninterruptibly();
    }

    /** An h2-only server; /big answers with a large header, /echo with the length of the request's X-Big header. */
    private int startServer(Http2Settings settings) throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        SslContext ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                .applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2))
                .build();
        server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(ssl.newHandler(ch.alloc()), Http2FrameCodecBuilder.forServer().initialSettings(settings).build(),
                                new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                                    @Override
                                    protected void initChannel(Channel stream) {
                                        stream.pipeline().addLast(new Http2StreamFrameToHttpObjectCodec(true),
                                                new HttpObjectAggregator(1024 * 1024), new Answer());
                                    }
                                }));
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        return ((InetSocketAddress) server.localAddress()).getPort();
    }

    private final class Answer extends SimpleChannelInboundHandler<FullHttpRequest> {
        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
            mostOpen.accumulateAndGet(open.incrementAndGet(), Math::max);
            String big = request.headers().get("X-Big", "");
            boolean bigAnswer = request.uri().equals("/big");
            var http2 = ctx.channel().parent().pipeline().get(Http2FrameCodec.class).connection();
            streamWindow.set(http2.remote().flowController().initialWindowSize());
            connectionWindow.set(http2.remote().flowController().windowSize(http2.connectionStream()));
            // answered a little later, so requests sent together overlap
            ctx.executor().schedule(() -> {
                var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                        Unpooled.copiedBuffer("len=" + big.length(), StandardCharsets.US_ASCII));
                HttpUtil.setContentLength(response, response.content().readableBytes());
                if (bigAnswer) {
                    response.headers().set("X-Big", "v".repeat(BIG));
                }
                open.decrementAndGet();
                ctx.writeAndFlush(response);
            }, 50, TimeUnit.MILLISECONDS);
        }
    }

    @Test
    void requestsAboveTheTargetsStreamLimitWaitInsteadOfFailing() throws Exception {
        int port = startServer(Http2Settings.defaultSettings().maxConcurrentStreams(2));
        List<CompletableFuture<byte[]>> sent = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            sent.add(engine.upstream.send("localhost", port, true,
                    ("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n" + i % 10).getBytes(StandardCharsets.ISO_8859_1)));
        }
        for (CompletableFuture<byte[]> s : sent) {
            assertTrue(new String(s.get(20, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1).endsWith("len=0"));
        }
        assertTrue(mostOpen.get() <= 2, "at most two streams at a time, saw " + mostOpen.get());
    }

    /** With 64 KiB for the whole connection the target has to hold parallel responses back; some then refuse streams. */
    @Test
    void anHttp2TargetMaySendMoreThanTheDefaultWindow() throws Exception {
        int port = startServer(Http2Settings.defaultSettings());
        engine.upstream.send("localhost", port, true, "GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1)).get(20, TimeUnit.SECONDS);
        assertTrue(streamWindow.get() >= 1024 * 1024, "one response: " + streamWindow.get());
        assertTrue(connectionWindow.get() >= 8 * 1024 * 1024, "the connection: " + connectionWindow.get());
    }

    @Test
    void anHttp2TargetMaySendALargeHeader() throws Exception {
        int port = startServer(Http2Settings.defaultSettings());
        byte[] response = engine.upstream.send("localhost", port, true,
                "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1)).get(20, TimeUnit.SECONDS);
        assertTrue(new String(response, StandardCharsets.ISO_8859_1).contains("v".repeat(BIG)));
    }

    @Test
    void anHttp2ClientMaySendALargeHeader() throws Exception {
        int port = StreamingBodiesTest.freePort();
        engine.startProxy("127.0.0.1", port);
        String answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        SslContext h1Only = SslContextBuilder.forServer(cert.privateKey(), cert.certificate()).build();
        List<Integer> lengths = new CopyOnWriteArrayList<>();
        server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(h1Only.newHandler(ch.alloc()),
                                new io.netty.handler.codec.http.HttpRequestDecoder(4096, 65536, 8192), new HttpObjectAggregator(1024),
                                new SimpleChannelInboundHandler<FullHttpRequest>() {
                                    @Override
                                    protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
                                        lengths.add(request.headers().get("X-Big", "").length());
                                        ctx.writeAndFlush(Unpooled.copiedBuffer(answer, StandardCharsets.US_ASCII));
                                    }
                                });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        SSLContext trustAll = SSLContext.getInstance("TLS");
        trustAll.init(null, new TrustManager[] {new TrustAll()}, null);
        try (HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2).sslContext(trustAll)
                .connectTimeout(Duration.ofSeconds(10)).proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", port))).build()) {
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(
                            URI.create("https://localhost:" + ((InetSocketAddress) server.localAddress()).getPort() + "/"))
                    .timeout(Duration.ofSeconds(20)).header("X-Big", "c".repeat(BIG)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(HttpClient.Version.HTTP_2, response.version());
            assertEquals(200, response.statusCode());
        }
        assertEquals(List.of(BIG), lengths);
    }

    private static final class TrustAll extends X509ExtendedTrustManager {
        @Override public void checkClientTrusted(X509Certificate[] c, String a) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) { }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, java.net.Socket s) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, java.net.Socket s) { }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
