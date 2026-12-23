package com.harpoon;

import com.harpoon.core.BodyStore;
import com.harpoon.core.Upstream;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpObject;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The answer timeout (1 s here, 60 s in the application) counts waiting for the server, not a slow transfer. */
class AnswerTimeoutTest {
    private static final int UPLOAD = 24 * 1024 * 1024;
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    @TempDir Path dir;
    private final MultiThreadIoEventLoopGroup group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());

    @AfterEach
    void stop() {
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
    }

    private interface Script { void serve(InputStream in, OutputStream out) throws Exception; }

    private static ServerSocket serve(Script script) throws Exception {
        ServerSocket server = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    script.serve(s.getInputStream(), s.getOutputStream());
                } catch (Exception closed) {
                    // the test asserts what the client side saw
                }
            }
        });
        return server;
    }

    /** Takes the upload slowly for 2.5 s (more than twice the timeout), then the rest at once, and answers. */
    private static void slowUpload(InputStream in, OutputStream out) throws Exception {
        StreamingBodiesTest.readHead(in);
        long slowUntil = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2500);
        int left = UPLOAD;
        byte[] buffer = new byte[64 * 1024];
        for (int n; left > 0 && (n = in.read(buffer, 0, Math.min(left, buffer.length))) > 0; left -= n) {
            if (System.nanoTime() < slowUntil) {
                Thread.sleep(20);
            }
        }
        if (left == 0) {
            out.write(OK.getBytes(StandardCharsets.ISO_8859_1));
        }
    }

    private static byte[] upload() {
        byte[] head = ("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + UPLOAD + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        return java.util.Arrays.copyOf(head, head.length + UPLOAD);
    }

    private CompletableFuture<BodyStore.Stored> stream(int port, byte[] request, long clientDelayMillis) throws Exception {
        BodyStore bodies = new BodyStore(dir);
        return new Upstream(group, 1).stream("127.0.0.1", port, false, request, bodies.capture(), object -> {
            ReferenceCountUtil.release(object);
            return clientDelayMillis == 0 ? CompletableFuture.completedFuture(null) : CompletableFuture.runAsync(() -> { },
                    CompletableFuture.delayedExecutor(clientDelayMillis, TimeUnit.MILLISECONDS));
        });
    }

    @Test
    void aStreamedUploadMayTakeLongerThanTheTimeout() throws Exception {
        try (ServerSocket server = serve(AnswerTimeoutTest::slowUpload)) {
            BodyStore.Stored stored = stream(server.getLocalPort(), upload(), 0).get(20, TimeUnit.SECONDS);
            assertEquals(OK, new String(stored.preview(), StandardCharsets.ISO_8859_1));
        }
    }

    @Test
    void anAggregatedUploadMayTakeLongerThanTheTimeout() throws Exception {
        try (ServerSocket server = serve(AnswerTimeoutTest::slowUpload)) {
            byte[] answer = new Upstream(group, 1).send("127.0.0.1", server.getLocalPort(), false, upload())
                    .get(20, TimeUnit.SECONDS);
            assertEquals(OK, new String(answer, StandardCharsets.ISO_8859_1));
        }
    }

    /** Reads an HTTP/2 upload step by step for 2.5 s, then the rest at once, and answers. */
    private static final class SlowStream extends SimpleChannelInboundHandler<HttpObject> {
        private final long slowUntil = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2500);
        private long received;

        @Override
        public void handlerAdded(ChannelHandlerContext ctx) {
            ctx.channel().config().setAutoRead(false);
            step(ctx);
        }

        private void step(ChannelHandlerContext ctx) {
            boolean slow = System.nanoTime() < slowUntil;
            ctx.channel().config().setAutoRead(!slow);
            if (slow) {
                ctx.read();
                ctx.executor().schedule(() -> step(ctx), 50, TimeUnit.MILLISECONDS);
            }
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, HttpObject part) {
            if (part instanceof HttpContent content) {
                received += content.content().readableBytes();
            }
            if (part instanceof LastHttpContent) {
                var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                        Unpooled.copiedBuffer("received " + received, StandardCharsets.ISO_8859_1));
                ctx.writeAndFlush(response);
            }
        }
    }

    @Test
    void anHttp2UploadMayTakeLongerThanTheTimeout() throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                .applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2))
                .build();
        Channel server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(ssl.newHandler(ch.alloc()), Http2FrameCodecBuilder.forServer().build(),
                                new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                                    @Override protected void initChannel(Channel stream) {
                                        stream.pipeline().addLast(new Http2StreamFrameToHttpObjectCodec(true), new SlowStream());
                                    }
                                }));
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        try {
            byte[] answer = new Upstream(group, 1).send("localhost", ((InetSocketAddress) server.localAddress()).getPort(),
                    true, upload()).get(20, TimeUnit.SECONDS);
            assertTrue(new String(answer, StandardCharsets.ISO_8859_1).endsWith("received " + UPLOAD));
        } finally {
            server.close().syncUninterruptibly();
        }
    }

    @Test
    void aClientThatPausesADownloadDoesNotLoseIt() throws Exception {
        int length = 200_000;
        try (ServerSocket server = serve((in, out) -> {
            StreamingBodiesTest.readHead(in);
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(new byte[length]);
            in.read();
        })) {
            BodyStore.Stored stored = stream(server.getLocalPort(),
                    "GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 1300).get(60, TimeUnit.SECONDS);
            assertTrue(stored.preview().length > 0);
        }
    }

    @Test
    void aQuietEventStreamStaysOpen() throws Exception {
        try (ServerSocket server = serve((in, out) -> {
            StreamingBodiesTest.readHead(in);
            out.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n".getBytes(StandardCharsets.ISO_8859_1));
            Thread.sleep(2200); // quiet for longer than the timeout
            out.write("data: 2\n\n".getBytes(StandardCharsets.ISO_8859_1));
        })) {
            BodyStore.Stored stored = stream(server.getLocalPort(),
                    "GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 0).get(20, TimeUnit.SECONDS);
            assertTrue(new String(stored.preview(), StandardCharsets.ISO_8859_1).endsWith("data: 2\n\n"));
        }
    }

    @Test
    void aSilentServerStillTimesOut() throws Exception {
        try (ServerSocket server = serve((in, out) -> in.transferTo(OutputStream.nullOutputStream()))) {
            byte[] request = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            for (CompletableFuture<?> answer : java.util.List.of(stream(server.getLocalPort(), request, 0),
                    new Upstream(group, 1).send("127.0.0.1", server.getLocalPort(), false, request))) {
                Throwable failure = assertThrows(ExecutionException.class, () -> answer.get(10, TimeUnit.SECONDS));
                assertTrue(failure.getMessage().contains("no data from the server for 1 s"), failure.getMessage());
            }
        }
    }
}
