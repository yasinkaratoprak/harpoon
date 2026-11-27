package com.harpoon;

import com.harpoon.core.Upstream;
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
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exercises ALPN, a real HTTP/2 stream, and Upstream's pooled h2 client path end-to-end. */
class Http2UpstreamIntegrationTest {
    @Test
    void upstreamNegotiatesHttp2AndReceivesResponse() throws Exception {
        EventLoopGroup boss = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup workers = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup clientGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        AtomicInteger tcpConnections = new AtomicInteger();
        Channel server = null;
        try {
            var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                    .applicationProtocolConfig(new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_2))
                    .build();
            server = new ServerBootstrap().group(boss, workers).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel channel) {
                            tcpConnections.incrementAndGet();
                            var pipeline = channel.pipeline();
                            pipeline.addLast(ssl.newHandler(channel.alloc()));
                            pipeline.addLast(new ApplicationProtocolNegotiationHandler("") {
                                @Override protected void configurePipeline(ChannelHandlerContext ctx, String protocol) {
                                    if (!ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                        ctx.close();
                                        return;
                                    }
                                    ctx.pipeline().addLast(Http2FrameCodecBuilder.forServer().build());
                                    ctx.pipeline().addLast(new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                                        @Override protected void initChannel(Channel stream) {
                                            stream.pipeline().addLast(new Http2StreamFrameToHttpObjectCodec(true));
                                            stream.pipeline().addLast(new HttpObjectAggregator(1024 * 1024));
                                            stream.pipeline().addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                                @Override protected void channelRead0(ChannelHandlerContext streamCtx,
                                                                                     FullHttpRequest request) {
                                                    byte[] body = "h2-ok".getBytes(StandardCharsets.UTF_8);
                                                    var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                                            HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                                    HttpUtil.setContentLength(response, body.length);
                                                    streamCtx.writeAndFlush(response);
                                                }
                                            });
                                        }
                                    }));
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();

            Upstream upstream = new Upstream(clientGroup);
            int port = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            byte[] wire = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            List<CompletableFuture<byte[]>> requests = new ArrayList<>();
            for (int i = 0; i < 8; i++) requests.add(upstream.send("localhost", port, true, wire));
            CompletableFuture.allOf(requests.toArray(CompletableFuture[]::new)).get(15, TimeUnit.SECONDS);
            for (CompletableFuture<byte[]> request : requests) {
                assertTrue(new String(request.join(), StandardCharsets.ISO_8859_1).contains("h2-ok"));
            }
            assertEquals(1, tcpConnections.get(), "parallel HTTP/2 streams should share one TLS connection");
        } finally {
            if (server != null) server.close().syncUninterruptibly();
            clientGroup.shutdownGracefully().syncUninterruptibly();
            workers.shutdownGracefully().syncUninterruptibly();
            boss.shutdownGracefully().syncUninterruptibly();
        }
    }

    @Test
    void stalledHttp2StreamTimesOutViaReadTimeoutHandler() throws Exception {
        EventLoopGroup boss = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup workers = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup clientGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        Channel server = null;
        try {
            var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                    .applicationProtocolConfig(new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_2))
                    .build();
            server = new ServerBootstrap().group(boss, workers).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel channel) {
                            var pipeline = channel.pipeline();
                            pipeline.addLast(ssl.newHandler(channel.alloc()));
                            pipeline.addLast(new ApplicationProtocolNegotiationHandler("") {
                                @Override protected void configurePipeline(ChannelHandlerContext ctx, String protocol) {
                                    ctx.pipeline().addLast(Http2FrameCodecBuilder.forServer().build());
                                    ctx.pipeline().addLast(new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                                        @Override protected void initChannel(Channel stream) {
                                            stream.pipeline().addLast(new Http2StreamFrameToHttpObjectCodec(true));
                                            stream.pipeline().addLast(new HttpObjectAggregator(1024 * 1024));
                                            stream.pipeline().addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                                @Override protected void channelRead0(ChannelHandlerContext streamCtx,
                                                                                     FullHttpRequest request) {
                                                    // Hiçbir zaman yanıt gönderme (sonsuz bekleyen HTTP/2 akışını simüle et)
                                                }
                                            });
                                        }
                                    }));
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();

            Upstream upstream = new Upstream(clientGroup, 1); // 1 saniyelik okuma zaman aşımı
            int port = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            byte[] wire = "GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

            org.junit.jupiter.api.Assertions.assertThrows(java.util.concurrent.ExecutionException.class,
                    () -> upstream.send("localhost", port, true, wire).get(5, TimeUnit.SECONDS),
                    "Stalled HTTP/2 stream must time out instead of hanging forever");
        } finally {
            if (server != null) server.close().syncUninterruptibly();
            clientGroup.shutdownGracefully().syncUninterruptibly();
            workers.shutdownGracefully().syncUninterruptibly();
            boss.shutdownGracefully().syncUninterruptibly();
        }
    }
}
