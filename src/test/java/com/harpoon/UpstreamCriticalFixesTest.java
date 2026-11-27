package com.harpoon;

import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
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
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regresyon testleri: QA taramasında (git geçmişindeki HATALAR.md) raporlanan 3 Critical Upstream hatası
 * (upstream proxy zincirleme bozuk, HTTP/1.1-only hedeflere HTTPS başarısız, TLS handshake hatası
 * h2 havuzunu kalıcı zehirliyor) artık gerçek ağ trafiğiyle düzeltilmiş olmalı.
 */
class UpstreamCriticalFixesTest {

    /** "\r\n\r\n"'e kadar ham baytları okur (BufferedReader'ın fazladan buffer'lama riskini önler). */
    private static byte[] readRawHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            byte[] a = buf.toByteArray();
            int n = a.length;
            if (n >= 4 && a[n - 4] == '\r' && a[n - 3] == '\n' && a[n - 2] == '\r' && a[n - 1] == '\n') {
                break;
            }
        }
        return buf.toByteArray();
    }

    /** Minimal, blocking bir HTTP CONNECT tüneli — gerçek bir upstream proxy gibi davranır. */
    private static final class FakeHttpConnectProxy implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final ExecutorService exec = Executors.newCachedThreadPool();
        volatile String lastConnectTarget;

        FakeHttpConnectProxy() throws IOException {
            serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            exec.submit(this::acceptLoop);
        }

        int port() {
            return serverSocket.getLocalPort();
        }

        private void acceptLoop() {
            while (!serverSocket.isClosed()) {
                try {
                    Socket client = serverSocket.accept();
                    exec.submit(() -> handle(client));
                } catch (IOException e) {
                    break;
                }
            }
        }

        private void handle(Socket client) {
            try {
                String headerText = new String(readRawHeaders(client.getInputStream()), StandardCharsets.ISO_8859_1);
                String firstLine = headerText.split("\r\n", 2)[0]; // "CONNECT host:port HTTP/1.1"
                String target = firstLine.split(" ")[1];
                lastConnectTarget = target;
                String[] hostPort = target.split(":");
                try (Socket upstreamSocket = new Socket(hostPort[0], Integer.parseInt(hostPort[1]))) {
                    client.getOutputStream().write(
                            "HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    client.getOutputStream().flush();
                    Thread t1 = new Thread(() -> relay(client, upstreamSocket));
                    Thread t2 = new Thread(() -> relay(upstreamSocket, client));
                    t1.start();
                    t2.start();
                    t1.join();
                    t2.join();
                }
            } catch (IOException | InterruptedException | NumberFormatException e) {
                // tünel kurulamadı ya da erken kesildi; test bunu zaten assertion ile yakalar
            } finally {
                try {
                    client.close();
                } catch (IOException ignored) {
                }
            }
        }

        private void relay(Socket from, Socket to) {
            try {
                from.getInputStream().transferTo(to.getOutputStream());
            } catch (IOException ignored) {
            } finally {
                try {
                    to.shutdownOutput();
                } catch (IOException ignored) {
                }
            }
        }

        @Override
        public void close() {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
            exec.shutdownNow();
        }
    }

    @Test
    void requestsAreRoutedThroughAConfiguredHttpConnectProxy() throws Exception {
        EventLoopGroup clientGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        try (ServerSocket targetServer = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
             FakeHttpConnectProxy proxy = new FakeHttpConnectProxy()) {
            int targetPort = targetServer.getLocalPort();
            Thread targetThread = new Thread(() -> {
                try (Socket s = targetServer.accept()) {
                    readRawHeaders(s.getInputStream());
                    byte[] body = "target-ok".getBytes(StandardCharsets.UTF_8);
                    s.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    s.getOutputStream().write(body);
                    s.getOutputStream().flush();
                } catch (IOException ignored) {
                }
            });
            targetThread.start();

            Upstream upstream = new Upstream(clientGroup);
            upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "", ""));
            byte[] wire = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

            byte[] resp = upstream.send("localhost", targetPort, false, wire).get(10, TimeUnit.SECONDS);
            assertTrue(new String(resp, StandardCharsets.ISO_8859_1).contains("target-ok"));
            targetThread.join(5000);
            assertEquals("localhost:" + targetPort, proxy.lastConnectTarget,
                    "proxy should have received a CONNECT for the real destination, unresolved locally");
        } finally {
            clientGroup.shutdownGracefully().syncUninterruptibly();
        }
    }

    @Test
    void http1OnlyTlsTargetStillReceivesTheRequest() throws Exception {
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
                            ApplicationProtocolNames.HTTP_1_1))
                    .build();
            server = new ServerBootstrap().group(boss, workers).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel channel) {
                            var pipeline = channel.pipeline();
                            pipeline.addLast(ssl.newHandler(channel.alloc()));
                            pipeline.addLast(new HttpServerCodec());
                            pipeline.addLast(new HttpObjectAggregator(1024 * 1024));
                            pipeline.addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                                    byte[] body = "h1-ok".getBytes(StandardCharsets.UTF_8);
                                    var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                            HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                    HttpUtil.setContentLength(response, body.length);
                                    ctx.writeAndFlush(response);
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();

            Upstream upstream = new Upstream(clientGroup);
            int port = ((InetSocketAddress) server.localAddress()).getPort();
            byte[] wire = "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1);

            // Eski davranış: ALPN http/1.1 seçilince istek SslHandler'ı atlayıp hiç gönderilmiyor,
            // 60s sonra ReadTimeoutException ile 502'ye dönüşüyordu. Düzeltmeyle istek gerçekten
            // gönderilmeli ve yanıt saniyeler içinde gelmeli.
            byte[] resp = upstream.send("localhost", port, true, wire).get(10, TimeUnit.SECONDS);
            assertTrue(new String(resp, StandardCharsets.ISO_8859_1).contains("h1-ok"));
        } finally {
            if (server != null) server.close().syncUninterruptibly();
            clientGroup.shutdownGracefully().syncUninterruptibly();
            workers.shutdownGracefully().syncUninterruptibly();
            boss.shutdownGracefully().syncUninterruptibly();
        }
    }

    @Test
    void tlsHandshakeFailureFailsFastAndDoesNotPoisonLaterRequests() throws Exception {
        EventLoopGroup boss = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup workers = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup clientGroup = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        AtomicInteger connCount = new AtomicInteger();
        Channel server = null;
        try {
            var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                    .applicationProtocolConfig(new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_1_1))
                    .build();
            server = new ServerBootstrap().group(boss, workers).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel channel) {
                            // 1. bağlantı: hiçbir TLS baytı göndermeden anında kapatılır
                            // (handshake sırasında resetlenen gerçek bir sunucuyu simüle eder).
                            if (connCount.incrementAndGet() == 1) {
                                channel.close();
                                return;
                            }
                            var pipeline = channel.pipeline();
                            pipeline.addLast(ssl.newHandler(channel.alloc()));
                            pipeline.addLast(new HttpServerCodec());
                            pipeline.addLast(new HttpObjectAggregator(1024 * 1024));
                            pipeline.addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                                    byte[] body = "ok-after-reset".getBytes(StandardCharsets.UTF_8);
                                    var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                            HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                    HttpUtil.setContentLength(response, body.length);
                                    ctx.writeAndFlush(response);
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();

            Upstream upstream = new Upstream(clientGroup);
            int port = ((InetSocketAddress) server.localAddress()).getPort();
            byte[] postWire = "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1);
            byte[] getWire = "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

            // Eski davranış: handshakeFailure hiç ele alınmadığı için result/h2Ready hiç
            // tamamlanmıyor, istek sonsuza dek asılı kalıyordu. POST kullanıyoruz (retry edilmez),
            // böylece bu başarısızlık ayrıca bir retry'a (ve dolayısıyla ek bir bağlantıya) yol
            // açmadan net bir şekilde gözlenebilir.
            ExecutionException firstFailure = assertThrows(ExecutionException.class,
                    () -> upstream.send("localhost", port, true, postWire).get(10, TimeUnit.SECONDS));
            assertTrue(firstFailure.getCause() != null, "beklenmedik türde hata: " + firstFailure);

            // Eski davranış: h2Connections'taki bu host:port girdisi hiç tamamlanmayan ilk
            // future'a saplanıp kalıyordu — sunucu sağlıklı hale gelse bile SONRAKİ istekler de
            // sonsuza dek asılı kalırdı. Düzeltmeyle bu girdi kaldırılır ve taze bir bağlantı açılır.
            byte[] resp = upstream.send("localhost", port, true, getWire).get(10, TimeUnit.SECONDS);
            assertTrue(new String(resp, StandardCharsets.ISO_8859_1).contains("ok-after-reset"));
            assertEquals(2, connCount.get(), "tam olarak 2 TCP bağlantısı: resetlenen + taze bağlantı");
        } finally {
            if (server != null) server.close().syncUninterruptibly();
            clientGroup.shutdownGracefully().syncUninterruptibly();
            workers.shutdownGracefully().syncUninterruptibly();
            boss.shutdownGracefully().syncUninterruptibly();
        }
    }

    @Test
    void concurrentPostAndGetRequestsAllSucceedAgainstHttp1OnlyTlsTarget() throws Exception {
        EventLoopGroup boss = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        EventLoopGroup workers = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());
        EventLoopGroup clientGroup = new MultiThreadIoEventLoopGroup(4, NioIoHandler.newFactory());
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        Channel server = null;
        try {
            var ssl = SslContextBuilder.forServer(cert.privateKey(), cert.certificate())
                    .applicationProtocolConfig(new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_1_1))
                    .build();
            server = new ServerBootstrap().group(boss, workers).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel channel) {
                            var pipeline = channel.pipeline();
                            pipeline.addLast(ssl.newHandler(channel.alloc()));
                            pipeline.addLast(new HttpServerCodec());
                            pipeline.addLast(new HttpObjectAggregator(1024 * 1024));
                            pipeline.addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                                    byte[] body = ("ok-" + req.method().name() + "-" + req.uri()).getBytes(StandardCharsets.UTF_8);
                                    var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                            HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                                    HttpUtil.setContentLength(response, body.length);
                                    ctx.writeAndFlush(response);
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();

            Upstream upstream = new Upstream(clientGroup);
            int port = ((InetSocketAddress) server.localAddress()).getPort();

            java.util.List<java.util.concurrent.CompletableFuture<byte[]>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < 6; i++) {
                String method = (i % 2 == 0) ? "POST" : "GET";
                String wireStr = method + " /item/" + i + " HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
                futures.add(upstream.send("localhost", port, true, wireStr.getBytes(StandardCharsets.ISO_8859_1)));
            }

            java.util.concurrent.CompletableFuture.allOf(futures.toArray(java.util.concurrent.CompletableFuture[]::new))
                    .get(15, TimeUnit.SECONDS);
            for (int i = 0; i < 6; i++) {
                String respText = new String(futures.get(i).join(), StandardCharsets.ISO_8859_1);
                String expectedMethod = (i % 2 == 0) ? "POST" : "GET";
                assertTrue(respText.contains("ok-" + expectedMethod + "-/item/" + i),
                        "Simultaneous request #" + i + " should succeed via HTTP/1.1 fallback: " + respText);
            }
        } finally {
            if (server != null) server.close().syncUninterruptibly();
            clientGroup.shutdownGracefully().syncUninterruptibly();
            workers.shutdownGracefully().syncUninterruptibly();
            boss.shutdownGracefully().syncUninterruptibly();
        }
    }
}
