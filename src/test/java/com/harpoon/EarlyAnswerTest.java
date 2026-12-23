package com.harpoon;

import com.harpoon.core.BodyStore;
import com.harpoon.core.Upstream;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.handler.codec.http.HttpContent;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import java.io.ByteArrayOutputStream;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.harpoon.ProxyFixture.latin1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Targets that answer a large upload without reading it and then close: the unread upload makes that a reset. */
class EarlyAnswerTest {
    private static final byte[] BODY = new byte[8 * 1024 * 1024]; // more than the socket buffers hold
    private static final StreamingKeepAliveTest.Script REFUSES = (head, out) -> {
        out.write(latin1("HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\ntoo big"));
        out.flush();
        return false;
    };

    @TempDir
    Path dir;

    private static StreamingKeepAliveTest.Origin tlsOrigin(StreamingKeepAliveTest.Script script) throws Exception {
        return new StreamingKeepAliveTest.Origin(tlsServer("TLSv1.3"), script);
    }

    private static ServerSocket tlsServer(String version) throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("origin", cert.privateKey(), "pw".toCharArray(), new Certificate[] {cert.certificate()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "pw".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null);
        var server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        server.setEnabledProtocols(new String[] {version});
        return server;
    }

    private static StreamingKeepAliveTest.Response upload(ProxyFixture f, String origin) throws Exception {
        try (Socket s = f.client()) {
            s.getOutputStream().write(latin1("POST " + origin + "/upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                    + BODY.length + "\r\n\r\n"));
            s.getOutputStream().write(BODY);
            return StreamingKeepAliveTest.read(s.getInputStream());
        }
    }

    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows drops received data that was not read yet when a reset arrives")
    void theAnswerReachesTheClient(boolean tls, boolean aggregated) throws Exception {
        try (ProxyFixture f = new ProxyFixture(dir, REFUSES); var tlsOrigin = tlsOrigin(REFUSES)) {
            if (aggregated) {
                f.useAggregatedPath();
            }
            String origin = tls ? "https://localhost:" + tlsOrigin.server.getLocalPort() : "http://127.0.0.1:" + f.originPort();
            for (int i = 0; i < 50; i++) { // the reset and the answer race
                var response = upload(f, origin);
                assertTrue(response.head().startsWith("HTTP/1.1 413"), "upload " + i + ": " + response.head() + response.text());
                assertEquals("too big", response.text());
            }
            assertEquals(413, f.awaitEntry().status());
        }
    }

    /** The target ends TLS after its answer and still reads: the upload fails without a reset, in the middle of a write. */
    @ParameterizedTest
    @CsvSource({"TLSv1.2,false", "TLSv1.2,true", "TLSv1.3,false", "TLSv1.3,true"})
    @Timeout(30)
    void theAnswerReachesTheClientWhenOnlyTlsIsClosed(String version, boolean aggregated) throws Exception {
        try (ProxyFixture f = new ProxyFixture(dir, REFUSES); ServerSocket target = tlsServer(version)) {
            if (aggregated) {
                f.useAggregatedPath();
            }
            CompletableFuture<Void> done = new CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                while (!target.isClosed()) {
                    try {
                        Socket s = target.accept();
                        Thread.ofVirtual().start(() -> {
                            try (s) {
                                byte[] some = new byte[1024];
                                if (s.getInputStream().read(some) > 0) {
                                    s.getOutputStream().write(latin1("HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\ntoo big"));
                                    s.shutdownOutput(); // sends close_notify only
                                }
                                // Goes on reading, so that the upload is moving when the proxy learns of the end.
                                s.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
                                done.join();
                            } catch (java.io.IOException closed) {
                                // the proxy ended the connection
                            }
                        });
                    } catch (java.io.IOException closed) {
                        return;
                    }
                }
            });
            try {
                for (int i = 0; i < 30; i++) {
                    var response = upload(f, "https://localhost:" + target.getLocalPort());
                    assertTrue(response.head().startsWith("HTTP/1.1 413"), "upload " + i + ": " + response.head() + response.text());
                    assertEquals("too big", response.text());
                }
            } finally {
                done.complete(null);
            }
        }
    }

    /** Without an answer the end of the connection is still reported at once, not after the read timeout. */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    @Timeout(20)
    void aTargetThatClosesWithoutAnAnswerIsA502(boolean tls, boolean aggregated) throws Exception {
        StreamingKeepAliveTest.Script silent = (head, out) -> false;
        try (ProxyFixture f = new ProxyFixture(dir, silent); var tlsOrigin = tlsOrigin(silent)) {
            if (aggregated) {
                f.useAggregatedPath();
            }
            var response = upload(f, tls ? "https://localhost:" + tlsOrigin.server.getLocalPort() : "http://127.0.0.1:" + f.originPort());
            assertTrue(response.head().startsWith("HTTP/1.1 502"), response.head());
            assertEquals(0, f.awaitEntry().status());
        }
    }

    /** While a slow client holds the answer back, the event loop must not spin on the socket that takes no more upload. */
    @Test
    @Timeout(20)
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows drops received data that was not read yet when a reset arrives")
    void aSlowClientDoesNotKeepTheEventLoopBusy() throws Exception {
        int length = 20_000; // sent after the head has been read, and small enough to be in the socket buffer before the reset
        var group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        try (var origin = new StreamingKeepAliveTest.Origin(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), (head, out) -> {
            out.write(latin1("HTTP/1.1 413 Content Too Large\r\nContent-Length: " + length + "\r\n\r\n"));
            out.flush();
            Thread.sleep(100); // a read of its own for the head, which the client then holds
            out.write(new byte[length]);
            out.flush();
            Thread.sleep(200); // the reset would overtake what the kernel has not delivered yet
            return false;
        })) {
            var request = new ByteArrayOutputStream();
            request.writeBytes(latin1("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: " + BODY.length + "\r\n\r\n"));
            request.writeBytes(BODY);
            CompletableFuture<Void> clientReady = new CompletableFuture<>();
            AtomicInteger received = new AtomicInteger();
            var result = new Upstream(group).stream("127.0.0.1", origin.server.getLocalPort(), false, request.toByteArray(),
                    new BodyStore(dir).capture(), object -> {
                        if (object instanceof HttpContent content) {
                            received.addAndGet(content.content().readableBytes());
                        }
                        ReferenceCountUtil.release(object);
                        return clientReady;
                    });
            Thread.sleep(700); // the answer is there and the upload has failed
            var cpu = ManagementFactory.getThreadMXBean();
            long before = group.submit(cpu::getCurrentThreadCpuTime).get();
            Thread.sleep(1_000);
            long busy = group.submit(cpu::getCurrentThreadCpuTime).get() - before;
            assertFalse(result.isDone(), "the client has not taken the answer yet");
            assertTrue(busy < 300_000_000, "the event loop was busy for " + busy / 1_000_000 + " ms of 1000");
            clientReady.complete(null);
            result.get(10, TimeUnit.SECONDS);
            assertEquals(length, received.get());
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    /** Half an answer is not an answer: the client must not take it for a complete one. */
    @Test
    @Timeout(20)
    void anAnswerThatEndsTooEarlyIsNotReportedAsComplete() throws Exception {
        try (ProxyFixture f = new ProxyFixture(dir, (head, out) -> {
            out.write(latin1("HTTP/1.1 413 Content Too Large\r\nContent-Length: 100\r\n\r\ntoo big"));
            out.flush();
            return false;
        })) {
            var response = upload(f, "http://127.0.0.1:" + f.originPort());
            assertTrue(response.head().startsWith("HTTP/1.1 502") || response.body().length < 100, response.head());
            f.awaitEntry();
        }
    }
}
