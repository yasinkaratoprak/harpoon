package com.harpoon;

import com.harpoon.core.BodyStore;
import com.harpoon.core.Upstream;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.handler.codec.http.HttpContent;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** One read from a TLS connection can hold several records; the client must get them in order and one read at a time. */
class StreamingTlsOrderTest {
    private static final int LENGTH = 24 * 1024 * 1024;

    @TempDir Path dir;
    private final MultiThreadIoEventLoopGroup group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());
    private StreamingKeepAliveTest.Origin origin;
    private final AtomicLong written = new AtomicLong();

    @BeforeEach
    void startTlsOrigin() throws Exception {
        TestCert.SelfSigned cert = TestCert.selfSigned("localhost");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("origin", cert.privateKey(), "pw".toCharArray(), new Certificate[] {cert.certificate()});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "pw".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null);
        byte[] body = StreamingKeepAliveTest.pattern(LENGTH);
        origin = new StreamingKeepAliveTest.Origin(context.getServerSocketFactory().createServerSocket(0, 50,
                InetAddress.getByName("127.0.0.1")), (head, out) -> {
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + LENGTH + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            for (int at = 0; at < LENGTH; at += 64 * 1024) {
                out.write(body, at, Math.min(64 * 1024, LENGTH - at));
                written.addAndGet(64 * 1024);
            }
            out.flush();
            return true;
        });
    }

    @AfterEach
    void stop() throws Exception {
        origin.close();
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
    }

    private CompletableFuture<BodyStore.Stored> stream(BodyStore bodies,
            java.util.function.Function<io.netty.handler.codec.http.HttpObject, java.util.concurrent.CompletionStage<Void>> sink)
            throws Exception {
        return new Upstream(group).stream("localhost", origin.server.getLocalPort(), true,
                "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), bodies.capture(), sink);
    }

    @Test
    void aLargeDownloadOverTlsArrivesInOrder() throws Exception {
        BodyStore bodies = new BodyStore(dir);
        List<CompletableFuture<BodyStore.Stored>> streams = new ArrayList<>();
        AtomicLong misplaced = new AtomicLong();
        byte[] expected = StreamingKeepAliveTest.pattern(LENGTH);
        for (int i = 0; i < 8; i++) {
            long[] at = {0};
            streams.add(stream(bodies, object -> {
                if (object instanceof HttpContent part) {
                    // Whole parts at a time: byte by byte, 192 MB took up to a minute on a CI runner.
                    byte[] got = new byte[part.content().readableBytes()];
                    part.content().readBytes(got);
                    int from = (int) at[0];
                    at[0] += got.length;
                    if (at[0] > LENGTH || !Arrays.equals(got, 0, got.length, expected, from, from + got.length)) {
                        misplaced.incrementAndGet();
                    }
                }
                ReferenceCountUtil.release(object);
                return CompletableFuture.completedFuture(null);
            }));
        }
        for (CompletableFuture<BodyStore.Stored> done : streams) {
            done.get(60, TimeUnit.SECONDS);
        }
        assertEquals(0, misplaced.get(), "parts at the wrong place");
    }

    @Test
    void aSlowClientHoldsTheDownloadBack() throws Exception {
        int taken = 400;
        CompletableFuture<Void> never = new CompletableFuture<>();
        AtomicLong delivered = new AtomicLong();
        CompletableFuture<BodyStore.Stored> result = stream(new BodyStore(dir), object -> {
            ReferenceCountUtil.release(object);
            // Takes some parts one by one, slower than they come, and then nothing more.
            return delivered.incrementAndGet() > taken ? never : CompletableFuture.runAsync(() -> { },
                    CompletableFuture.delayedExecutor(1, TimeUnit.MILLISECONDS));
        });
        long before = -1;
        for (long now; (now = written.get()) != before || delivered.get() <= taken; before = now) {
            assertTrue(!result.isDone(), "the download ended early");
            Thread.sleep(200); // poll until the server can write no more
        }
        result.cancel(true);
        // 400 parts of at most 16 KiB (6.4 MiB), one read in flight, and what the socket buffers hold.
        assertTrue(before < 16 * 1024 * 1024, "the server could send " + before + " bytes");
    }
}
