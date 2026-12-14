package com.harpoon;

import com.harpoon.core.RawH1Sender;
import com.harpoon.core.RawH1Sender.End;
import com.harpoon.core.TlsProfile;
import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
import com.harpoon.core.WireText;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.SslProvider;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.ResourceLeakDetector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for the raw HTTP/1.1 sender fixes: it honours the upstream proxy and the per-host TLS profiles of
 * {@link Upstream} (C), refuses a huge write plan without building it (E) and reports a write plan the server cut
 * short (F). Every server is a loopback one on an ephemeral port.
 */
class RawH1SenderUpstreamTest {

    private static TestCert.SelfSigned serverCert;
    private static TestCert.SelfSigned clientCert;

    @TempDir
    Path tmp;

    private MultiThreadIoEventLoopGroup group;
    private final List<AutoCloseable> closeAfter = new ArrayList<>();
    private final List<String> leaks = new CopyOnWriteArrayList<>();
    private Handler leakHandler;
    private ResourceLeakDetector.Level previousLevel;

    @BeforeAll
    static void certificates() throws Exception {
        serverCert = TestCert.selfSigned("localhost");
        clientCert = TestCert.selfSigned("client");
    }

    @BeforeEach
    void setUp() {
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
    }

    @AfterEach
    void tearDown() throws Exception {
        try {
            for (int i = closeAfter.size() - 1; i >= 0; i--) {
                try {
                    closeAfter.get(i).close();
                } catch (Exception ignored) {
                    // best effort: the rest still has to be closed
                }
            }
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).sync();
            System.gc();
        } finally {
            Logger.getLogger("io.netty.util.ResourceLeakDetector").removeHandler(leakHandler);
            ResourceLeakDetector.setLevel(previousLevel);
        }
        assertTrue(leaks.isEmpty(), "ByteBuf leaks: " + leaks);
    }

    private <T extends AutoCloseable> T closing(T resource) {
        closeAfter.add(resource);
        return resource;
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static RawH1Sender.Result await(RawH1Sender.Exchange x) throws Exception {
        return x.result().get(20, TimeUnit.SECONDS);
    }

    /** A request with a deliberately wrong Content-Length and a bare LF header line end. */
    private static byte[] oddRequest(String host, String path) {
        return b("POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nX-Bare: lf-only\nContent-Length: 999\r\n\r\nshort");
    }

    private static final byte[] REPLY = b("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nraw!");

    // =====================================================================================================
    // C. Upstream proxy and TLS profiles
    // =====================================================================================================

    @Test
    void aRawSendGoesThroughTheConfiguredUpstreamProxyByteForByte() throws Exception {
        byte[] wire = oddRequest("raw-target.invalid", "/via-proxy");
        TcpServer target = closing(new TcpServer(TcpServer.replyAfter(wire.length, REPLY, true)));
        ConnectProxy proxy = closing(new ConnectProxy(false));
        Upstream upstream = new Upstream(group);
        upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "", ""));
        RawH1Sender sender = new RawH1Sender(group, null, upstream);

        // ".invalid" cannot resolve: it only works if the name goes to the proxy unresolved.
        RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("raw-target.invalid", target.port(), false), wire,
                RawH1Sender.Options.defaults()));

        assertTrue(r.ok(), r.error());
        assertEquals(End.CLOSED, r.end());
        assertEquals(List.of("CONNECT raw-target.invalid:" + target.port() + " HTTP/1.1"), List.copyOf(proxy.requestLines),
                "the connection was tunnelled through the upstream proxy");
        assertEquals(1, target.accepted(), "the target saw exactly one (tunnelled) connection");
        assertArrayEquals(wire, target.conn(0).received(), "the target got the bytes exactly as sent "
                + "(Content-Length 999 with a 5-byte body, bare LF)");
        assertArrayEquals(REPLY, r.response(), "the response came back verbatim through the tunnel");
        assertEquals(List.of(wire.length), r.writeSizes());

        // The proxy setting is read again for every new connection: back to direct at runtime.
        upstream.setProxyConfig(UpstreamProxyConfig.none());
        RawH1Sender.Result direct = await(sender.send(new RawH1Sender.Target("127.0.0.1", target.port(), false), wire,
                RawH1Sender.Options.defaults()));
        assertTrue(direct.ok(), direct.error());
        assertEquals(1, proxy.requestLines.size(), "a direct send does not touch the proxy");
        assertEquals(2, target.accepted());
        assertArrayEquals(wire, target.conn(1).received());
    }

    @Test
    void tlsThroughTheUpstreamProxyIsEndToEndWithTheTarget() throws Exception {
        byte[] wire = oddRequest("raw-tls.invalid", "/tls-via-proxy");
        TlsServer target = closing(new TlsServer(group, serverContext(false), wire.length, REPLY));
        ConnectProxy proxy = closing(new ConnectProxy(false));
        Upstream upstream = new Upstream(group);
        upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "", ""));
        RawH1Sender sender = new RawH1Sender(group, null, upstream);

        RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("raw-tls.invalid", target.port(), true), wire,
                RawH1Sender.Options.defaults()));

        assertTrue(r.ok(), r.error());
        assertEquals(List.of("CONNECT raw-tls.invalid:" + target.port() + " HTTP/1.1"), List.copyOf(proxy.requestLines));
        assertEquals("http/1.1", r.alpn());
        assertEquals(List.of("http/1.1"), List.copyOf(target.alpn), "the TLS session is with the target, through the tunnel");
        assertArrayEquals(wire, target.received());
        assertArrayEquals(REPLY, r.response());
        assertTrue(r.timings().tlsNanos() >= r.timings().connectNanos() && r.timings().connectNanos() >= 0, r.timings().describe());
    }

    @Test
    void aRefusingUpstreamProxyFailsTheSendAndNothingReachesTheTarget() throws Exception {
        byte[] wire = oddRequest("raw-target.invalid", "/refused");
        TcpServer target = closing(new TcpServer(TcpServer.replyAfter(wire.length, REPLY, true)));
        ConnectProxy proxy = closing(new ConnectProxy(true));
        Upstream upstream = new Upstream(group);
        upstream.setProxyConfig(UpstreamProxyConfig.http("127.0.0.1", proxy.port(), "", ""));
        RawH1Sender sender = new RawH1Sender(group, null, upstream);

        RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("raw-target.invalid", target.port(), false), wire,
                RawH1Sender.Options.defaults()));

        assertFalse(r.ok());
        assertEquals(End.FAILED, r.end());
        assertTrue(r.error().startsWith("Upstream proxy connect failed"), r.error());
        assertEquals(1, proxy.requestLines.size());
        assertEquals(List.of(), r.writeSizes(), "nothing was written");
        assertEquals(0, target.accepted(), "nothing reached the target");
    }

    @Test
    void theMatchingTlsProfileSuppliesTheClientCertificate() throws Exception {
        byte[] wire = oddRequest("localhost", "/mtls");
        TlsServer server = closing(new TlsServer(group, serverContext(true), wire.length, REPLY));
        Upstream upstream = new Upstream(group);
        RawH1Sender sender = new RawH1Sender(group, null, upstream);
        Path p12 = clientKeystore("secret");
        upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "Any", null, "", p12.toString(), false)),
                pattern -> "secret");

        RawH1Sender.Result ok = await(sender.send(new RawH1Sender.Target("localhost", server.port(), true), wire,
                RawH1Sender.Options.defaults()));

        assertTrue(ok.ok(), ok.error());
        assertEquals("http/1.1", ok.alpn());
        assertArrayEquals(wire, server.received(), "byte-exact over mutual TLS");
        assertArrayEquals(REPLY, ok.response());
        assertEquals(List.of(clientCert.certificate().getSubjectX500Principal().getName()), List.copyOf(server.peers),
                "the server saw the profile's client certificate");
    }

    @Test
    void withoutTheClientCertificateTheSendFailsNamingTheTlsProfile() throws Exception {
        byte[] wire = oddRequest("localhost", "/mtls-missing");
        TlsServer server = closing(new TlsServer(group, serverContext(true), wire.length, REPLY));
        RawH1Sender sender = new RawH1Sender(group, null, new Upstream(group));

        // No profile for this host: the default context (TLS 1.3 here) has no client certificate.
        RawH1Sender.Result refused = await(sender.send(new RawH1Sender.Target("localhost", server.port(), true), wire,
                RawH1Sender.Options.defaults()));

        assertEquals(List.of(), List.copyOf(server.peers), "the server refused the handshake");
        assertEquals(0, server.received().length, "the target application never saw the request");
        String seen = "end " + refused.end() + ", error " + refused.error() + ", " + refused.response().length
                + " response bytes, writes " + refused.writeSizes() + ", ALPN " + refused.alpn();
        assertFalse(refused.ok(), "the server rejected the TLS session, but the send looks successful: " + seen);
        assertEquals(End.FAILED, refused.end(), seen);
        assertTrue(refused.error().contains("TLS profile default"), "the failure names the TLS profile: " + seen);
    }

    @Test
    void aTls12HandshakeRefusedForAMissingClientCertificateNamesTheProfile() throws Exception {
        byte[] wire = oddRequest("localhost", "/mtls12");
        TlsServer server = closing(new TlsServer(group, serverContext(true), wire.length, REPLY));
        Upstream upstream = new Upstream(group);
        // A profile for this host that pins TLS 1.2 but has no client certificate.
        upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "TLSv1.2", null, "", "", false)), null);
        RawH1Sender sender = new RawH1Sender(group, null, upstream);

        RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("localhost", server.port(), true), wire,
                RawH1Sender.Options.defaults()));

        assertFalse(r.ok());
        assertEquals(End.FAILED, r.end());
        assertTrue(r.error().contains("TLS profile localhost"), "the failure names the TLS profile: " + r.error());
        assertEquals(0, server.received().length);
    }

    @Test
    void aValidatingOrH2OnlyProfileForTheHostIsApplied() throws Exception {
        byte[] wire = oddRequest("localhost", "/profiles");
        TlsServer server = closing(new TlsServer(group, serverContext(false), wire.length, REPLY));
        Upstream upstream = new Upstream(group);
        RawH1Sender sender = new RawH1Sender(group, null, upstream);
        RawH1Sender.Target target = new RawH1Sender.Target("localhost", server.port(), true);

        // A profile that validates the target rejects the self-signed certificate, naming itself.
        upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "Any", null, "", "", true)), null);
        RawH1Sender.Result validated = await(sender.send(target, wire, RawH1Sender.Options.defaults()));
        assertFalse(validated.ok());
        assertTrue(validated.error().contains("TLS profile localhost"), validated.error());
        assertEquals(0, server.received().length);

        // A profile whose ALPN list leaves http/1.1 out cannot be used by the raw sender: refused before connecting.
        int before = server.accepted.get();
        upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "Any", List.of("h2"), "", "", false)), null);
        RawH1Sender.Result h2Only = await(sender.send(target, wire, RawH1Sender.Options.defaults()));
        assertFalse(h2Only.ok());
        assertTrue(h2Only.error().contains("TLS profile localhost") && h2Only.error().contains("http/1.1"), h2Only.error());
        assertEquals(before, server.accepted.get(), "no connection was opened");

        // A profile for another host does not apply here: default trust-all again.
        upstream.tlsContexts().configure(List.of(new TlsProfile("other.test", "Any", null, "", "", true)), null);
        RawH1Sender.Result other = await(sender.send(target, wire, RawH1Sender.Options.defaults()));
        assertTrue(other.ok(), other.error());
        assertArrayEquals(wire, server.received());
    }

    @Test
    void withoutAProfileASelfSignedTargetIsTrustedAndHttp11Negotiated() throws Exception {
        byte[] wire = oddRequest("localhost", "/default-tls");
        TlsServer server = closing(new TlsServer(group, serverContext(false), wire.length, REPLY));
        RawH1Sender.Target target = new RawH1Sender.Target("localhost", server.port(), true);
        int n = 0;
        for (RawH1Sender sender : List.of(new RawH1Sender(group, null), new RawH1Sender(group, null, new Upstream(group)))) {
            server.reset();
            RawH1Sender.Result r = await(sender.send(target, wire, RawH1Sender.Options.defaults()));
            assertTrue(r.ok(), "sender " + n + ": " + r.error());
            assertEquals("http/1.1", r.alpn(), "sender " + n + ": the server offers h2 first, but only http/1.1 is on the table");
            assertArrayEquals(wire, server.received(), "sender " + n);
            assertArrayEquals(REPLY, r.response(), "sender " + n);
            n++;
        }
        assertEquals(List.of("http/1.1", "http/1.1"), List.copyOf(server.alpn));
    }

    // =====================================================================================================
    // E. Write-count validation does not build the pieces
    // =====================================================================================================

    @Test
    void aFourMebibyteRequestInOneByteChunksIsRefusedQuicklyWithoutBuildingThePieces() throws Exception {
        TcpServer server = closing(new TcpServer(TcpServer.replyAfter(1, REPLY, true)));
        RawH1Sender sender = new RawH1Sender(group, null);
        byte[] big = new byte[4 * 1024 * 1024];
        Arrays.fill(big, (byte) 'a');
        RawH1Sender.Options oneByte = RawH1Sender.Options.defaults().withWrites(List.of(), 1, 0);
        RawH1Sender.Target target = new RawH1Sender.Target("127.0.0.1", server.port(), false);

        com.sun.management.ThreadMXBean mx = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        boolean measure = mx.isThreadAllocatedMemorySupported() && mx.isThreadAllocatedMemoryEnabled();
        long allocated0 = measure ? mx.getCurrentThreadAllocatedBytes() : 0;
        long t0 = System.nanoTime();
        RawH1Sender.Exchange x = sender.send(target, big, oneByte);
        long allocated = measure ? mx.getCurrentThreadAllocatedBytes() - allocated0 : -1;
        RawH1Sender.Result r = await(x);
        long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);

        assertEquals(End.FAILED, r.end());
        assertTrue(r.error().contains("too many") && r.error().contains(Integer.toString(big.length)), r.error());
        assertTrue(ms < 2_000, "refused in " + ms + " ms");
        if (measure) {
            // The plan has 4,194,304 one-byte pieces: building them costs well over 64 MiB on this thread (an array
            // header each, plus the list). The only big allocation allowed is the request copy (4 MiB).
            assertTrue(allocated < 24L * 1024 * 1024, "send() allocated " + allocated / 1024 + " KiB on the caller thread");
        }
        assertEquals(List.of(), r.writeSizes());
        assertEquals(0, server.accepted(), "refused before connecting");

        // The count itself, without a sender (the Raw view's "N writes" label uses it on every edit).
        long c0 = System.nanoTime();
        assertEquals(RawH1Sender.MAX_REQUEST, WireText.pieceCount(RawH1Sender.MAX_REQUEST, List.of(), 1));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - c0) < 2_000);

        // The limit itself: MAX_WRITES pieces are allowed, one more is too many.
        assertEquals(RawH1Sender.MAX_WRITES, WireText.pieceCount(2 * RawH1Sender.MAX_WRITES, List.of(), 2));
        assertEquals(RawH1Sender.MAX_WRITES + 1, WireText.pieceCount(2 * RawH1Sender.MAX_WRITES + 1, List.of(), 2));
        byte[] oneTooMany = new byte[2 * RawH1Sender.MAX_WRITES + 1];
        Arrays.fill(oneTooMany, (byte) 'b');
        RawH1Sender.Result over = await(sender.send(target, oneTooMany, RawH1Sender.Options.defaults().withWrites(List.of(), 2, 0)));
        assertEquals(End.FAILED, over.end());
        assertTrue(over.error().contains("too many"), over.error());
        assertEquals(0, server.accepted());
    }

    @Test
    void splitAndChunkPlansKeepTheirWriteSizes() throws Exception {
        byte[] thirty = b("GET /0123456789abc HTTP/1.1\r\n\n"); // 30 bytes
        assertEquals(30, thirty.length);
        assertPlan(thirty, List.of(), 0, List.of(30));
        assertPlan(thirty, List.of(10, 25), 0, List.of(10, 15, 5));
        assertPlan(thirty, List.of(10, 25), 4, List.of(4, 4, 2, 4, 4, 4, 3, 4, 1));
        assertPlan(thirty, List.of(), 7, List.of(7, 7, 7, 7, 2));
        assertPlan(thirty, List.of(), 30, List.of(30));
        assertPlan(thirty, List.of(), 31, List.of(30));
        assertPlan(thirty, List.of(), 1, java.util.Collections.nCopies(30, 1));
        // Out-of-range, repeated and out-of-order offsets are skipped, as before.
        assertPlan(thirty, List.of(0, 10, 10, 40, 5), 0, List.of(10, 20));
        assertPlan(thirty, List.of(29), 0, List.of(29, 1));
        assertPlan(thirty, List.of(30), 0, List.of(30));
        // Nothing to cut: one empty piece (the sender refuses an empty request before it gets here).
        assertEquals(1, WireText.pieceCount(0, List.of(), 0));
        assertEquals(1, WireText.pieces(new byte[0], List.of(), 0).size());

        // The same plan on the wire: the write sizes the sender reports are the planned ones.
        TcpServer server = closing(new TcpServer(TcpServer.replyAfter(thirty.length, REPLY, true)));
        RawH1Sender sender = new RawH1Sender(group, null);
        RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("127.0.0.1", server.port(), false), thirty,
                RawH1Sender.Options.defaults().withWrites(List.of(10, 25), 4, 0)));
        assertTrue(r.ok(), r.error());
        assertEquals(List.of(4, 4, 2, 4, 4, 4, 3, 4, 1), r.writeSizes());
        assertArrayEquals(thirty, server.conn(0).received());
    }

    @Test
    void pieceCountAgreesWithPiecesForRandomPlans() {
        Random rnd = new Random(0xC0FFEE);
        for (int i = 0; i < 3000; i++) {
            int len = rnd.nextInt(300);
            List<Integer> splits = new ArrayList<>();
            int k = rnd.nextInt(6);
            for (int s = 0; s < k; s++) {
                splits.add(rnd.nextInt(len + 20) - 5);
            }
            if (rnd.nextBoolean()) {
                splits.sort(null);
            }
            int chunk = rnd.nextInt(4) == 0 ? 0 : rnd.nextInt(40) + 1;
            byte[] bytes = new byte[len];
            rnd.nextBytes(bytes);
            List<byte[]> pieces = WireText.pieces(bytes, splits, chunk);
            int count = WireText.pieceCount(len, splits, chunk);
            String plan = "len " + len + ", splits " + splits + ", chunk " + chunk;
            assertEquals(pieces.size(), count, plan);
            ByteArrayOutputStream joined = new ByteArrayOutputStream();
            pieces.forEach(joined::writeBytes);
            assertArrayEquals(bytes, joined.toByteArray(), "the pieces are the request, in order: " + plan);
            if (chunk > 0) {
                assertTrue(pieces.stream().allMatch(p -> p.length <= chunk), plan);
            }
        }
    }

    private static void assertPlan(byte[] bytes, List<Integer> splits, int chunk, List<Integer> expected) {
        String plan = "splits " + splits + ", chunk " + chunk;
        assertEquals(expected, WireText.pieces(bytes, splits, chunk).stream().map(p -> p.length).toList(), plan);
        assertEquals(expected.size(), WireText.pieceCount(bytes.length, splits, chunk), plan);
    }

    // =====================================================================================================
    // F. The server closes while a write is still pending
    // =====================================================================================================

    @Test
    void aServerThatClosesDuringAWriteDelayEndsTheExchangeWithThePlanCutShort() throws Exception {
        byte[] wire = b("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n0123456789");
        int head = wire.length - 10;
        byte[] reject = b("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        // Reads the first write (the head) only, answers and closes while the body write waits for its delay.
        TcpServer server = closing(new TcpServer(TcpServer.replyAfter(head, reject, true)));
        RawH1Sender sender = new RawH1Sender(group, null);
        long delay = 5_000;

        long t0 = System.nanoTime();
        RawH1Sender.Exchange x = sender.send(new RawH1Sender.Target("127.0.0.1", server.port(), false), wire,
                RawH1Sender.Options.defaults().withWrites(List.of(head), 0, delay));
        RawH1Sender.Result r = await(x);
        long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);

        assertEquals(End.CLOSED, r.end());
        assertNull(r.error(), "the server closing is how the exchange ended, not a failure");
        assertTrue(ms < delay, "the result does not wait for the pending write (" + ms + " ms)");
        assertEquals(List.of(head), r.writeSizes(), "only the first write went out");
        assertEquals(head, r.writeSizes().stream().mapToInt(Integer::intValue).sum());
        assertTrue(head < r.request().length, "the request is longer than what was written");
        assertArrayEquals(wire, r.request());
        assertArrayEquals(reject, r.response());
        assertFalse(r.connectionOpen());
        assertFalse(x.connection().isOpen());
        assertArrayEquals(Arrays.copyOf(wire, head), server.conn(0).received());
    }

    // =====================================================================================================
    // fixtures
    // =====================================================================================================

    private static SslContext serverContext(boolean requireClientCert) throws Exception {
        SslContextBuilder builder = SslContextBuilder.forServer(serverCert.privateKey(), serverCert.certificate())
                .sslProvider(SslProvider.JDK)
                // h2 first: if the client offered it, the server would pick it.
                .applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, "h2", "http/1.1"));
        if (requireClientCert) {
            builder.trustManager(clientCert.certificate()).clientAuth(ClientAuth.REQUIRE);
        }
        return builder.build();
    }

    private Path clientKeystore(String password) throws Exception {
        Path p12 = tmp.resolve("client.p12");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("client", clientCert.privateKey(), password.toCharArray(),
                new java.security.cert.Certificate[] {clientCert.certificate()});
        try (OutputStream out = Files.newOutputStream(p12)) {
            keys.store(out, password.toCharArray());
        }
        return p12;
    }

    /** A loopback TCP server; each connection is recorded and handled on its own daemon thread. */
    static final class TcpServer implements AutoCloseable {
        interface Behaviour {
            void serve(Conn c) throws Exception;
        }

        /** Reads {@code n} bytes, writes {@code reply}, then closes or reads on until the client closes. */
        static Behaviour replyAfter(int n, byte[] reply, boolean close) {
            return c -> {
                c.readExactly(n);
                c.write(reply);
                if (!close) {
                    c.drainToEof();
                }
            };
        }

        static final class Conn {
            final Socket socket;
            private final InputStream in;
            private final ByteArrayOutputStream got = new ByteArrayOutputStream();
            /** Counted down when the client closed its side (EOF or reset). */
            final CountDownLatch eof = new CountDownLatch(1);

            Conn(Socket socket) throws IOException {
                this.socket = socket;
                this.in = socket.getInputStream();
            }

            void readExactly(int n) throws IOException {
                byte[] buf = new byte[8192];
                int left = n;
                while (left > 0) {
                    int r = in.read(buf, 0, Math.min(buf.length, left));
                    if (r < 0) {
                        eof.countDown();
                        throw new EOFException("client closed after " + (n - left) + " of " + n + " bytes");
                    }
                    record(buf, r);
                    left -= r;
                }
            }

            void drainToEof() throws IOException {
                byte[] buf = new byte[8192];
                int r;
                while ((r = in.read(buf)) >= 0) {
                    record(buf, r);
                }
                eof.countDown();
            }

            void write(byte[] bytes) throws IOException {
                socket.getOutputStream().write(bytes);
                socket.getOutputStream().flush();
            }

            private void record(byte[] buf, int n) {
                synchronized (got) {
                    got.write(buf, 0, n);
                }
            }

            byte[] received() {
                synchronized (got) {
                    return got.toByteArray();
                }
            }
        }

        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final List<Conn> conns = new CopyOnWriteArrayList<>();
        private final List<Socket> sockets = new CopyOnWriteArrayList<>();
        private final Thread acceptor;

        TcpServer(Behaviour behaviour) throws IOException {
            acceptor = new Thread(() -> {
                while (!socket.isClosed()) {
                    try {
                        Socket s = socket.accept();
                        sockets.add(s);
                        Conn c = new Conn(s);
                        conns.add(c);
                        Thread t = new Thread(() -> {
                            try (s) {
                                behaviour.serve(c);
                            } catch (Exception closed) {
                                c.eof.countDown();
                            }
                        }, "rawfix-tcp-conn");
                        t.setDaemon(true);
                        t.start();
                    } catch (IOException e) {
                        return;
                    }
                }
            }, "rawfix-tcp-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        int accepted() {
            return conns.size();
        }

        /** The {@code i}th accepted connection, waiting up to 5 s for it. */
        Conn conn(int i) throws InterruptedException {
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (conns.size() <= i) {
                if (System.nanoTime() > end) {
                    throw new AssertionError("connection " + i + " was never accepted (" + conns.size() + " were)");
                }
                Thread.sleep(5);
            }
            return conns.get(i);
        }

        @Override
        public void close() throws IOException {
            socket.close();
            for (Socket s : sockets) {
                s.close();
            }
            try {
                acceptor.join(2_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * A minimal HTTP CONNECT proxy: records each request line and tunnels to 127.0.0.1:(the CONNECT port), whatever
     * the target name; {@code refuse} answers 403 instead.
     */
    static final class ConnectProxy implements AutoCloseable {
        final ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final List<String> requestLines = new CopyOnWriteArrayList<>();
        final List<Socket> sockets = new CopyOnWriteArrayList<>();
        final boolean refuse;

        ConnectProxy(boolean refuse) throws IOException {
            this.refuse = refuse;
            daemon(() -> {
                while (!server.isClosed()) {
                    Socket client = server.accept();
                    sockets.add(client);
                    daemon(() -> serve(client));
                }
            });
        }

        int port() {
            return server.getLocalPort();
        }

        private void serve(Socket client) throws Exception {
            InputStream in = client.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int c;
            while ((c = in.read()) >= 0) {
                head.write(c);
                byte[] h = head.toByteArray();
                int n = h.length;
                if (n >= 4 && h[n - 4] == '\r' && h[n - 3] == '\n' && h[n - 2] == '\r' && h[n - 1] == '\n') {
                    break;
                }
            }
            String line = head.toString(StandardCharsets.ISO_8859_1).lines().findFirst().orElse("");
            requestLines.add(line);
            if (refuse || !line.startsWith("CONNECT ")) {
                client.getOutputStream().write(b("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"));
                client.close();
                return;
            }
            String target = line.split(" ")[1];
            Socket up = new Socket(InetAddress.getLoopbackAddress(), Integer.parseInt(target.substring(target.lastIndexOf(':') + 1)));
            sockets.add(up);
            client.getOutputStream().write(b("HTTP/1.1 200 Connection established\r\n\r\n"));
            client.getOutputStream().flush();
            daemon(() -> pump(up, client));
            pump(client, up);
        }

        private static void pump(Socket from, Socket to) throws Exception {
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
            }, "rawfix-connect-proxy");
            t.setDaemon(true);
            t.start();
        }

        @Override
        public void close() throws IOException {
            server.close();
            for (Socket s : sockets) {
                s.close();
            }
        }
    }

    /**
     * A loopback TLS server (Netty): records the application bytes, the ALPN protocol and the client certificate of
     * every connection; answers {@code reply} after {@code replyAfter} bytes on a connection, then closes it.
     */
    static final class TlsServer implements AutoCloseable {
        final Channel channel;
        final AtomicInteger accepted = new AtomicInteger();
        final List<String> alpn = new CopyOnWriteArrayList<>();
        /** Subject of the client certificate of every completed handshake ("none" without one). */
        final List<String> peers = new CopyOnWriteArrayList<>();
        private final ByteArrayOutputStream got = new ByteArrayOutputStream();

        TlsServer(EventLoopGroup group, SslContext ctx, int replyAfter, byte[] reply) throws InterruptedException {
            channel = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            accepted.incrementAndGet();
                            SslHandler ssl = ctx.newHandler(ch.alloc());
                            ssl.handshakeFuture().addListener(f -> {
                                if (f.isSuccess()) {
                                    alpn.add(String.valueOf(ssl.applicationProtocol()));
                                    String peer;
                                    try {
                                        peer = ((java.security.cert.X509Certificate) ssl.engine().getSession()
                                                .getPeerCertificates()[0]).getSubjectX500Principal().getName();
                                    } catch (javax.net.ssl.SSLPeerUnverifiedException none) {
                                        peer = "none";
                                    }
                                    peers.add(peer);
                                }
                            });
                            ch.pipeline().addLast(ssl, new ChannelInboundHandlerAdapter() {
                                private int seen;

                                @Override
                                public void channelRead(ChannelHandlerContext c, Object msg) {
                                    try {
                                        ByteBuf buf = (ByteBuf) msg;
                                        byte[] chunk = new byte[buf.readableBytes()];
                                        buf.getBytes(buf.readerIndex(), chunk);
                                        synchronized (got) {
                                            got.writeBytes(chunk);
                                        }
                                        int before = seen;
                                        seen += chunk.length;
                                        if (before < replyAfter && seen >= replyAfter) {
                                            c.writeAndFlush(Unpooled.wrappedBuffer(reply)).addListener(x -> c.close());
                                        }
                                    } finally {
                                        ReferenceCountUtil.release(msg);
                                    }
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext c, Throwable cause) {
                                    c.close();
                                }
                            });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();
        }

        int port() {
            return ((InetSocketAddress) channel.localAddress()).getPort();
        }

        byte[] received() {
            synchronized (got) {
                return got.toByteArray();
            }
        }

        void reset() {
            synchronized (got) {
                got.reset();
            }
        }

        @Override
        public void close() {
            channel.close().syncUninterruptibly();
        }
    }
}
