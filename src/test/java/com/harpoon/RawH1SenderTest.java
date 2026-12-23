package com.harpoon;

import com.harpoon.core.AuditLog;
import com.harpoon.core.CertAuthority;
import com.harpoon.core.RawH1Sender;
import com.harpoon.core.RawH1Sender.End;
import com.harpoon.core.Scope;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.WireText;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.ssl.SslHandler;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.ResourceLeakDetector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The byte-exact HTTP/1.1 sender against a raw TCP recording server (and a TLS one). */
class RawH1SenderTest {

    @TempDir
    Path tmp;

    private MultiThreadIoEventLoopGroup group;
    private RawH1Sender sender;
    private Recorder server;
    private final List<String> leaks = new CopyOnWriteArrayList<>();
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
        sender = new RawH1Sender(group, null);
        server = new Recorder();
    }

    @AfterEach
    void tearDown() throws Exception {
        server.close();
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).sync();
        System.gc();
        Logger.getLogger("io.netty.util.ResourceLeakDetector").removeHandler(leakHandler);
        ResourceLeakDetector.setLevel(previousLevel);
        assertTrue(leaks.isEmpty(), "ByteBuf leaks: " + leaks);
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private RawH1Sender.Target local() {
        return new RawH1Sender.Target("127.0.0.1", server.port(), false);
    }

    private static RawH1Sender.Result await(RawH1Sender.Exchange x) throws Exception {
        return x.result().get(20, TimeUnit.SECONDS);
    }

    // ---- wire fidelity ----

    @Test
    void theEditedBytesArriveByteForByte() throws Exception {
        // Editörde görünen metin: karışık harf büyüklüğü, yinelenen başlık, çıplak LF, eski tip katlama,
        // yanlış Content-Length ve sonda CRLF olmayan gövde.
        char cr = WireText.CR_MARK;
        char lf = WireText.LF_MARK;
        String edited = "POST /a?b=1 HTTP/1.1" + cr + lf + "\n"
                + "hOsT: example.test" + cr + lf + "\n"
                + "X-Dup: one" + cr + lf + "\n"
                + "x-dup: two" + cr + lf + "\n"
                + "X-Bare: lf-only" + lf + "\n"
                + "X-Folded: a" + cr + lf + "\n"
                + " continued" + cr + lf + "\n"
                + "Content-Length: 999" + cr + lf + "\n"
                + cr + lf + "\n"
                + "body\\x00\\xFFend";
        byte[] wire = WireText.decode(edited).bytes();
        byte[] expected = b("POST /a?b=1 HTTP/1.1\r\nhOsT: example.test\r\nX-Dup: one\r\nx-dup: two\r\nX-Bare: lf-only\n"
                + "X-Folded: a\r\n continued\r\nContent-Length: 999\r\n\r\nbody\u0000ÿend");
        assertArrayEquals(expected, wire, "the editor text decodes to exactly these bytes");
        assertEquals(edited, WireText.encode(wire), "and shows them back the same way");

        byte[] reply = b("HTTP/1.1 400 Bad Request\nX-Weird:  spaced \r\nContent-Length: 3\r\n\r\nbad");
        server.script(new Step(wire.length, reply, true));
        RawH1Sender.Result r = await(sender.send(local(), wire, RawH1Sender.Options.defaults()));

        assertTrue(r.ok(), r.error());
        assertArrayEquals(wire, server.received(0), "byte-identical on the wire");
        assertArrayEquals(reply, r.response(), "the response is kept verbatim (bare LF, spacing)");
        assertEquals(End.CLOSED, r.end());
        assertEquals(List.of(wire.length), r.writeSizes(), "a single flush by default");
        assertFalse(r.reused());
        assertFalse(r.connectionOpen());
        assertTrue(r.timings().connectNanos() >= 0 && r.timings().tlsNanos() < 0);
        assertTrue(r.timings().writtenNanos() >= r.timings().connectNanos());
        assertTrue(r.timings().firstByteNanos() >= r.timings().writtenNanos() || r.timings().firstByteNanos() > 0);
        assertTrue(r.timings().lastByteNanos() >= r.timings().firstByteNanos());
    }

    @Test
    void writeSplitsAndChunkDelaysAreHonouredOnTheWire() throws Exception {
        byte[] wire = b("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
        server.script(new Step(wire.length, b("HTTP/1.1 204 No Content\r\n\r\n"), true));
        int headEnd = 20; // "GET /slow HTTP/1.1\r\n" bitiminden sonra
        RawH1Sender.Options o = RawH1Sender.Options.defaults().withWrites(List.of(headEnd), 0, 250);
        RawH1Sender.Result r = await(sender.send(local(), wire, o));

        assertTrue(r.ok(), r.error());
        assertEquals(List.of(headEnd, wire.length - headEnd), r.writeSizes());
        assertArrayEquals(wire, server.received(0));
        long firstAt = server.timeWhenReceived(0, 1);
        long secondAt = server.timeWhenReceived(0, headEnd + 1);
        long gapMs = (secondAt - firstAt) / 1_000_000;
        assertTrue(gapMs >= 200, "the second write arrived " + gapMs + " ms after the first (delay 250 ms)");
        assertEquals(headEnd, server.countReceivedBefore(0, secondAt), "nothing of the second write arrived early");

        // Sabit parça boyu: her yazma en fazla 7 bayt.
        server.script(new Step(wire.length, b("HTTP/1.1 204 No Content\r\n\r\n"), true));
        RawH1Sender.Result small = await(sender.send(local(), wire, RawH1Sender.Options.defaults().withWrites(List.of(), 7, 0)));
        assertTrue(small.ok(), small.error());
        assertEquals((wire.length + 6) / 7, small.writeSizes().size());
        assertTrue(small.writeSizes().stream().allMatch(n -> n <= 7));
        assertArrayEquals(wire, server.received(1));
    }

    @Test
    void keepOpenReusesTheSameConnection() throws Exception {
        byte[] first = b("GET /1 HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] second = b("GET /2 HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] r1 = b("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none");
        byte[] r2 = b("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo");
        server.script(new Step(first.length, r1, false), new Step(second.length, r2, false));
        RawH1Sender.Options keep = RawH1Sender.Options.defaults().withKeepOpen(true).withTimeouts(5_000, 200);

        RawH1Sender.Exchange x1 = sender.send(local(), first, keep);
        RawH1Sender.Result a = await(x1);
        assertTrue(a.ok(), a.error());
        assertEquals(End.IDLE, a.end());
        assertTrue(a.connectionOpen());
        assertArrayEquals(r1, a.response());
        assertEquals(1, a.number());

        RawH1Sender.Connection c = x1.connection();
        assertTrue(c.isOpen());
        RawH1Sender.Result b2 = await(c.sendAgain(second, keep));
        assertTrue(b2.ok(), b2.error());
        assertArrayEquals(r2, b2.response());
        assertEquals(2, b2.number());
        assertTrue(b2.reused());
        assertTrue(b2.timings().connectNanos() < 0, "no connect on a reused connection");
        assertEquals(1, server.accepted(), "both requests went out on one TCP connection");
        assertArrayEquals(concat(first, second), server.received(0));

        c.close();
        c.closeFuture().get(5, TimeUnit.SECONDS);
        assertFalse(c.isOpen());
        RawH1Sender.Result after = await(c.sendAgain(second, keep));
        assertEquals(End.FAILED, after.end());
        assertTrue(after.error().contains("closed"), after.error());
    }

    @Test
    void closeModeClosesAKeepAliveConnectionAfterTheIdleTimeout() throws Exception {
        byte[] wire = b("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        server.script(new Step(wire.length, b("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), false));
        RawH1Sender.Exchange x = sender.send(local(), wire, RawH1Sender.Options.defaults().withTimeouts(5_000, 150));
        RawH1Sender.Result r = await(x);
        assertEquals(End.IDLE, r.end());
        assertFalse(r.connectionOpen());
        x.connection().closeFuture().get(5, TimeUnit.SECONDS);
        assertTrue(server.awaitEof(0), "the server saw the connection closed");
    }

    /** Bytes the event loop reads after Send was pressed again but before the new request is written are not its response. */
    @Test
    void lateBytesOfTheLastResponseAreNotTheNextResponse() throws Exception {
        byte[] first = b("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] second = b("GET /2 HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] reply = b("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo");
        byte[] late = b("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate");
        server.script(new Step(first.length + second.length, reply, false)); // the first request gets no answer in time
        RawH1Sender.Options keep = RawH1Sender.Options.defaults().withKeepOpen(true).withTimeouts(300, 200);
        RawH1Sender.Exchange x1 = sender.send(local(), first, keep);
        assertEquals(End.TIMEOUT, await(x1).end());
        RawH1Sender.Connection c = x1.connection();
        assertTrue(c.isOpen());

        java.lang.reflect.Field f = RawH1Sender.Connection.class.getDeclaredField("channel");
        f.setAccessible(true);
        io.netty.channel.Channel ch = (io.netty.channel.Channel) f.get(c);
        // On the event loop itself the order is fixed: Send, then the read, then the task that writes the request.
        RawH1Sender.Exchange x2 = ch.eventLoop().submit(() -> {
            RawH1Sender.Exchange x = c.sendAgain(second, keep.withTimeouts(10_000, 200));
            ch.pipeline().fireChannelRead(io.netty.buffer.Unpooled.wrappedBuffer(late));
            return x;
        }).get(5, TimeUnit.SECONDS);
        RawH1Sender.Result r = await(x2);
        assertTrue(r.ok(), r.error());
        assertArrayEquals(reply, r.response());
        assertArrayEquals(late, r.early(), "reported as what arrived before the request was written");
        c.close();
    }

    /** An interim response between two writes must not shorten the wait for the final one to the idle timeout. */
    @Test
    void anInterimResponseBeforeTheLastWriteKeepsTheResponseTimeout() throws Exception {
        byte[] head = b("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
        byte[] wire = concat(head, b("body"));
        byte[] interim = b("HTTP/1.1 100 Continue\r\n\r\n");
        byte[] reply = b("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none");
        // The final response takes longer than the idle timeout, but far less than the response timeout.
        server.script(new Step(head.length, interim, false), new Step(4, reply, false, 1_500));
        RawH1Sender.Options o = RawH1Sender.Options.defaults().withWrites(List.of(head.length), 0, 1_000)
                .withTimeouts(15_000, 300);
        RawH1Sender.Result r = await(sender.send(local(), wire, o));
        assertTrue(r.ok(), r.error());
        assertArrayEquals(concat(interim, reply), r.response());
        assertEquals(End.IDLE, r.end());

        // A final response before the last write is still over once nothing more arrives.
        byte[] refused = b("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n");
        server.script(new Step(head.length, concat(interim, refused), false));
        RawH1Sender.Result early = await(sender.send(local(), wire, o));
        assertArrayEquals(concat(interim, refused), early.response());
        assertEquals(End.IDLE, early.end(), "not the response timeout");
    }

    // ---- limits ----

    @Test
    void theSizeCapStopsReadingAndClosesTheConnection() throws Exception {
        byte[] wire = b("GET /big HTTP/1.1\r\n\r\n");
        byte[] big = new byte[20_000];
        java.util.Arrays.fill(big, (byte) 'A');
        server.script(new Step(wire.length, big, false));
        RawH1Sender.Result r = await(sender.send(local(), wire,
                RawH1Sender.Options.defaults().withKeepOpen(true).withMaxResponseBytes(1024)));
        assertEquals(End.CAP, r.end());
        assertEquals(1024, r.response().length);
        assertFalse(r.connectionOpen(), "after the cap the rest of the stream is unusable");
    }

    @Test
    void noResponseEndsWithTheTimeoutAndCancelStopsAtOnce() throws Exception {
        byte[] wire = b("GET /silent HTTP/1.1\r\n\r\n");
        server.script();
        RawH1Sender.Result r = await(sender.send(local(), wire, RawH1Sender.Options.defaults().withTimeouts(300, 200)));
        assertEquals(End.TIMEOUT, r.end());
        assertEquals(0, r.response().length);
        assertTrue(r.timings().firstByteNanos() < 0);

        RawH1Sender.Exchange x = sender.send(local(), wire, RawH1Sender.Options.defaults());
        Thread.sleep(150);
        long t0 = System.nanoTime();
        x.cancel();
        RawH1Sender.Result c = await(x);
        assertEquals(End.CANCELLED, c.end());
        assertFalse(c.ok());
        assertTrue((System.nanoTime() - t0) / 1_000_000 < 2_000);
        assertFalse(x.connection().isOpen());
    }

    @Test
    void impossibleWritePlansAreRefusedBeforeConnecting() throws Exception {
        byte[] wire = new byte[RawH1Sender.MAX_WRITES + 10];
        java.util.Arrays.fill(wire, (byte) 'x');
        RawH1Sender.Result r = await(sender.send(local(), wire, RawH1Sender.Options.defaults().withWrites(List.of(), 1, 0)));
        assertEquals(End.FAILED, r.end());
        assertTrue(r.error().contains("too many"), r.error());
        RawH1Sender.Result d = await(sender.send(local(), b("x"), RawH1Sender.Options.defaults()
                .withWrites(List.of(), 0, RawH1Sender.MAX_CHUNK_DELAY_MS + 1)));
        assertEquals(End.FAILED, d.end());
        RawH1Sender.Result empty = await(sender.send(local(), new byte[0], RawH1Sender.Options.defaults()));
        assertEquals("Nothing to send.", empty.error());
        assertEquals(0, server.accepted(), "nothing was sent");
    }

    // ---- scope guard ----

    @Test
    void theScopeGuardBlocksOutOfScopeSendsAndAnOverrideIsAudited() throws Exception {
        Scope scope = new Scope();
        scope.add("in-scope.example");
        AuditLog audit = AuditLog.inMemory();
        try {
            ScopeGuard guard = ScopeGuard.inMemory(scope, audit);
            guard.setMode(ScopeGuard.Mode.BLOCK);
            RawH1Sender guarded = new RawH1Sender(group, guard);
            byte[] wire = b("GET / HTTP/1.1\r\n\r\n");
            server.script(new Step(wire.length, b("HTTP/1.1 204 No Content\r\n\r\n"), true));

            ExecutionException e = assertThrows(ExecutionException.class,
                    () -> guarded.send(local(), wire, RawH1Sender.Options.defaults()).result().get(5, TimeUnit.SECONDS));
            ScopeGuard.BlockedException blocked = assertInstanceOf(ScopeGuard.BlockedException.class, e.getCause());
            assertEquals(ScopeGuard.Source.REQUESTER, blocked.decision().source());
            assertEquals(0, server.accepted(), "a blocked send never connects");

            RawH1Sender.Result r = await(ScopeGuard.withOverride("lab box",
                    () -> guarded.send(local(), wire, RawH1Sender.Options.defaults())));
            assertTrue(r.ok(), r.error());
            assertEquals(1L, guard.overriddenCount());
        } finally {
            audit.close();
        }
    }

    // ---- TLS ----

    @Test
    void tlsOffersOnlyHttp11AndKeepsTheBytesExact() throws Exception {
        CertAuthority ca = CertAuthority.loadOrCreate(tmp.resolve("ca"));
        var ctx = ca.serverContext("localhost");
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        List<String> serverAlpn = new CopyOnWriteArrayList<>();
        byte[] wire = b("GET /tls HTTP/1.1\r\nHOST: localhost\r\nx-a: 1\nX-A: 2\r\n\r\n");
        byte[] reply = b("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nsecure");
        Channel tlsServer = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        SslHandler ssl = ctx.newHandler(ch.alloc());
                        ssl.handshakeFuture().addListener(f -> serverAlpn.add(String.valueOf(ssl.applicationProtocol())));
                        ch.pipeline().addLast(ssl, new ChannelInboundHandlerAdapter() {
                            @Override
                            public void channelRead(ChannelHandlerContext c, Object msg) {
                                try {
                                    ByteBuf buf = (ByteBuf) msg;
                                    byte[] chunk = new byte[buf.readableBytes()];
                                    buf.getBytes(buf.readerIndex(), chunk);
                                    synchronized (got) {
                                        got.writeBytes(chunk);
                                        if (got.size() >= wire.length) {
                                            c.writeAndFlush(Unpooled.wrappedBuffer(reply)).addListener(x -> c.close());
                                        }
                                    }
                                } finally {
                                    ReferenceCountUtil.release(msg);
                                }
                            }
                        });
                    }
                }).bind("127.0.0.1", 0).sync().channel();
        try {
            int port = ((java.net.InetSocketAddress) tlsServer.localAddress()).getPort();
            RawH1Sender.Result r = await(sender.send(new RawH1Sender.Target("localhost", port, true), wire,
                    RawH1Sender.Options.defaults()));
            assertTrue(r.ok(), r.error());
            assertEquals("http/1.1", r.alpn(), "the server offers h2 too, but only http/1.1 is on the table");
            assertEquals(List.of("http/1.1"), serverAlpn);
            assertArrayEquals(wire, got.toByteArray());
            assertArrayEquals(reply, r.response());
            assertTrue(r.timings().tlsNanos() >= r.timings().connectNanos() && r.timings().connectNanos() >= 0);
        } finally {
            tlsServer.close().sync();
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ---- the recording server ----

    /** After {@code requestBytes} more bytes arrived, write {@code reply}; then close the socket if asked. */
    record Step(int requestBytes, byte[] reply, boolean closeAfter, long delayMillis) {
        Step(int requestBytes, byte[] reply, boolean closeAfter) {
            this(requestBytes, reply, closeAfter, 0);
        }
    }

    /** A plain TCP server that records every byte (and when it arrived) per connection and answers from a script. */
    static final class Recorder implements AutoCloseable {
        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final AtomicInteger accepted = new AtomicInteger();
        private final List<Conn> conns = new CopyOnWriteArrayList<>();
        private volatile List<Step> script = List.of();
        private final Thread acceptor;

        static final class Conn {
            final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            /** {nanoTime, total bytes so far} for every read. */
            final List<long[]> reads = new CopyOnWriteArrayList<>();
            final java.util.concurrent.CountDownLatch eof = new java.util.concurrent.CountDownLatch(1);
        }

        Recorder() throws Exception {
            acceptor = new Thread(() -> {
                while (!socket.isClosed()) {
                    try {
                        Socket s = socket.accept();
                        accepted.incrementAndGet();
                        Conn c = new Conn();
                        conns.add(c);
                        List<Step> steps = script;
                        Thread t = new Thread(() -> serve(s, c, steps), "raw-recorder-conn");
                        t.setDaemon(true);
                        t.start();
                    } catch (Exception e) {
                        return;
                    }
                }
            }, "raw-recorder");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        void script(Step... steps) {
            script = List.of(steps);
        }

        int port() {
            return socket.getLocalPort();
        }

        int accepted() {
            return accepted.get();
        }

        byte[] received(int conn) throws Exception {
            long end = System.currentTimeMillis() + 5_000;
            while (conns.size() <= conn && System.currentTimeMillis() < end) {
                Thread.sleep(10);
            }
            synchronized (conns.get(conn).bytes) {
                return conns.get(conn).bytes.toByteArray();
            }
        }

        /** When the {@code nth} byte (1-based) of a connection arrived. */
        long timeWhenReceived(int conn, int nth) {
            for (long[] r : conns.get(conn).reads) {
                if (r[1] >= nth) {
                    return r[0];
                }
            }
            throw new AssertionError("byte " + nth + " never arrived");
        }

        int countReceivedBefore(int conn, long nanos) {
            long n = 0;
            for (long[] r : conns.get(conn).reads) {
                if (r[0] < nanos) {
                    n = r[1];
                }
            }
            return (int) n;
        }

        boolean awaitEof(int conn) throws InterruptedException {
            return conns.get(conn).eof.await(5, TimeUnit.SECONDS);
        }

        private static void serve(Socket s, Conn c, List<Step> steps) {
            try (s; InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream()) {
                byte[] buf = new byte[8192];
                long total = 0;
                long need = 0;
                int step = 0;
                if (!steps.isEmpty()) {
                    need = steps.get(0).requestBytes();
                }
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (c.bytes) {
                        c.bytes.write(buf, 0, n);
                    }
                    total += n;
                    c.reads.add(new long[] {System.nanoTime(), total});
                    while (step < steps.size() && total >= need) {
                        Step st = steps.get(step);
                        Thread.sleep(st.delayMillis());
                        out.write(st.reply());
                        out.flush();
                        if (st.closeAfter()) {
                            return;
                        }
                        step++;
                        if (step < steps.size()) {
                            need += steps.get(step).requestBytes();
                        }
                    }
                }
            } catch (Exception ignored) {
                // istemci bağlantıyı kesti
            } finally {
                c.eof.countDown();
            }
        }

        @Override
        public void close() throws Exception {
            socket.close();
            acceptor.join(2_000);
        }
    }
}
