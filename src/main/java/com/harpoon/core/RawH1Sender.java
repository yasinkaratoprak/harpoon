package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslHandler;
import io.netty.util.ReferenceCountUtil;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Byte-exact HTTP/1.1 sender for Requester's "Raw" mode. The request bytes go out exactly as given (no
 * {@link RawHttp}, no HTTP codec, no aggregator, no Content-Length fix) on a dedicated connection, in one flush or in
 * the writes the user cut them into, with an optional delay between writes. The response bytes are read verbatim
 * until the server closes, nothing arrives for the idle timeout, or the size cap is reached; connect, TLS, write,
 * first-byte and last-byte times are taken with {@link System#nanoTime()}.
 *
 * <p>A connection is closed after the response by default; with {@link Options#keepOpen()} it stays open and
 * {@link Connection#sendAgain} writes the next request on the same socket. TLS offers ALPN {@code http/1.1} only; trust,
 * protocol, SNI and client certificate come from the matching TLS profile ({@link TlsContexts}; without one the target
 * certificate is not verified, like every Harpoon client). When an upstream proxy is configured the connection is
 * tunnelled through it (the target name goes to the proxy unresolved). Each send is checked by the scope guard (source
 * {@link ScopeGuard.Source#REQUESTER}); a block completes the result exceptionally with
 * {@link ScopeGuard.BlockedException}, every other problem is reported in {@link Result#error()}. Nothing here touches
 * {@link Upstream}'s pooled connections, and no bytes are logged.
 */
public final class RawH1Sender {

    public static final long DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
    public static final long DEFAULT_RESPONSE_TIMEOUT_MS = 20_000;
    public static final long DEFAULT_IDLE_TIMEOUT_MS = 2_000;
    public static final int DEFAULT_MAX_RESPONSE = 8 * 1024 * 1024;
    public static final int MAX_RESPONSE_LIMIT = 64 * 1024 * 1024;
    public static final int MAX_REQUEST = 16 * 1024 * 1024;
    public static final int MAX_WRITES = 4096;
    public static final long MAX_CHUNK_DELAY_MS = 30_000;
    public static final long MAX_TOTAL_DELAY_MS = 300_000;
    /** Hard stop for one exchange, whatever the server does. */
    static final long MAX_EXCHANGE_MS = 600_000;
    /** Bytes kept that arrive on a kept-open connection while no request is in flight. */
    static final int MAX_BETWEEN = 1024 * 1024;
    /** More than this before the final response is not looked at as interim responses. */
    private static final int MAX_INTERIM = 64 * 1024;

    public record Target(String host, int port, boolean tls) {
    }

    /**
     * @param splits            offsets where a new write starts (from the editor's split markers)
     * @param chunkSize         &gt; 0: also cut every piece into writes of at most this many bytes
     * @param chunkDelayMillis  pause between two writes
     * @param responseTimeoutMillis how long to wait for the first response byte after the last write
     *                          (interim 1xx responses that came before it do not count)
     * @param idleTimeoutMillis the response is over when nothing arrives for this long
     * @param keepOpen          keep the connection after the response for {@link Connection#sendAgain}
     */
    public record Options(List<Integer> splits, int chunkSize, long chunkDelayMillis, long connectTimeoutMillis,
                          long responseTimeoutMillis, long idleTimeoutMillis, int maxResponseBytes, boolean keepOpen) {
        public Options {
            splits = splits == null ? List.of() : List.copyOf(splits);
        }

        public static Options defaults() {
            return new Options(List.of(), 0, 0, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_RESPONSE_TIMEOUT_MS,
                    DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_RESPONSE, false);
        }

        public Options withWrites(List<Integer> newSplits, int newChunkSize, long newDelayMillis) {
            return new Options(newSplits, newChunkSize, newDelayMillis, connectTimeoutMillis, responseTimeoutMillis,
                    idleTimeoutMillis, maxResponseBytes, keepOpen);
        }

        public Options withTimeouts(long response, long idle) {
            return new Options(splits, chunkSize, chunkDelayMillis, connectTimeoutMillis, response, idle, maxResponseBytes,
                    keepOpen);
        }

        public Options withMaxResponseBytes(int max) {
            return new Options(splits, chunkSize, chunkDelayMillis, connectTimeoutMillis, responseTimeoutMillis,
                    idleTimeoutMillis, max, keepOpen);
        }

        public Options withKeepOpen(boolean keep) {
            return new Options(splits, chunkSize, chunkDelayMillis, connectTimeoutMillis, responseTimeoutMillis,
                    idleTimeoutMillis, maxResponseBytes, keep);
        }
    }

    /** Why reading the response stopped. */
    public enum End {
        CLOSED("the server closed the connection"),
        IDLE("nothing more arrived within the idle timeout"),
        CAP("the size cap was reached"),
        TIMEOUT("no response before the timeout"),
        CANCELLED("cancelled"),
        FAILED("failed");

        private final String text;

        End(String text) {
            this.text = text;
        }

        public String text() {
            return text;
        }
    }

    /** Elapsed nanoseconds from the moment Send was pressed; -1 when the step did not happen (reused connection, no TLS ...). */
    public record Timings(long connectNanos, long tlsNanos, long writtenNanos, long firstByteNanos, long lastByteNanos) {
        public static String ms(long nanos) {
            return nanos < 0 ? "-" : String.format(java.util.Locale.ROOT, "%.1f ms", nanos / 1_000_000.0);
        }

        public String describe() {
            StringBuilder sb = new StringBuilder();
            if (connectNanos >= 0) {
                sb.append("connect ").append(ms(connectNanos)).append(", ");
            }
            if (tlsNanos >= 0) {
                sb.append("TLS ").append(ms(tlsNanos)).append(", ");
            }
            sb.append("sent ").append(ms(writtenNanos)).append(", first byte ").append(ms(firstByteNanos))
                    .append(", last byte ").append(ms(lastByteNanos));
            return sb.toString();
        }
    }

    /**
     * The outcome of one exchange.
     *
     * @param number         1 for the first request on the connection, 2 for the next ...
     * @param writeSizes     the size of every write that went out, in order
     * @param early          bytes that arrived on the kept-open connection before this request was written
     * @param connectionOpen the connection is still open and can take {@link Connection#sendAgain}
     */
    public record Result(int number, boolean reused, byte[] request, List<Integer> writeSizes, byte[] response, byte[] early,
                         End end, String error, Timings timings, String alpn, boolean connectionOpen) {
        public boolean ok() {
            return error == null;
        }
    }

    private final EventLoopGroup group;
    private final ScopeGuard guard;
    /** Upstream proxy and TLS profiles, read again for every new connection ({@code null}: direct, default TLS). */
    private final Upstream upstream;
    /** The default TLS context when there is no {@link #upstream}. */
    private final TlsContexts direct;
    /** DNS overrides only: write boundaries and timing are the point of this sender, so shaping is not applied. */
    private volatile NetworkControls network = new NetworkControls(null);
    public void setNetwork(NetworkControls controls) { network = java.util.Objects.requireNonNull(controls); }

    /** @param guard the project's scope guard ({@code null}: unchecked, tests) */
    public RawH1Sender(EventLoopGroup group, ScopeGuard guard) {
        this(group, guard, null);
    }

    /** @param upstream its upstream proxy and TLS profiles are honoured, read again for every connection ({@code null}: direct) */
    public RawH1Sender(EventLoopGroup group, ScopeGuard guard, Upstream upstream) {
        this.group = group;
        this.guard = guard;
        this.upstream = upstream;
        try {
            this.direct = upstream == null ? new TlsContexts() : null;
        } catch (Exception e) {
            throw new IllegalStateException("TLS setup failed: " + e.getMessage(), e);
        }
    }

    /** Sends {@code request} on a new dedicated connection. */
    public Exchange send(Target target, byte[] request, Options options) {
        long t0 = System.nanoTime();
        Connection c = new Connection(target);
        return c.begin(request, options, t0, true);
    }

    /** Why {@code request} cannot be sent with {@code o}, or {@code null}. */
    static String problem(Target t, byte[] request, Options o) {
        if (t == null || t.host() == null || t.host().isBlank() || t.port() < 1 || t.port() > 65535) {
            return "Enter a host and a port between 1 and 65535.";
        }
        if (request == null || request.length == 0) {
            return "Nothing to send.";
        }
        if (request.length > MAX_REQUEST) {
            return "The request is larger than " + (MAX_REQUEST / (1024 * 1024)) + " MiB.";
        }
        if (o.chunkSize() < 0) {
            return "The chunk size must be 0 (no cut) or a number of bytes.";
        }
        if (o.chunkDelayMillis() < 0 || o.chunkDelayMillis() > MAX_CHUNK_DELAY_MS) {
            return "The delay between writes must be between 0 and " + MAX_CHUNK_DELAY_MS + " ms.";
        }
        int writes = WireText.pieceCount(request.length, o.splits(), o.chunkSize());
        if (writes > MAX_WRITES) {
            return writes + " writes is too many (at most " + MAX_WRITES + "): use bigger chunks.";
        }
        if ((writes - 1) * o.chunkDelayMillis() > MAX_TOTAL_DELAY_MS) {
            return "The delays add up to more than " + (MAX_TOTAL_DELAY_MS / 1000) + " s.";
        }
        if (o.maxResponseBytes() < 1 || o.maxResponseBytes() > MAX_RESPONSE_LIMIT) {
            return "The response cap must be between 1 byte and " + (MAX_RESPONSE_LIMIT / (1024 * 1024)) + " MiB.";
        }
        if (o.idleTimeoutMillis() < 50 || o.idleTimeoutMillis() > 120_000
                || o.responseTimeoutMillis() < 100 || o.responseTimeoutMillis() > 300_000
                || o.connectTimeoutMillis() < 100 || o.connectTimeoutMillis() > 120_000) {
            return "Timeouts: idle 50 ms - 120 s, response 100 ms - 300 s, connect 100 ms - 120 s.";
        }
        return null;
    }

    /** One request/response on a {@link Connection}; {@link #cancel()} closes the connection. */
    public static final class Exchange {
        private final Connection connection;
        private final CompletableFuture<Result> result = new CompletableFuture<>();
        private final byte[] request;
        private final Options options;
        private final long t0;
        private final int number;
        private final AtomicBoolean ended = new AtomicBoolean();
        private List<byte[]> pieces = List.of();
        // olay döngüsünde yazılır
        private final ByteArrayOutputStream response = new ByteArrayOutputStream();
        private final List<Integer> writeSizes = new ArrayList<>();
        private byte[] early = new byte[0];
        private long connectNanos = -1;
        private long tlsNanos = -1;
        private long writtenNanos = -1;
        private long firstByteNanos = -1;
        private long lastByteNanos = -1;
        private boolean writesDone;
        private volatile ScheduledFuture<?> idleTask;
        private volatile ScheduledFuture<?> responseTask;
        private volatile ScheduledFuture<?> hardTask;

        private Exchange(Connection connection, byte[] request, Options options, long t0, int number) {
            this.connection = connection;
            this.request = request == null ? new byte[0] : request.clone();
            this.options = options == null ? Options.defaults() : options;
            this.t0 = t0;
            this.number = number;
        }

        public CompletableFuture<Result> result() {
            return result;
        }

        public Connection connection() {
            return connection;
        }

        public void cancel() {
            connection.cancel(this);
        }

        private long now() {
            return System.nanoTime() - t0;
        }
    }

    /** A dedicated connection; open while the server and the user keep it so. */
    public final class Connection implements AutoCloseable {
        private final Target target;
        private volatile Channel channel;
        private volatile String alpn;
        private volatile boolean closing;
        private volatile Exchange current;
        /** The TLS profiles this connection was opened with (they name the profile in a TLS error). */
        private volatile TlsContexts contexts;
        private final AtomicBoolean busy = new AtomicBoolean();
        private final AtomicInteger exchanges = new AtomicInteger();
        private final ByteArrayOutputStream between = new ByteArrayOutputStream();
        private final CompletableFuture<Void> closed = new CompletableFuture<>();

        private Connection(Target target) {
            this.target = target;
        }

        public Target target() {
            return target;
        }

        public boolean isOpen() {
            Channel ch = channel;
            return ch != null && ch.isActive() && !closing;
        }

        public int exchanges() {
            return exchanges.get();
        }

        /** The ALPN protocol the TLS server chose ({@code null} without TLS or when it chose none). */
        public String alpn() {
            return alpn;
        }

        /** Completes when the connection is closed, by either side. */
        public CompletableFuture<Void> closeFuture() {
            return closed;
        }

        /** Writes {@code request} on this (kept-open) connection. */
        public Exchange sendAgain(byte[] request, Options options) {
            return begin(request, options, System.nanoTime(), false);
        }

        @Override
        public void close() {
            closing = true;
            Channel ch = channel;
            if (ch != null) {
                ch.close();
            } else if (current == null) {
                closed.complete(null);
            }
        }

        private Exchange begin(byte[] request, Options options, long t0, boolean fresh) {
            Options o = options == null ? Options.defaults() : options;
            Exchange x = new Exchange(this, request, o, t0, exchanges.get() + 1);
            String problem = problem(target, x.request, o);
            if (problem != null) {
                x.result.complete(result(x, End.FAILED, problem, isOpen()));
                return x;
            }
            if (guard != null) {
                ScopeGuard.Decision d = ScopeGuard.withSource(ScopeGuard.Source.REQUESTER,
                        () -> guard.checkCurrent(target.host(), target.port()));
                if (!d.allowed()) {
                    x.result.completeExceptionally(new ScopeGuard.BlockedException(d));
                    return x;
                }
            }
            if (!fresh && !isOpen()) {
                x.result.complete(result(x, End.FAILED, "The connection is closed: send on a new connection.", false));
                return x;
            }
            if (!busy.compareAndSet(false, true)) {
                x.result.complete(result(x, End.FAILED, "A request is still in flight on this connection.", isOpen()));
                return x;
            }
            x.pieces = WireText.pieces(x.request, o.splits(), o.chunkSize());
            exchanges.incrementAndGet();
            if (fresh) {
                current = x;
                connect(x);
            } else {
                Channel ch = channel;
                ch.eventLoop().execute(() -> {
                    // Only here: bytes read before this task still belong to the previous response (see startWrites).
                    current = x;
                    armHardLimit(x, ch);
                    startWrites(x);
                });
            }
            return x;
        }

        private void connect(Exchange x) {
            // TLS profilleri ve üst proxy her yeni bağlantıda okunur (kullanıcı çalışırken değiştirebilir).
            TlsContexts contexts = upstream == null ? direct : upstream.tlsContexts();
            this.contexts = contexts;
            SslHandler ssl;
            try {
                // yalnızca http/1.1 sunulur: sunucu h2'ye geçemez, ham baytlar HTTP/1 olarak kalır
                ssl = target.tls() ? contexts.handlerOffering(ByteBufAllocator.DEFAULT, target.host(), target.port(),
                        ApplicationProtocolNames.HTTP_1_1) : null;
            } catch (IllegalArgumentException e) { // profil kullanılamıyor ya da http/1.1 sunmuyor: bağlanılmaz
                end(x, End.FAILED, e.getMessage());
                closed.complete(null);
                return;
            }
            ProxyHandler proxy = upstream == null ? null : upstream.newProxyHandler();
            Bootstrap b = new Bootstrap()
                    .group(group)
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, (int) x.options.connectTimeoutMillis())
                    // her yazma kendi segmentinde gitsin (Nagle birleştirmesin)
                    .option(ChannelOption.TCP_NODELAY, true)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            if (proxy != null) {
                                // İlk sırada: connect() üst proxy'ye gider; TLS tünelin içinden hedefle uçtan uca yapılır.
                                ch.pipeline().addLast("upstream-proxy", proxy);
                            }
                            if (ssl != null) {
                                ch.pipeline().addLast("ssl", ssl);
                            }
                            ch.pipeline().addLast("raw", new Reader());
                        }
                    });
            // Proxy varken hedef adı çözülmeden proxy'ye gider (yerel DNS ve hosts.txt eşlemesi yok).
            network.connect(b, target.host(), target.port(), proxy != null).addListener((ChannelFuture f) -> {
                if (!f.isSuccess()) {
                    end(x, End.FAILED, (proxy != null ? "Connect to the upstream proxy failed: " : "Connect failed: ")
                            + message(f.cause()));
                    closed.complete(null);
                    return;
                }
                Channel ch = f.channel();
                channel = ch;
                ch.closeFuture().addListener(cf -> onClosed());
                if (closing) {
                    end(x, End.CANCELLED, "Cancelled");
                    ch.close();
                    return;
                }
                armHardLimit(x, ch);
                if (proxy == null) {
                    connected(x, ssl, contexts);
                    return;
                }
                // Tünel kurulana kadar yazılmaz: yazma sınırları ve süreler hedefe giden yolda ölçülür.
                proxy.connectFuture().addListener(pf -> {
                    if (!pf.isSuccess()) {
                        end(x, End.FAILED, "Upstream proxy connect failed: " + message(pf.cause()));
                        return;
                    }
                    connected(x, ssl, contexts);
                });
            });
        }

        /** The target is reachable (directly or through the proxy tunnel): TLS if asked, then the writes. */
        private void connected(Exchange x, SslHandler sh, TlsContexts contexts) {
            x.connectNanos = x.now();
            if (sh == null) {
                startWrites(x);
                return;
            }
            sh.handshakeFuture().addListener(hf -> {
                if (!hf.isSuccess()) {
                    // Hangi TLS profilinin uygulandığı ve olası neden söylenir.
                    end(x, End.FAILED, "TLS handshake failed: " + contexts.failure(target.host(), hf.cause()).getMessage());
                    return;
                }
                x.tlsNanos = x.now();
                String proto = sh.applicationProtocol();
                alpn = proto;
                if (proto != null && !ApplicationProtocolNames.HTTP_1_1.equals(proto)) {
                    end(x, End.FAILED, "The server negotiated " + proto + " over ALPN instead of http/1.1");
                    return;
                }
                startWrites(x);
            });
        }

        private void armHardLimit(Exchange x, Channel ch) {
            x.hardTask = ch.eventLoop().schedule(() -> end(x, End.FAILED,
                    "Stopped after " + (MAX_EXCHANGE_MS / 1000) + " s"), MAX_EXCHANGE_MS, TimeUnit.MILLISECONDS);
        }

        private void startWrites(Exchange x) {
            synchronized (between) {
                x.early = between.toByteArray();
                between.reset();
            }
            writeNext(x, 0);
        }

        private void writeNext(Exchange x, int i) {
            Channel ch = channel;
            if (x.ended.get() || ch == null) {
                return;
            }
            byte[] piece = x.pieces.get(i);
            ch.writeAndFlush(Unpooled.wrappedBuffer(piece)).addListener(w -> {
                if (!w.isSuccess()) {
                    end(x, End.FAILED, "Write failed: " + message(w.cause()));
                    return;
                }
                x.writeSizes.add(piece.length);
                if (i + 1 < x.pieces.size()) {
                    long d = x.options.chunkDelayMillis();
                    if (d > 0) {
                        ch.eventLoop().schedule(() -> writeNext(x, i + 1), d, TimeUnit.MILLISECONDS);
                    } else {
                        ch.eventLoop().execute(() -> writeNext(x, i + 1)); // özyineleme yok
                    }
                    return;
                }
                x.writesDone = true;
                x.writtenNanos = x.now();
                if (x.firstByteNanos < 0 || interimOnly(x.response.toByteArray())) {
                    x.responseTask = ch.eventLoop().schedule(() -> end(x, End.TIMEOUT, null),
                            x.options.responseTimeoutMillis(), TimeUnit.MILLISECONDS);
                } else {
                    armIdle(x, ch);
                }
            });
        }

        private void armIdle(Exchange x, Channel ch) {
            ScheduledFuture<?> prev = x.idleTask;
            if (prev != null) {
                prev.cancel(false);
            }
            x.idleTask = ch.eventLoop().schedule(() -> end(x, End.IDLE, null), x.options.idleTimeoutMillis(),
                    TimeUnit.MILLISECONDS);
        }

        private void onBytes(ByteBuf buf, Channel ch) {
            int n = buf.readableBytes();
            Exchange x = current;
            if (x == null || x.ended.get()) {
                synchronized (between) {
                    int keep = Math.min(n, MAX_BETWEEN - between.size());
                    if (keep > 0) {
                        byte[] tmp = new byte[keep];
                        buf.getBytes(buf.readerIndex(), tmp);
                        between.writeBytes(tmp);
                    }
                }
                return;
            }
            if (x.firstByteNanos < 0) {
                x.firstByteNanos = x.now();
            }
            ScheduledFuture<?> rt = x.responseTask;
            if (rt != null) {
                rt.cancel(false);
            }
            x.lastByteNanos = x.now();
            int room = x.options.maxResponseBytes() - x.response.size();
            int take = Math.min(n, room);
            byte[] tmp = new byte[take];
            buf.getBytes(buf.readerIndex(), tmp);
            x.response.writeBytes(tmp);
            if (n >= room) {
                end(x, End.CAP, null);
                return;
            }
            if (x.writesDone) {
                armIdle(x, ch);
            }
        }

        private void onClosed() {
            closed.complete(null);
        }

        private void cancel(Exchange x) {
            Channel ch = channel;
            if (ch == null) {
                closing = true;
                end(x, End.CANCELLED, "Cancelled");
            } else {
                ch.eventLoop().execute(() -> end(x, End.CANCELLED, "Cancelled"));
            }
        }

        private void end(Exchange x, End why, String error) {
            if (!x.ended.compareAndSet(false, true)) {
                return;
            }
            for (ScheduledFuture<?> t : new ScheduledFuture<?>[] {x.idleTask, x.responseTask, x.hardTask}) {
                if (t != null) {
                    t.cancel(false);
                }
            }
            // Boşta kalma ve yanıt zaman aşımında bağlantı açık kalabilir; diğer her sonda kapatılır
            // (sınıra ulaşılınca kalan baytlar bir sonraki yanıtı bozardı).
            boolean keep = x.options.keepOpen() && !closing && (why == End.IDLE || why == End.TIMEOUT);
            Channel ch = channel;
            if (!keep && ch != null) {
                closing = true;
                ch.close();
            }
            if (current == x) {
                current = null;
            }
            busy.set(false);
            x.result.complete(result(x, why, error, keep && ch != null && ch.isActive()));
        }

        private Result result(Exchange x, End why, String error, boolean open) {
            return new Result(x.number, x.number > 1, x.request, List.copyOf(x.writeSizes), x.response.toByteArray(), x.early,
                    why, error, new Timings(x.connectNanos, x.tlsNanos, x.writtenNanos, x.firstByteNanos, x.lastByteNanos),
                    alpn, open);
        }

        /** Copies every inbound byte as it is and releases the buffer; no decoding of any kind. */
        private final class Reader extends ChannelInboundHandlerAdapter {
            @Override
            public void channelRead(ChannelHandlerContext ctx, Object msg) {
                try {
                    if (msg instanceof ByteBuf buf) {
                        onBytes(buf, ctx.channel());
                    }
                } finally {
                    ReferenceCountUtil.release(msg);
                }
            }

            /**
             * The exchange ends as {@link End#CLOSED} here rather than in a close listener: SslHandler closes the
             * channel before it passes on a fatal alert, and the alert (below) must win.
             */
            @Override
            public void channelInactive(ChannelHandlerContext ctx) {
                Exchange x = current;
                if (x != null) {
                    end(x, End.CLOSED, null);
                }
                ctx.fireChannelInactive();
            }

            @Override
            public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                Exchange x = current;
                if (x != null) {
                    // TLS 1.3 sunucusu istemci sertifikasını el sıkışmadan sonra reddeder: hangi profilin uygulandığı söylenir.
                    TlsContexts c = contexts;
                    end(x, End.FAILED, c != null && TlsContexts.isTlsFailure(cause)
                            ? "TLS error: " + c.failure(target.host(), cause).getMessage() : "Connection error: " + message(cause));
                }
                ctx.close();
            }
        }
    }

    /** Whether {@code response} is nothing but complete interim (1xx) heads, so the final response is still to come. */
    private static boolean interimOnly(byte[] response) {
        if (response.length == 0 || response.length > MAX_INTERIM) {
            return false;
        }
        String s = new String(response, StandardCharsets.ISO_8859_1);
        int at = 0;
        while (at < s.length()) {
            // 101 switches the protocol: what follows is no HTTP response, so nothing more is certain to come
            if (!s.startsWith("HTTP/1.", at) || !s.startsWith(" 1", at + 8) || s.startsWith("101", at + 9)) {
                return false;
            }
            int end = s.indexOf("\r\n\r\n", at);
            if (end < 0) {
                return false;
            }
            at = end + 4;
        }
        return true;
    }

    static String message(Throwable t) {
        Throwable c = t;
        while (c != null && c.getCause() != null && c.getMessage() == null) {
            c = c.getCause();
        }
        return c == null ? "unknown error" : (c.getMessage() == null ? c.getClass().getSimpleName() : c.getMessage());
    }
}
