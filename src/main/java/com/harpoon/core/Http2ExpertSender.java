package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http2.DefaultHttp2DataFrame;
import io.netty.handler.codec.http2.DefaultHttp2Headers;
import io.netty.handler.codec.http2.DefaultHttp2HeadersFrame;
import io.netty.handler.codec.http2.DefaultHttp2WindowUpdateFrame;
import io.netty.handler.codec.http2.Http2ChannelDuplexHandler;
import io.netty.handler.codec.http2.Http2DataFrame;
import io.netty.handler.codec.http2.Http2Error;
import io.netty.handler.codec.http2.Http2Flags;
import io.netty.handler.codec.http2.Http2FrameCodec;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2FrameLogger;
import io.netty.handler.codec.http2.Http2FrameStream;
import io.netty.handler.codec.http2.Http2GoAwayFrame;
import io.netty.handler.codec.http2.Http2Headers;
import io.netty.handler.codec.http2.Http2HeadersFrame;
import io.netty.handler.codec.http2.Http2ResetFrame;
import io.netty.handler.codec.http2.Http2Settings;
import io.netty.handler.codec.http2.Http2SettingsFrame;
import io.netty.handler.logging.LogLevel;
import io.netty.handler.proxy.ProxyConnectException;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslHandler;
import io.netty.util.ReferenceCountUtil;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * HTTP/2 "expert" sender for Requester: the request is sent as HTTP/2 frames ({@link Http2FrameCodec}, no conversion to
 * HTTP/1 objects), so pseudo-headers and header order are what the user typed, and every frame in both directions is
 * logged ({@link Frame}). Each send uses its own dedicated connection that is closed afterwards; nothing here touches
 * {@link Upstream}'s pooled HTTP/2 connections. When an upstream proxy is configured the dedicated connection is
 * tunnelled through it (the target name goes to the proxy unresolved; TLS and ALPN are still end to end with the
 * target), exactly like normal sends. Cancelling the returned future closes the connection.
 *
 * <p>Only valid frame sequences are produced (one HEADERS, optional DATA, END_STREAM): no hand-made HPACK and no
 * malformed frames. "Validate headers" mirrors Netty's validation switch for both the outgoing header block and the
 * decoder (default on). TLS offers ALPN {@code h2} only; trust, protocol, SNI and client certificate come from the
 * matching TLS profile ({@link TlsContexts}; without one the target certificate is not verified, like every Harpoon
 * client); cleartext {@code h2c} with prior knowledge is an explicit option. The scope guard is checked before
 * connecting (source {@link ScopeGuard.Source#REQUESTER}).
 */
public final class Http2ExpertSender {

    public static final long DEFAULT_TIMEOUT_MS = 20_000;
    static final int MAX_BODY = 16 * 1024 * 1024;

    public enum Direction { OUT, IN }

    public record Header(String name, String value) {
    }

    /** One logged frame. {@code length} is the payload length, or -1 where the codec does not expose it (HPACK blocks). */
    public record Frame(long atMillis, Direction direction, String type, int streamId, String flags, int length, String detail) {
    }

    /**
     * @param headers         ordered header block; pseudo-headers ({@code :method :scheme :authority :path}) included
     * @param priorKnowledge  cleartext h2c without TLS (only used when {@code tls} is false)
     */
    public record Request(String host, int port, boolean tls, boolean priorKnowledge, List<Header> headers, byte[] body,
                          boolean validateHeaders) {
        public Request {
            headers = headers == null ? List.of() : List.copyOf(headers);
            body = body == null ? new byte[0] : body.clone();
        }
    }

    public record GoAway(int lastStreamId, long errorCode, String errorName, String debug) {
    }

    /**
     * The outcome; always completed normally so the frame log is available even when the server reset the stream,
     * sent GOAWAY or the connection failed ({@link #error()} then says what happened).
     */
    public record Result(int status, List<Header> headers, byte[] body, List<Header> trailers, List<Frame> frames,
                         Map<String, Long> localSettings, Map<String, Long> remoteSettings, Long resetCode,
                         String resetName, GoAway goAway, String error, long durationMillis, boolean truncated,
                         String viaProxy) {
        /** A result that was not truncated and went out directly. */
        public Result(int status, List<Header> headers, byte[] body, List<Header> trailers, List<Frame> frames,
                      Map<String, Long> localSettings, Map<String, Long> remoteSettings, Long resetCode,
                      String resetName, GoAway goAway, String error, long durationMillis) {
            this(status, headers, body, trailers, frames, localSettings, remoteSettings, resetCode, resetName, goAway,
                    error, durationMillis, false, null);
        }

        /**
         * {@code truncated}: the response body was longer than the limit and {@link #body()} holds only the first
         * part. {@code viaProxy}: {@code host:port} of the upstream proxy the connection went through, or
         * {@code null} for a direct connection (never contains credentials).
         */
        public boolean ok() {
            return error == null;
        }
    }

    private final EventLoopGroup group;
    private final ScopeGuard guard;
    /** Source of the upstream proxy setting and TLS profiles, read on every send ({@code null}: always direct). */
    private final Upstream upstream;
    /** The default TLS context when there is no {@link #upstream}. */
    private final TlsContexts direct;
    /** Response body limit; {@link #MAX_BODY} outside tests. */
    private final int maxBody;
    /** DNS overrides only: this sender controls its own frames and timing, so shaping is not applied. */
    private volatile NetworkControls network = new NetworkControls(null);
    public void setNetwork(NetworkControls controls) { network = java.util.Objects.requireNonNull(controls); }

    /** @param guard the project's scope guard ({@code null}: unchecked, tests) */
    public Http2ExpertSender(EventLoopGroup group, ScopeGuard guard) {
        this(group, guard, null);
    }

    /** @param upstream its upstream proxy setting is honoured, read again for every send ({@code null}: direct) */
    public Http2ExpertSender(EventLoopGroup group, ScopeGuard guard, Upstream upstream) {
        this(group, guard, upstream, MAX_BODY);
    }

    /** Tests lower {@code maxBody} to see truncation without a 16 MiB transfer. */
    Http2ExpertSender(EventLoopGroup group, ScopeGuard guard, Upstream upstream, int maxBody) {
        this.group = group;
        this.guard = guard;
        this.upstream = upstream;
        this.maxBody = Math.max(0, maxBody);
        try {
            this.direct = upstream == null ? new TlsContexts() : null;
        } catch (Exception e) {
            throw new IllegalStateException("TLS setup failed: " + e.getMessage(), e);
        }
    }

    /** The SETTINGS this sender announces (shown as the "SETTINGS preview"). */
    public static Map<String, Long> localSettingsPreview() {
        return settingsMap(localSettings());
    }

    private static Http2Settings localSettings() {
        return Http2Settings.defaultSettings().pushEnabled(false).maxHeaderListSize(65_536);
    }

    /**
     * {@code host:port} of the upstream proxy the next send would go through, or {@code null} when sends are direct.
     * For display; never contains the proxy credentials.
     */
    public String proxyLabel() {
        UpstreamProxyConfig c = upstream == null ? null : upstream.proxyConfig();
        return c == null || !c.isEnabled() ? null : c.host() + ":" + c.port();
    }

    private static String label(ProxyHandler proxy) {
        return proxy.proxyAddress() instanceof java.net.InetSocketAddress a
                ? a.getHostString() + ":" + a.getPort() : "upstream proxy";
    }

    /**
     * Sends one request on a new connection. Never throws: problems are in {@link Result#error()}. Cancelling the
     * returned future closes the connection (also while it is still being opened).
     */
    public CompletableFuture<Result> send(Request req, long timeoutMillis) {
        long t0 = System.currentTimeMillis();
        Recorder rec = new Recorder();
        State st = new State(rec, t0, maxBody);
        if (req.host() == null || req.host().isBlank() || req.port() < 1 || req.port() > 65535) {
            return CompletableFuture.completedFuture(st.failed("Enter a host and a port between 1 and 65535."));
        }
        if (guard != null) {
            ScopeGuard.Decision d = ScopeGuard.withSource(ScopeGuard.Source.REQUESTER, () -> guard.checkCurrent(req.host(), req.port()));
            if (!d.allowed()) {
                return CompletableFuture.completedFuture(st.failed(d.message()));
            }
        }
        Http2Headers headers;
        try {
            headers = new DefaultHttp2Headers(req.validateHeaders());
            for (Header h : req.headers()) {
                headers.add(h.name(), h.value());
            }
        } catch (Exception e) { // Netty doğrulaması kontrollü Http2Exception'ı gizlice fırlatır
            return CompletableFuture.completedFuture(st.failed("Header validation failed: " + e.getMessage()
                    + " (turn off \"Validate headers\" to send it as typed)"));
        }
        st.requestHeaders = headers;
        st.body = req.body();
        st.validate = req.validateHeaders();

        if (!req.tls() && !req.priorKnowledge()) {
            return CompletableFuture.completedFuture(st.failed(
                    "Cleartext HTTP/2 needs prior knowledge: tick \"h2c (prior knowledge)\" or use HTTPS."));
        }
        // TLS profilleri her gönderimde okunur. ALPN'de yalnızca h2 sunulur: sunucu h2 seçmezse gönderim yapılmaz
        // (aşağıda kontrol edilir); profil kullanılamıyorsa ya da h2 sunmuyorsa hiç bağlanılmaz.
        TlsContexts contexts = upstream == null ? direct : upstream.tlsContexts();
        SslHandler ssl;
        try {
            ssl = req.tls() ? contexts.handlerOffering(ByteBufAllocator.DEFAULT, req.host(), req.port(),
                    ApplicationProtocolNames.HTTP_2) : null;
        } catch (IllegalArgumentException e) {
            return CompletableFuture.completedFuture(st.failed(e.getMessage()));
        }
        // Üst proxy ayarı her gönderimde yeniden okunur (çalışırken değişebilir); adresi önceden çözülmüştür.
        ProxyHandler proxy = upstream == null ? null : upstream.newProxyHandler();
        if (proxy != null) {
            st.viaProxy = label(proxy);
        }
        Bootstrap b = new Bootstrap()
                .group(group)
                .channel(NioSocketChannel.class)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 10_000)
                .handler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        if (proxy != null) {
                            // İlk sırada: connect() üst proxy'ye gider, tünel kurulana kadar TLS/HTTP/2 yazıları
                            // bekletilir; TLS + ALPN h2 tünelin içinden hedefle uçtan uca yapılır.
                            ch.pipeline().addLast("upstream-proxy", proxy);
                            // Proxy reddi sonuçta zaten bildirilir; istisna pipeline sonuna düşüp günlüğe yazılmasın.
                            ch.pipeline().addLast("upstream-proxy-errors", new io.netty.channel.ChannelInboundHandlerAdapter() {
                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    if (cause instanceof ProxyConnectException) {
                                        st.fail(describe("Upstream proxy connect failed: ", cause));
                                    } else {
                                        ctx.fireExceptionCaught(cause);
                                    }
                                }
                            });
                            proxy.connectFuture().addListener(pf -> {
                                if (!pf.isSuccess()) {
                                    st.fail(describe("Upstream proxy connect failed: ", pf.cause()));
                                }
                            });
                        }
                        if (ssl != null) {
                            ch.pipeline().addLast("ssl", ssl);
                        } else {
                            addHttp2(ch.pipeline(), st);
                        }
                    }
                });
        // Proxy varken hedef adı çözülmeden proxy'ye gider (yerel DNS sızıntısı ve hosts.txt eşlemesi yok).
        ChannelFuture connect = network.connect(b, req.host(), req.port(), proxy != null);
        // Kanal, bağlantı tamamlanmadan da bilinir: erken gelen bir iptal bağlantı denemesini de kapatır.
        st.channel = connect.channel();
        if (st.result.isDone()) {
            st.release();
        }
        connect.addListener((ChannelFuture f) -> {
            if (!f.isSuccess()) {
                st.fail((proxy != null ? "Connect to the upstream proxy failed: " : "Connect failed: ") + message(f.cause()));
                return;
            }
            Channel ch = f.channel();
            if (st.result.isDone()) { // iptal edildi ya da proxy reddetti
                st.release();
                return;
            }
            st.timeout = ch.eventLoop().schedule(() -> st.fail("Timed out after " + timeoutMillis + " ms"),
                    Math.max(1, timeoutMillis), TimeUnit.MILLISECONDS);
            if (st.result.isDone()) {
                st.release();
                return;
            }
            ch.closeFuture().addListener(x -> st.fail("Connection closed before the response was complete"));
            if (ssl != null) {
                SslHandler sh = ssl;
                sh.handshakeFuture().addListener(hf -> {
                    if (!hf.isSuccess()) {
                        // Üst proxy hatası olduğu gibi; değilse hangi TLS profilinin uygulandığı ve olası neden.
                        st.fail(proxyFailure(hf.cause()) != null ? describe("", hf.cause())
                                : "TLS handshake failed: " + contexts.failure(req.host(), hf.cause()).getMessage());
                        return;
                    }
                    if (st.result.isDone()) {
                        return;
                    }
                    String proto = sh.applicationProtocol();
                    if (!ApplicationProtocolNames.HTTP_2.equals(proto)) {
                        st.fail("The server did not negotiate h2 over ALPN (got " + (proto == null ? "none" : proto) + ")");
                        return;
                    }
                    addHttp2(ch.pipeline(), st);
                });
            }
        });
        return st.result;
    }

    private static void addHttp2(ChannelPipeline p, State st) {
        p.addLast("h2", Http2FrameCodecBuilder.forClient()
                .frameLogger(st.recorder)
                .validateHeaders(st.validate)
                .initialSettings(localSettings())
                .gracefulShutdownTimeoutMillis(0)
                .build());
        p.addLast("expert", new ExpertHandler(st));
    }

    // ---- per-send state ----

    private static final class State {
        final Recorder recorder;
        final long startMillis;
        final CompletableFuture<Result> result = new CompletableFuture<>();
        final int maxBody;
        volatile Channel channel;
        volatile ScheduledFuture<?> timeout;
        /** {@code host:port} of the upstream proxy in use; set before connecting. */
        volatile String viaProxy;
        Http2Headers requestHeaders;
        byte[] body;
        boolean validate;
        // olay döngüsünde yazılır
        Http2FrameStream stream;
        int status;
        boolean headersSeen;
        List<Header> responseHeaders = List.of();
        List<Header> trailers = List.of();
        final ByteArrayOutputStream responseBody = new ByteArrayOutputStream();
        boolean truncated;
        Map<String, Long> remoteSettings = Map.of();
        Long resetCode;
        GoAway goAway;

        State(Recorder recorder, long startMillis, int maxBody) {
            this.recorder = recorder;
            this.startMillis = startMillis;
            this.maxBody = maxBody;
            // Sonuç nasıl biterse bitsin (yanıt, hata, zaman aşımı ya da çağıranın cancel()'ı) bağlantı kapanır
            // ve zaman aşımı görevi iptal edilir.
            result.whenComplete((r, e) -> release());
        }

        /** Idempotent and safe from any thread: closes the dedicated connection and drops the timeout task. */
        void release() {
            ScheduledFuture<?> t = timeout;
            if (t != null) {
                t.cancel(false);
            }
            Channel ch = channel;
            if (ch != null && ch.isOpen()) {
                ch.close();
            }
        }

        Result build(String error) {
            return new Result(status, responseHeaders, responseBody.toByteArray(), trailers, recorder.snapshot(),
                    localSettingsPreview(), remoteSettings, resetCode,
                    resetCode == null ? null : errorName(resetCode), goAway,
                    error, System.currentTimeMillis() - startMillis, truncated, viaProxy);
        }

        Result failed(String error) {
            return build(error);
        }

        void finish() {
            if (!result.isDone()) {
                result.complete(build(null));
            }
        }

        void fail(String error) {
            if (!result.isDone()) {
                result.complete(build(error));
            }
        }
    }

    /** Sends the request once the codec is in place and collects the response frames. */
    private static final class ExpertHandler extends Http2ChannelDuplexHandler {
        private final State st;
        private boolean sent;

        ExpertHandler(State st) {
            this.st = st;
        }

        @Override
        protected void handlerAdded0(ChannelHandlerContext ctx) {
            if (ctx.channel().isActive()) {
                sendRequest(ctx);
            }
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) throws Exception {
            super.channelActive(ctx);
            sendRequest(ctx);
        }

        private void sendRequest(ChannelHandlerContext ctx) {
            if (sent || st.result.isDone()) {
                return;
            }
            sent = true;
            st.stream = newStream();
            boolean hasBody = st.body.length > 0;
            ctx.write(new DefaultHttp2HeadersFrame(st.requestHeaders, !hasBody).stream(st.stream))
                    .addListener(w -> {
                        if (!w.isSuccess()) {
                            st.fail(describe("Sending HEADERS failed: ", w.cause()));
                        }
                    });
            if (hasBody) {
                ctx.write(new DefaultHttp2DataFrame(Unpooled.wrappedBuffer(st.body), true).stream(st.stream));
            }
            ctx.flush();
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            try {
                if (msg instanceof Http2HeadersFrame hf) {
                    onHeaders(hf);
                } else if (msg instanceof Http2DataFrame df) {
                    ByteBuf content = df.content();
                    // Sınıra kadar olan kısım tutulur; fazlası atılır ama akış sonuna kadar okunur (frame günlüğü tam kalsın).
                    int room = st.maxBody - st.responseBody.size();
                    int keep = Math.min(Math.max(0, room), content.readableBytes());
                    if (keep < content.readableBytes()) {
                        st.truncated = true;
                    }
                    if (keep > 0) {
                        byte[] chunk = new byte[keep];
                        content.getBytes(content.readerIndex(), chunk);
                        st.responseBody.writeBytes(chunk);
                    }
                    if (df.isEndStream()) {
                        st.finish();
                    } else if (df.initialFlowControlledBytes() > 0) {
                        // Http2FrameCodec akış kontrolünü uygulamaya bırakır: tüketilen baytları geri ver.
                        ctx.writeAndFlush(new DefaultHttp2WindowUpdateFrame(df.initialFlowControlledBytes()).stream(df.stream()));
                    }
                } else if (msg instanceof Http2ResetFrame rf) {
                    st.resetCode = rf.errorCode();
                    st.fail("Stream reset by the server: RST_STREAM " + errorName(rf.errorCode()) + " (" + rf.errorCode() + ")");
                } else if (msg instanceof Http2GoAwayFrame gf) {
                    String debug = gf.content().toString(StandardCharsets.UTF_8);
                    st.goAway = new GoAway(gf.lastStreamId(), gf.errorCode(), errorName(gf.errorCode()), clip(debug));
                    int ours = st.stream == null ? -1 : st.stream.id();
                    if (ours < 0 || ours > gf.lastStreamId()) {
                        st.fail("Connection closed by GOAWAY " + errorName(gf.errorCode()) + " (" + gf.errorCode()
                                + "), last stream " + gf.lastStreamId() + (debug.isEmpty() ? "" : ": " + clip(debug)));
                    }
                } else if (msg instanceof Http2SettingsFrame sf) {
                    // A SETTINGS frame changes only the values it names; the others stay in force.
                    Map<String, Long> all = new LinkedHashMap<>(st.remoteSettings);
                    all.putAll(settingsMap(sf.settings()));
                    st.remoteSettings = all;
                }
            } finally {
                ReferenceCountUtil.release(msg);
            }
        }

        private void onHeaders(Http2HeadersFrame hf) {
            Http2Headers h = hf.headers();
            if (!st.headersSeen) {
                int status = parseStatus(h);
                if (status >= 100 && status < 200) {
                    return; // 1xx bilgilendirme yanıtı: son yanıtı bekle
                }
                st.status = status;
                st.responseHeaders = list(h);
                st.headersSeen = true;
            } else {
                st.trailers = list(h);
            }
            if (hf.isEndStream()) {
                st.finish();
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            st.fail("HTTP/2 error: " + message(cause));
        }
    }

    // ---- frame log ----

    /** Records every frame the codec reads or writes; never logs to a file and never prints header values. */
    static final class Recorder extends Http2FrameLogger {
        private final List<Frame> frames = Collections.synchronizedList(new ArrayList<>());

        Recorder() {
            super(LogLevel.TRACE, Http2ExpertSender.class);
        }

        List<Frame> snapshot() {
            synchronized (frames) {
                return List.copyOf(frames);
            }
        }

        private void add(Http2FrameLogger.Direction d, String type, int streamId, String flags, int length, String detail) {
            frames.add(new Frame(System.currentTimeMillis(), d == Http2FrameLogger.Direction.OUTBOUND
                    ? Http2ExpertSender.Direction.OUT : Http2ExpertSender.Direction.IN,
                    type, streamId, flags, length, detail));
        }

        @Override
        public void logData(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, ByteBuf data, int padding,
                            boolean endStream) {
            add(d, "DATA", streamId, flags(endStream ? "END_STREAM" : null, padding > 0 ? "PADDED" : null),
                    data.readableBytes() + padding, "");
        }

        @Override
        public void logHeaders(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, Http2Headers headers,
                               int padding, boolean endStream) {
            add(d, "HEADERS", streamId, flags(endStream ? "END_STREAM" : null, "END_HEADERS", padding > 0 ? "PADDED" : null),
                    -1, names(headers));
        }

        @Override
        public void logHeaders(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, Http2Headers headers,
                               int streamDependency, short weight, boolean exclusive, int padding, boolean endStream) {
            add(d, "HEADERS", streamId, flags(endStream ? "END_STREAM" : null, "END_HEADERS", "PRIORITY",
                    padding > 0 ? "PADDED" : null), -1, names(headers));
        }

        @Override
        public void logPriority(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, int streamDependency,
                                short weight, boolean exclusive) {
            add(d, "PRIORITY", streamId, "", 5, "depends on " + streamDependency + ", weight " + weight);
        }

        @Override
        public void logRstStream(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, long errorCode) {
            add(d, "RST_STREAM", streamId, "", 4, errorName(errorCode) + " (" + errorCode + ")");
        }

        @Override
        public void logSettingsAck(Http2FrameLogger.Direction d, ChannelHandlerContext ctx) {
            add(d, "SETTINGS", 0, "ACK", 0, "");
        }

        @Override
        public void logSettings(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, Http2Settings settings) {
            add(d, "SETTINGS", 0, "", settings.size() * 6, settingsMap(settings).toString());
        }

        @Override
        public void logPing(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, long data) {
            add(d, "PING", 0, "", 8, "");
        }

        @Override
        public void logPingAck(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, long data) {
            add(d, "PING", 0, "ACK", 8, "");
        }

        @Override
        public void logPushPromise(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, int promisedStreamId,
                                   Http2Headers headers, int padding) {
            add(d, "PUSH_PROMISE", streamId, "", -1, "promised stream " + promisedStreamId);
        }

        @Override
        public void logGoAway(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int lastStreamId, long errorCode,
                              ByteBuf debugData) {
            add(d, "GOAWAY", 0, "", 8 + debugData.readableBytes(),
                    errorName(errorCode) + " (" + errorCode + "), last stream " + lastStreamId);
        }

        @Override
        public void logWindowsUpdate(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, int streamId, int windowSizeIncrement) {
            add(d, "WINDOW_UPDATE", streamId, "", 4, "+" + windowSizeIncrement);
        }

        @Override
        public void logUnknownFrame(Http2FrameLogger.Direction d, ChannelHandlerContext ctx, byte frameType, int streamId,
                                    Http2Flags flags, ByteBuf data) {
            add(d, "UNKNOWN(0x" + Integer.toHexString(frameType & 0xff) + ")", streamId, "0x" + Integer.toHexString(flags.value()),
                    data.readableBytes(), "");
        }
    }

    // ---- helpers ----

    private static String flags(String... f) {
        List<String> out = new ArrayList<>();
        for (String s : f) {
            if (s != null) {
                out.add(s);
            }
        }
        return String.join(" ", out);
    }

    /** Header names only; values stay out of the log (they may be credentials). */
    private static String names(Http2Headers h) {
        List<String> n = new ArrayList<>();
        h.forEach(e -> n.add(e.getKey().toString()));
        return h.size() + " header(s): " + String.join(", ", n);
    }

    private static List<Header> list(Http2Headers h) {
        List<Header> out = new ArrayList<>();
        h.forEach(e -> out.add(new Header(e.getKey().toString(), e.getValue().toString())));
        return List.copyOf(out);
    }

    private static int parseStatus(Http2Headers h) {
        CharSequence s = h.status();
        try {
            return s == null ? 0 : Integer.parseInt(s.toString().trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    static Map<String, Long> settingsMap(Http2Settings s) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (char id = 1; id <= 9; id++) {
            Long v = s.get(id);
            if (v != null) {
                out.put(settingName(id), v);
            }
        }
        return out;
    }

    private static String settingName(char id) {
        return switch (id) {
            case 1 -> "HEADER_TABLE_SIZE";
            case 2 -> "ENABLE_PUSH";
            case 3 -> "MAX_CONCURRENT_STREAMS";
            case 4 -> "INITIAL_WINDOW_SIZE";
            case 5 -> "MAX_FRAME_SIZE";
            case 6 -> "MAX_HEADER_LIST_SIZE";
            case 8 -> "ENABLE_CONNECT_PROTOCOL";
            default -> "0x" + Integer.toHexString(id);
        };
    }

    static String errorName(long code) {
        Http2Error e = Http2Error.valueOf(code);
        return e == null ? "UNKNOWN" : e.name();
    }

    private static String message(Throwable t) {
        Throwable c = t;
        while (c != null && c.getCause() != null && c.getMessage() == null) {
            c = c.getCause();
        }
        return c == null ? "unknown error" : (c.getMessage() == null ? c.getClass().getSimpleName() : c.getMessage());
    }

    /** {@code prefix + message}, unless the cause is the upstream proxy refusing or failing: then that is what is said. */
    private static String describe(String prefix, Throwable t) {
        Throwable proxy = proxyFailure(t);
        return proxy != null ? "Upstream proxy connect failed: " + message(proxy) : prefix + message(t);
    }

    private static Throwable proxyFailure(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause() == c ? null : c.getCause()) {
            if (c instanceof ProxyConnectException) {
                return c;
            }
        }
        return null;
    }

    private static String clip(String s) {
        return s.length() <= 200 ? s : s.substring(0, 200) + "…";
    }

    /**
     * Splits an HTTP/1-style request text into an HTTP/2 header list: pseudo-headers from the request line and Host
     * (lower-cased names; connection-specific headers that HTTP/2 forbids are left out). Used to prefill the editor.
     */
    public static List<Header> fromHttp1(String requestText, boolean tls) {
        List<Header> out = new ArrayList<>();
        String text = requestText == null ? "" : requestText.replace("\r\n", "\n");
        int sep = text.indexOf("\n\n");
        String head = sep < 0 ? text : text.substring(0, sep);
        String[] lines = head.split("\n");
        String[] first = lines.length > 0 ? lines[0].split(" ", 3) : new String[0];
        String authority = "";
        List<Header> regular = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c <= 0) {
                continue;
            }
            String name = lines[i].substring(0, c).strip().toLowerCase(java.util.Locale.ROOT);
            String value = lines[i].substring(c + 1).strip();
            switch (name) {
                case "host" -> authority = value;
                case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "content-length" -> {
                    // HTTP/2'de bağlantıya özgü başlıklar yoktur; içerik uzunluğu DATA frame'lerinden gelir.
                }
                default -> regular.add(new Header(name, value));
            }
        }
        out.add(new Header(":method", first.length > 0 ? first[0] : "GET"));
        out.add(new Header(":scheme", tls ? "https" : "http"));
        out.add(new Header(":authority", authority));
        out.add(new Header(":path", first.length > 1 ? first[1] : "/"));
        out.addAll(regular);
        return out;
    }

    /** The body of an HTTP/1-style request text (everything after the blank line, line breaks unchanged). */
    public static String bodyOf(String requestText) {
        String text = requestText == null ? "" : requestText;
        int lf = text.indexOf("\n\n");
        int crlf = text.indexOf("\n\r\n");
        if (crlf >= 0 && (lf < 0 || crlf < lf)) {
            return text.substring(crlf + 3);
        }
        return lf < 0 ? "" : text.substring(lf + 2);
    }
}
