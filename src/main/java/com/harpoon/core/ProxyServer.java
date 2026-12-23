package com.harpoon.core;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.EmptyHttpHeaders;
import io.netty.handler.codec.http.FullHttpMessage;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.function.Consumer;

/**
 * Yerel HTTP/HTTPS ara sunucusu. Düz HTTP isteklerini doğrudan, HTTPS'i CONNECT ile açılan
 * tünelde yerel CA'nın ürettiği sertifikayla çözerek işler.
 */
public final class ProxyServer implements AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ProxyServer.class);

    private final EventLoopGroup group;
    private final CertAuthority ca;
    private final SessionAwareSender sender;
    private final InterceptManager intercept;
    private final WebSocketInterceptManager wsIntercept;
    private final WebSocketSessionRules wsSessionRules;
    private final RewriteRules rewriteRules;
    private final ExtensionManager extensions;
    /** Proxy trafiği ile manuel araçların paylaştığı boru hattı; proxy tüm aşamaları açık kullanır. */
    private final RequestPipeline pipeline;
    private static final byte[] STREAMING = new byte[0];
    private static final RequestPipeline.Options PROXY = RequestPipeline.Options.defaults(RequestPipeline.Source.PROXY);
    private final Consumer<WsFrame> onWsFrame;
    private final Consumer<Entry> onEntry;
    /** Gets every recorded exchange together with its pipeline flow id (0 when it has none); see {@link #setOnFlowEntry}. */
    private volatile java.util.function.ObjLongConsumer<Entry> onFlowEntry;
    private Channel serverChannel;
    private Channel socksChannel;
    /** Whether {@link PacEndpoint#PATH} is served on the proxy port (off by default). */
    private volatile boolean pac;
    /** Who may connect; {@code null} = anyone who can reach the socket (the loopback default). */
    private volatile ProxyClientFilter clientFilter;
    /** A ClientHandler that never sees a request: it only owns the shared tunnel-intercept steps for SOCKS5. */
    private final ClientHandler tunnels = new ClientHandler(null, 0, false);
    private BodyStore bodies;
    private LiveStreams liveStreams;
    public void setStreaming(BodyStore bodies, LiveStreams streams) { this.bodies = bodies; this.liveStreams = streams; }
    private volatile MapRules mapRules;
    /** Map Local / Map Remote / mock rules, consulted after intercept and before any connection is made. */
    public void setMapRules(MapRules rules) { this.mapRules = rules; }
    private boolean canStream(String host, boolean holdResponse) {
        // Whole-message rewrite/extension/session/intercept consumers retain the original 64 MiB path.
        // Settings are snapshotted for this message; enabling a consumer affects subsequent messages.
        return bodies != null && !sender.upstream().tlsContexts().requiresHttp2(host) && !holdResponse && !intercept.isEnabled()
                && rewriteRules.rules().stream().noneMatch(r -> r.isEnabled() && r.target() == RewriteRule.Target.RESPONSE)
                && extensions.loaded().stream().noneMatch(ExtensionManager.Loaded::enabled)
                && !sender.requiresResponse(host);
    }

    public ProxyServer(EventLoopGroup group, CertAuthority ca, SessionAwareSender sender, InterceptManager intercept,
                       WebSocketInterceptManager wsIntercept, WebSocketSessionRules wsSessionRules,
                       RewriteRules rewriteRules, ExtensionManager extensions, Consumer<WsFrame> onWsFrame,
                       Consumer<Entry> onEntry) {
        this(group, ca, sender, intercept, wsIntercept, wsSessionRules, rewriteRules, extensions, onWsFrame, onEntry, null);
    }

    /**
     * @param sharedPipeline the engine's pipeline, so the proxy and the manual tools run through the same object
     *                       (one destination override, one scope pre-check); {@code null} builds a private one
     */
    public ProxyServer(EventLoopGroup group, CertAuthority ca, SessionAwareSender sender, InterceptManager intercept,
                       WebSocketInterceptManager wsIntercept, WebSocketSessionRules wsSessionRules,
                       RewriteRules rewriteRules, ExtensionManager extensions, Consumer<WsFrame> onWsFrame,
                       Consumer<Entry> onEntry, RequestPipeline sharedPipeline) {
        this.group = group;
        this.ca = ca;
        this.sender = sender;
        this.intercept = intercept;
        this.wsIntercept = wsIntercept;
        this.wsSessionRules = wsSessionRules;
        this.rewriteRules = rewriteRules;
        this.extensions = extensions;
        this.pipeline = sharedPipeline != null ? sharedPipeline
                : new RequestPipeline(rewriteRules, extensions, sender, sender == null ? null : sender.upstream());
        this.onWsFrame = onWsFrame;
        this.onEntry = onEntry;
    }

    /**
     * Replaces {@code onEntry} with a sink that is also told the exchange's pipeline flow id, so whoever stores the
     * entry can tell the scope guard which History entry an audited flow became.
     */
    public void setOnFlowEntry(java.util.function.ObjLongConsumer<Entry> sink) {
        this.onFlowEntry = sink;
    }

    private void emit(Entry e, long flowId) {
        java.util.function.ObjLongConsumer<Entry> sink = onFlowEntry;
        if (sink != null) {
            sink.accept(e, flowId);
        } else {
            onEntry.accept(e);
        }
    }

    public void start(String bindAddress, int port) throws InterruptedException {
        serverChannel = new ServerBootstrap()
                .group(group)
                .channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        if (!admitted(ch)) {
                            return;
                        }
                        var p = ch.pipeline();
                        p.addLast("codec", new HttpServerCodec(RawHttp.decoderConfig(8192)));
                        p.addLast("agg", new RequestAggregator());
                        p.addLast("proxy", new ClientHandler(null, 0, false));
                    }
                })
                .bind(bindAddress, port)
                .sync()
                .channel();
    }

    /**
     * Serves a PAC script at {@link PacEndpoint#PATH} while {@code on}. The script names the address and port the
     * client itself connected to, so it is right for this computer and for a device on the network alike.
     */
    public void setPac(boolean on) {
        this.pac = on;
    }

    /** Limits who may connect; {@code null} lets anyone who can reach the socket in. Applies to new connections. */
    public void setClientFilter(ProxyClientFilter filter) {
        this.clientFilter = filter;
    }

    /** Closes a connection from a client the filter does not accept, before any handler sees its bytes. */
    private boolean admitted(SocketChannel ch) {
        ProxyClientFilter filter = clientFilter;
        if (filter == null) {
            return true;
        }
        java.net.InetSocketAddress remote = ch.remoteAddress();
        if (remote != null && filter.accepts(remote.getAddress())) {
            return true;
        }
        LOGGER.warn("Refused proxy connection from {}: not in the allowed client list", remote);
        ch.close();
        return false;
    }

    /**
     * Starts a SOCKS5 listener (CONNECT only, no UDP/BIND) on {@code bindAddress:port}; {@code username == null}
     * means no authentication. Accepted tunnels go through the same interception as HTTP CONNECT.
     */
    public synchronized int startSocks(String bindAddress, int port, String username, String password) throws InterruptedException {
        stopSocks();
        socksChannel = new ServerBootstrap()
                .group(group)
                .channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        if (!admitted(ch)) {
                            return;
                        }
                        Socks5Listener.install(ch.pipeline(), username, password, (pipe, host, targetPort) ->
                                pipe.addLast("sniff", new Socks5Listener.Sniff(
                                        tls -> tunnels.interceptTls(pipe, host, targetPort),
                                        plain -> tunnels.interceptPlain(pipe, host, targetPort))));
                    }
                })
                .bind(bindAddress, port)
                .sync()
                .channel();
        return ((java.net.InetSocketAddress) socksChannel.localAddress()).getPort();
    }

    public synchronized void stopSocks() {
        if (socksChannel != null) {
            closeAndRelease(socksChannel);
            socksChannel = null;
        }
    }

    /**
     * Stops accepting HTTP proxy connections and waits until the port is free; open connections and the SOCKS5
     * listener are left alone. {@link #start} can bind again afterwards.
     */
    public synchronized void stopListening() {
        if (serverChannel != null) {
            closeAndRelease(serverChannel);
            serverChannel = null;
        }
    }

    /** How long {@link #closeAndRelease} waits for the operating system to free a closed listener's port. */
    private static final long PORT_RELEASE_TIMEOUT_MS = 2_000;

    /**
     * Closes a listening channel and waits until its port can be bound again. With NIO the socket is only really
     * closed once its selection key is deregistered on the event loop's next select, shortly after the close
     * future completes; binding the same port in that gap fails with "Address already in use".
     */
    private static void closeAndRelease(Channel listener) {
        java.net.SocketAddress local = listener.localAddress();
        listener.close().syncUninterruptibly();
        if (!(local instanceof java.net.InetSocketAddress address)) {
            return;
        }
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(PORT_RELEASE_TIMEOUT_MS);
        while (true) {
            try (java.net.ServerSocket probe = new java.net.ServerSocket()) {
                probe.setReuseAddress(true);
                probe.bind(address, 1);
                return;
            } catch (java.io.IOException stillHeld) {
                if (System.nanoTime() >= deadline) {
                    return;     // leave it to the next bind to report the conflict
                }
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    @Override
    public void close() {
        stopSocks();
        if (serverChannel != null) {
            serverChannel.close();
        }
    }

    /** Aggregates a client request without Netty's "content-length: 0" on a GET (say) that never declared a body. */
    private static final class RequestAggregator extends HttpObjectAggregator {
        RequestAggregator() {
            super(Upstream.MAX_BODY);
        }

        @Override
        protected void finishAggregation(FullHttpMessage aggregated) throws Exception {
            boolean declared = HttpUtil.isContentLengthSet(aggregated);
            super.finishAggregation(aggregated);
            if (!declared && !aggregated.content().isReadable() && aggregated instanceof HttpRequest request
                    && !BODY_METHODS.contains(request.method())) {
                aggregated.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
            }
        }

        /** Methods whose empty body is still announced (RFC 9110, 8.6). */
        private static final java.util.Set<HttpMethod> BODY_METHODS =
                java.util.Set.of(HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH);
    }

    /**
     * host == null: istemciden gelen ilk (proxy biçimli) istekleri karşılar.
     * host != null: CONNECT tüneli içindeki çözülmüş istekleri karşılar.
     */
    private final class ClientHandler extends SimpleChannelInboundHandler<FullHttpRequest> {
        private final String host;
        private final int port;
        private final boolean tls;

        ClientHandler(String host, int port, boolean tls) {
            this.host = host;
            this.port = port;
            this.tls = tls;
        }

        /**
         * HTTP/1.1 answers go out in request order: a request that arrives (pipelined) before the answer to the previous
         * one is complete waits here with reading paused, so a streamed response is never interleaved with another
         * answer. Only used on the channel's event loop.
         */
        private final java.util.ArrayDeque<FullHttpRequest> waiting = new java.util.ArrayDeque<>();
        private boolean busy;

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
            if (busy) {
                waiting.add(req.retain());
                ctx.channel().config().setAutoRead(false);
                return;
            }
            handle(ctx, req);
        }

        /** The answer to the current request is complete and the connection stays open: the next request goes. */
        private void answered(ChannelHandlerContext ctx) {
            busy = false;
            for (FullHttpRequest next; !busy && ctx.channel().isActive() && (next = waiting.poll()) != null; ) {
                try {
                    handle(ctx, next);
                } finally {
                    next.release();
                }
            }
            if (!busy) ctx.channel().config().setAutoRead(true);
        }

        /** Write listener for a keep-alive answer: once it is out, the next request is handled. */
        private io.netty.channel.ChannelFutureListener thenNext(ChannelHandlerContext ctx) {
            return sent -> {
                if (sent.isSuccess()) answered(ctx);
                else ctx.close();
            };
        }

        @Override
        public void handlerRemoved(ChannelHandlerContext ctx) {
            for (FullHttpRequest r; (r = waiting.poll()) != null; ) r.release();
        }

        private void handle(ChannelHandlerContext ctx, FullHttpRequest req) {
            // Every path below either answers (and then calls answered), closes or hands the connection over.
            busy = true;
            if (req.decoderResult().isFailure()) {
                respond(ctx, HttpResponseStatus.BAD_REQUEST, "Harpoon proxy: malformed HTTP request.", false);
                return;
            }
            if (host == null && HttpMethod.CONNECT.equals(req.method())) {
                connect(ctx, req);
                return;
            }
            String h = host;
            int p = port;
            boolean t = tls;
            if (h == null) {
                ParsedProxyTarget parsed = parseAbsoluteProxyUri(req.uri());
                if (parsed == null && pac && PacEndpoint.PATH.equals(req.uri().split("\\?", 2)[0])
                        && (HttpMethod.GET.equals(req.method()) || HttpMethod.HEAD.equals(req.method()))) {
                    // Harpoon's own endpoint, not proxied traffic: nothing goes to History.
                    java.net.InetSocketAddress local = (java.net.InetSocketAddress) ctx.channel().localAddress();
                    PacEndpoint.respond(ctx, PacEndpoint.script(PacEndpoint.hostLiteral(local.getAddress()),
                            local.getPort()), HttpMethod.HEAD.equals(req.method()));
                    return;
                }
                if (parsed == null) {
                    respond(ctx, HttpResponseStatus.BAD_REQUEST, "Harpoon proxy: this is a proxy server.", false);
                    return;
                }
                t = parsed.tls();
                h = parsed.host();
                p = parsed.port();
                req.setUri(parsed.originFormUri());
            }
            if ("websocket".equalsIgnoreCase(req.headers().get(HttpHeaderNames.UPGRADE))) {
                // WebSocket yükseltme isteği: hedefe gitmeden önce normal HTTP isteğiyle AYNI ön işlemden
                // geçer (Rewrite Rules, eklentiler, intercept) — bkz. handleWebSocketUpgrade. El sıkışma
                // sonrası (101 yanıtı + çerçeveler) hâlâ doğrudan WebSocketTunnel'e devredilir ve bu
                // adımlardan geçmez (bilinen sınırlama, v1).
                handleWebSocketUpgrade(ctx, h, p, t, RawHttp.toWire(req));
                return;
            }

            req.headers().remove("Proxy-Connection");
            withoutH2cUpgrade(req.headers());
            boolean keepAlive = HttpUtil.isKeepAlive(req);
            process(ctx, h, p, t, RawHttp.toWire(req), keepAlive);
        }

        /**
         * Takes back an offer to continue in clear-text HTTP/2 ({@code curl --http2 http://...}). It is addressed to the
         * next hop, which is Harpoon: a target that accepted it would switch to a protocol the client is not told about.
         */
        private static void withoutH2cUpgrade(HttpHeaders headers) {
            if (!headers.containsValue(HttpHeaderNames.UPGRADE, "h2c", true)) {
                return;
            }
            removeToken(headers, HttpHeaderNames.UPGRADE, "h2c");
            headers.remove("HTTP2-Settings");
            removeToken(headers, HttpHeaderNames.CONNECTION, "HTTP2-Settings");
            if (!headers.contains(HttpHeaderNames.UPGRADE)) {
                removeToken(headers, HttpHeaderNames.CONNECTION, "Upgrade");
            }
        }

        /** Removes one element of a comma-separated header; the header goes when nothing else is left in it. */
        private static void removeToken(HttpHeaders headers, CharSequence name, String token) {
            java.util.List<String> kept = headers.getAll(name).stream().flatMap(value -> java.util.Arrays.stream(value.split(",")))
                    .map(String::strip).filter(value -> !value.isEmpty() && !value.equalsIgnoreCase(token)).toList();
            if (kept.isEmpty()) {
                headers.remove(name);
            } else {
                headers.set(name, String.join(", ", kept));
            }
        }

        private void connect(ChannelHandlerContext ctx, FullHttpRequest req) {
            String target = req.uri();
            String h;
            int p = 443;
            if (target.startsWith("[")) {
                int close = target.indexOf(']');
                if (close <= 1) {
                    respond(ctx, HttpResponseStatus.BAD_REQUEST, "Harpoon proxy: invalid CONNECT target.", false);
                    return;
                }
                h = target.substring(1, close);
                if (close + 1 < target.length()) {
                    if (target.charAt(close + 1) != ':') {
                        respond(ctx, HttpResponseStatus.BAD_REQUEST, "Harpoon proxy: invalid CONNECT target.", false);
                        return;
                    }
                    p = parsePortOrInvalid(target.substring(close + 2));
                }
            } else {
                int colon = target.lastIndexOf(':');
                h = colon > 0 ? target.substring(0, colon) : target;
                if (colon > 0) {
                    p = parsePortOrInvalid(target.substring(colon + 1));
                }
            }
            if (h.isEmpty() || p <= 0) {
                respond(ctx, HttpResponseStatus.BAD_REQUEST, "Harpoon proxy: invalid CONNECT target.", false);
                return;
            }
            final String hostName = h;
            final int portNumber = p;
            ctx.writeAndFlush(new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1, new HttpResponseStatus(200, "Connection Established"))
            ).addListener(io.netty.channel.ChannelFutureListener.CLOSE_ON_FAILURE);
            // Now, not when the answer is out: a client may send the tunnel's first bytes together with the CONNECT, and the
            // codec would take them for the next request.
            try {
                var pipe = ctx.pipeline();
                // Browsers open ws:// through an HTTP proxy with CONNECT too, so the tunnel is not always TLS.
                pipe.addLast("sniff", new Socks5Listener.Sniff(
                        tls -> interceptTls(pipe, hostName, portNumber),
                        plain -> interceptPlain(pipe, hostName, portNumber)));
                pipe.remove("agg");
                pipe.remove(this);
                pipe.remove("codec");   // last: it hands the bytes it has not decoded to the handler behind it
                ctx.channel().config().setAutoRead(true);   // paused when the CONNECT waited behind another request
            } catch (RuntimeException e) {
                ctx.close();
            }
        }

        /**
         * The shared "intercept this TCP target" step: TLS with a leaf certificate for {@code hostName}, then
         * HTTP/1.1 or HTTP/2 by ALPN, each request handled exactly like any other proxied request. Used by HTTP
         * CONNECT and by the SOCKS5 listener.
         */
        void interceptTls(io.netty.channel.ChannelPipeline pipe, String hostName, int portNumber) {
            pipe.addLast("ssl", ca.serverContext(hostName).newHandler(pipe.channel().alloc()));
            pipe.addLast("alpn", new ApplicationProtocolNegotiationHandler(ApplicationProtocolNames.HTTP_1_1) {
                @Override
                protected void configurePipeline(ChannelHandlerContext alpnCtx, String protocol) {
                    if (ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                        configureHttp2(alpnCtx, hostName, portNumber);
                    } else if (ApplicationProtocolNames.HTTP_1_1.equals(protocol)) {
                        configureHttp1(alpnCtx, hostName, portNumber);
                    } else {
                        alpnCtx.close();
                    }
                }
            });
        }

        /** Plain HTTP inside a tunnel (a browser's ws://, a SOCKS5 client connecting to port 80): the same request handling, without TLS. */
        void interceptPlain(io.netty.channel.ChannelPipeline pipe, String hostName, int portNumber) {
            pipe.addLast("codec2", new HttpServerCodec(RawHttp.decoderConfig(8192)));
            pipe.addLast("agg2", new RequestAggregator());
            pipe.addLast("tunnel", new ClientHandler(hostName, portNumber, false));
        }

        /** Installs one request handler per HTTP/2 stream, preserving the existing proxy pipeline. */
        private void configureHttp2(ChannelHandlerContext ctx, String hostName, int portNumber) {
            var pipe = ctx.pipeline();
            pipe.addLast(Http2FrameCodecBuilder.forServer().initialSettings(Upstream.http2Settings()).build());
            pipe.addLast(new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                @Override protected void initChannel(Channel stream) {
                    var streamPipe = stream.pipeline();
                    streamPipe.addLast(new Http2StreamFrameToHttpObjectCodec(true));
                    streamPipe.addLast(new RequestAggregator());
                    streamPipe.addLast(new ClientHandler(hostName, portNumber, true));
                }
            }));
        }

        private void configureHttp1(ChannelHandlerContext ctx, String hostName, int portNumber) {
            var pipe = ctx.pipeline();
            pipe.addLast("codec2", new HttpServerCodec(RawHttp.decoderConfig(8192)));
            pipe.addLast("agg2", new RequestAggregator());
            pipe.addLast("tunnel", new ClientHandler(hostName, portNumber, true));
        }

        private void handleWebSocketUpgrade(ChannelHandlerContext ctx, String h, int p, boolean t, byte[] rawWire) {
            long start = System.currentTimeMillis();
            buildFinalUpgradeWire(pipeline, rawWire, h, p, t, intercept).whenComplete((finalWire, err) -> {
                if (err != null || finalWire == null) {
                    ctx.close(); // hata ya da intercept'te düşürüldü: bağlantıyı kes
                    return;
                }
                ctx.channel().config().setAutoRead(true);   // paused when the upgrade waited behind another request
                String line = RawHttp.firstLine(finalWire);
                String[] parts = line.split(" ", 3);
                String method = parts[0];
                String path = parts.length > 1 ? parts[1] : "";
                // The frames never come through here, but the handshake belongs in History with the target's answer.
                WebSocketTunnel.bridge(ctx, finalWire, h, p, t, onWsFrame, wsIntercept, rewriteRules, extensions, wsSessionRules,
                        sender.upstream(), answer -> record(h, p, t, method, path, finalWire, answer, start, 0));
            });
        }

        private void process(ChannelHandlerContext ctx, String h, int p, boolean t, byte[] rawWire, boolean keepAlive) {
            long start = System.currentTimeMillis();
            long flowId = RequestPipeline.nextFlowId();
            // Kapsam koruması bu isteği engelleyecekse kurallar ve eklentiler onu hiç işlemez (karar yine gönderimde verilir).
            RequestPipeline.Options stages = pipeline.willBeBlocked(RequestPipeline.Source.PROXY, h, p, null)
                    ? RequestPipeline.withoutStages(PROXY) : PROXY;
            // İstek için önce Rewrite Rules, sonra yüklü eklentileri uygula; intercept, geçmiş ve
            // hedef hep bu sürümü görür. Eklentiler kendi iş parçacıklarında, süre sınırıyla çalışır: bu event
            // loop beklemez (eklenti yoksa devam aynı iş parçacığında hemen çalışır).
            pipeline.prepareRequest(stages, flow(ExtensionContext.Direction.REQUEST, h, p, t, rawWire, flowId),
                            new RequestPipeline.Destination(h, p, t), rawWire)
                    .thenAccept(prepared -> forward(ctx, h, p, t, rawWire, prepared.wire(), keepAlive, start, flowId))
                    .whenComplete((ignored, err) -> {
                        if (err != null) {
                            // Önceden channelRead'de fırlayıp exceptionCaught'a giden hata artık burada yakalanır.
                            LOGGER.error("ProxyServer: request processing failed for " + LogSafe.of(h) + ":" + p + ": "
                                    + LogSafe.of(rootMessage(err)), err);
                            ctx.close();
                        }
                    });
        }

        private void forward(ChannelHandlerContext ctx, String h, int p, boolean t, byte[] rawWire, byte[] wire,
                             boolean keepAlive, long start, long flowId) {
            String line = RawHttp.firstLine(wire);
            String[] parts = line.split(" ", 3);
            String clientMethod = parts[0];
            String clientPath = parts.length > 1 ? parts[1] : "";
            // What Intercept let through: rules, extensions and History work on this request, not on the one before the edit.
            java.util.concurrent.atomic.AtomicReference<byte[]> forwarded = new java.util.concurrent.atomic.AtomicReference<>(wire);

            // Tarayıcı bağlantısı kapanırsa tutulan istek/yanıt kuyrukta sonsuza dek beklemez: düşürülür.
            InterceptManager.ClientLink client = clientLink(ctx);
            // Trailers are not part of the wire format the stages work on: they go from here straight to the client.
            java.util.concurrent.atomic.AtomicReference<HttpHeaders> trailers =
                    new java.util.concurrent.atomic.AtomicReference<>(EmptyHttpHeaders.INSTANCE);
            intercept.submitRequest(h, p, t, wire, client).thenCompose(decision -> {
                byte[] finalWire = decision == null ? null : decision.wire();
                if (finalWire == null) {
                    // İstek Intercept'te düşürüldü: hedefe hiç gitmedi. Yine de History'de iz
                    // bırakmalı (aksi halde kullanıcı neyin olduğunu asla göremez) — bu yüzden
                    // whenComplete'teki res==null dalını beklemeden burada kaydediyoruz.
                    recordDropped(h, p, t, clientMethod, clientPath, wire, start, flowId);
                    return java.util.concurrent.CompletableFuture.<byte[]>completedFuture(null);
                }
                forwarded.set(finalWire);
                String[] sentLine = RawHttp.firstLine(finalWire).split(" ", 3);
                String method = sentLine[0];
                String path = sentLine.length > 1 ? sentLine[1] : "";
                MapRules rules = mapRules;
                var rule = rules == null ? java.util.Optional.<MapRules.Rule>empty() : rules.match(h, method, path);
                if (rule.isPresent()) {
                    return applyMapRule(rule.get(), h, p, t, method, path, finalWire, flowId, decision.holdResponse(), start, client, trailers::set);
                }
                if (canStream(h, decision.holdResponse())) {
                    streamResponse(ctx, h, p, t, method, path, finalWire, keepAlive, start, flowId);
                    return java.util.concurrent.CompletableFuture.<byte[]>completedFuture(STREAMING);
                }
                // Kapsam kapısı bu isteği proxy (tarayıcı) trafiği olarak görür.
                return proxySend(flowId, () -> pipeline.sender(PROXY).send(h, p, t, finalWire)).whenComplete((res, err) -> {
                            if (res != null) trailers.set(Upstream.trailers(res));
                        }).thenCompose(res -> pipeline.prepareResponse(PROXY,
                                new ExtensionContext.Flow(ExtensionContext.Direction.RESPONSE, h, p, t, path, flowId), res)
                        // Yanıt breakpoint'i: Rewrite Rules + eklentilerden SONRA, tarayıcıya gitmeden önce.
                        // Kural/istek bayrağı yoksa aynı iş parçacığında hemen devam eder (bugünkü davranış).
                        .thenCompose(resWire -> intercept.submitResponse(h, p, t, finalWire, resWire, decision.holdResponse(), client)
                                .thenApply(delivered -> {
                                    // Düşürülen yanıt: sunucunun yanıtı kaydedilir, tarayıcıya hiçbir şey gitmez.
                                    record(h, p, t, method, path, finalWire, delivered == null ? resWire : delivered, start, flowId);
                                    return delivered;
                                })));
            }).whenComplete((res, err) -> {
                if (err != null) {
                    byte[] sent = forwarded.get();
                    String[] sentLine = RawHttp.firstLine(sent).split(" ", 3);
                    record(h, p, t, sentLine[0], sentLine.length > 1 ? sentLine[1] : "", sent, null, start, flowId);
                    var f = respond(ctx, HttpResponseStatus.BAD_GATEWAY,
                            "Harpoon proxy error: " + rootMessage(err), keepAlive);
                    if (keepAlive) {
                        f.addListener(thenNext(ctx));
                    }
                } else if (res == STREAMING) {
                    // Streaming callbacks own delivery, cancellation, recording and keep-alive.
                } else if (res == null) {
                    // Düşürülen istek: kayıt yukarıda (recordDropped) zaten yapıldı, sadece bağlantıyı kes.
                    ctx.close();
                } else {
                    FullHttpResponse response;
                    try {
                        response = RawHttp.parseResponse(res);
                    } catch (RuntimeException unreadable) { // a rule, an extension or an edit broke the status line
                        respond(ctx, HttpResponseStatus.BAD_GATEWAY, "Harpoon proxy error: the response cannot be sent ("
                                + rootMessage(unreadable) + ")", false);
                        return;
                    }
                    boolean bodiless = Upstream.bodiless("HEAD".equals(clientMethod), response.status().code());
                    if (!bodiless && !trailers.get().isEmpty()) {
                        response.headers().remove(HttpHeaderNames.CONTENT_LENGTH); // only a chunked body has trailers
                        HttpUtil.setTransferEncodingChunked(response, true);
                        response.trailingHeaders().add(trailers.get());
                    }
                    // A rule can leave a body without any length: then only the end of the connection delimits it.
                    boolean delimited = bodiless || HttpUtil.isContentLengthSet(response)
                            || HttpUtil.isTransferEncodingChunked(response);
                    var f = ctx.writeAndFlush(response);
                    f.addListener(keepAlive && delimited ? thenNext(ctx) : io.netty.channel.ChannelFutureListener.CLOSE);
                }
            });
        }

        /**
         * MAP_LOCAL and MOCK_RESPONSE answer without any network connection; MAP_REMOTE sends the request to the
         * rule's target (checked by the scope guard like any proxy request) through the normal response stages.
         * History keeps the browser-facing host, port and path; the response carries the rule marker header.
         */
        private java.util.concurrent.CompletableFuture<byte[]> applyMapRule(MapRules.Rule r, String h, int p, boolean t,
                String method, String path, byte[] finalWire, long flowId, boolean holdResponse, long start,
                InterceptManager.ClientLink client, Consumer<HttpHeaders> trailers) {
            return switch (r.kind()) {
                case MOCK_RESPONSE -> {
                    byte[] res = MapRules.mock(r);
                    record(h, p, t, method, path, finalWire, res, start, flowId);
                    yield java.util.concurrent.CompletableFuture.completedFuture(res);
                }
                case MAP_LOCAL -> java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                    try {
                        return MapRules.local(r);
                    } catch (java.io.IOException e) {
                        throw new java.util.concurrent.CompletionException(e);
                    }
                }, task -> Thread.ofVirtual().name("map-local").start(task)).thenApply(res -> {
                    record(h, p, t, method, path, finalWire, res, start, flowId);
                    return res;
                });
                case MAP_REMOTE -> {
                    MapRules.Remote dest = MapRules.remote(r, finalWire);
                    yield proxySend(flowId, () -> pipeline.sender(PROXY).send(dest.host(), dest.port(), dest.tls(), dest.wire()))
                            .whenComplete((res, err) -> {
                                if (res != null) trailers.accept(Upstream.trailers(res));
                            })
                            .thenCompose(res -> pipeline.prepareResponse(PROXY,
                                    new ExtensionContext.Flow(ExtensionContext.Direction.RESPONSE, h, p, t, path, flowId), res))
                            .thenApply(res -> MapRules.mark(res, r))
                            .thenCompose(resWire -> intercept.submitResponse(h, p, t, dest.wire(), resWire, holdResponse, client)
                                    .thenApply(delivered -> {
                                        record(h, p, t, method, path, finalWire, delivered == null ? resWire : delivered, start, flowId);
                                        return delivered;
                                    }));
                }
            };
        }

        /**
         * Ties a held message to this client connection (for HTTP/2: this stream): when it closes, the message is
         * dropped. The listener is only added while a message is actually held and removed once it is decided.
         */
        private InterceptManager.ClientLink clientLink(ChannelHandlerContext ctx) {
            return action -> {
                io.netty.util.concurrent.GenericFutureListener<io.netty.util.concurrent.Future<? super Void>> l =
                        closed -> action.run();
                ctx.channel().closeFuture().addListener(l);
                return () -> ctx.channel().closeFuture().removeListener(l);
            };
        }

        private void streamResponse(ChannelHandlerContext ctx, String h, int p, boolean t, String method, String path, byte[] request,
                                    boolean keepAlive, long start, long flowId) {
            var live = liveStreams == null ? null : liveStreams.start((t ? "https://" : "http://") + h + ":" + p + path);
            java.util.concurrent.atomic.AtomicInteger status = new java.util.concurrent.atomic.AtomicInteger();
            java.util.concurrent.atomic.AtomicBoolean receivedEnd = new java.util.concurrent.atomic.AtomicBoolean();
            java.util.concurrent.atomic.AtomicBoolean started = new java.util.concurrent.atomic.AtomicBoolean();
            // Keep-alive as on the aggregated path, for an answer the client can delimit without the connection closing.
            java.util.concurrent.atomic.AtomicBoolean reuse = new java.util.concurrent.atomic.AtomicBoolean();
            java.nio.charset.CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPLACE);
            java.nio.ByteBuffer pending = java.nio.ByteBuffer.allocate(65540);
            BodyStore.Capture capture = bodies.capture();
            var result = proxySend(flowId, () -> sender.upstream().stream(h, p, t, request, capture, object -> {
                var flushed = new CompletableFuture<Void>();
                ctx.executor().execute(() -> {
                    if (object instanceof io.netty.handler.codec.http.HttpResponse response) {
                        started.set(true); status.set(response.status().code());
                        reuse.set(keepAlive && reusable(method, response));
                        if (!reuse.get()) response.headers().set(HttpHeaderNames.CONNECTION, "close");
                        if (live != null) live.sse(response.headers().get(HttpHeaderNames.CONTENT_TYPE, "").toLowerCase(java.util.Locale.ROOT).startsWith("text/event-stream"));
                    }
                    if (object instanceof io.netty.handler.codec.http.HttpContent content && live != null && live.sse()) {
                        byte[] bytes = new byte[content.content().readableBytes()]; content.content().getBytes(content.content().readerIndex(), bytes);
                        pending.put(bytes).flip(); java.nio.CharBuffer chars = java.nio.CharBuffer.allocate(65540);
                        decoder.decode(pending, chars, object instanceof io.netty.handler.codec.http.LastHttpContent); pending.compact(); chars.flip(); live.append(chars.toString());
                    }
                    if (object instanceof io.netty.handler.codec.http.LastHttpContent) receivedEnd.set(true);
                    ctx.writeAndFlush(object).addListener(sent -> { if (sent.isSuccess()) flushed.complete(null); else flushed.completeExceptionally(sent.cause()); });
                });
                return flushed;
            }));
            if (live != null) live.cancellation(() -> result.cancel(true));
            io.netty.util.concurrent.GenericFutureListener<io.netty.util.concurrent.Future<? super Void>> clientGone =
                    closed -> { if (!receivedEnd.get()) result.cancel(true); };
            ctx.channel().closeFuture().addListener(clientGone);
            result.whenComplete((stored, error) -> {
                ctx.channel().closeFuture().removeListener(clientGone);
                if (live != null) live.finish(error == null ? stored.incomplete() == null ? "Complete" : "Complete; History keeps a preview (" + stored.incomplete() + ")"
                        : result.isCancelled() ? "Cancelled" : "Stream failed (target, client or History cleared)");
            });
            // On the event loop: after the head task (so started/status are set) and next to the keep-alive state.
            result.whenComplete((stored, error) -> ctx.executor().execute(() -> {
                if (stored != null) emit(new Entry(0, start, t, h, p, method, path, status.get(), request, stored.preview(),
                        System.currentTimeMillis() - start, null, stored.reference()), flowId);
                else recordEarlyEnd(capture, error, result.isCancelled(), started.get() ? status.get() : 0, t, h, p, method, path, request, start, flowId);
                if (error == null && reuse.get()) answered(ctx);
                else if (error != null && !started.get() && ctx.channel().isActive()) respond(ctx, HttpResponseStatus.BAD_GATEWAY, "Harpoon stream error: " + rootMessage(error), false);
                else ctx.close();
            }));
        }

        /**
         * A stream that ended early still leaves its History entry, like the aggregated path: with the response head,
         * the bounded preview captured so far flagged incomplete; without one, no response. Nothing is recorded when
         * History was cleared since the stream began. The capture lock can wait on disk, so this runs off the event loop.
         */
        private void recordEarlyEnd(BodyStore.Capture capture, Throwable error, boolean cancelled, int status, boolean t, String h,
                                    int p, String method, String path, byte[] request, long start, long flowId) {
            String why = cancelled ? "stream cancelled or client disconnected" : "response not received completely (" + rootMessage(error) + ")";
            Thread.ofVirtual().name("stream-record").start(() -> {
                BodyStore.Stored partial = capture.partial(why);
                if (partial != null) emit(new Entry(0, start, t, h, p, method, path, status, request, status == 0 ? null : partial.preview(),
                        System.currentTimeMillis() - start), flowId);
            });
        }

        /** A streamed answer the client can delimit by itself, from a server that does not ask to close: no close needed. */
        private static boolean reusable(String method, io.netty.handler.codec.http.HttpResponse response) {
            int code = response.status().code();
            return code != 101 && HttpUtil.isKeepAlive(response) && (HttpUtil.isContentLengthSet(response)
                    || HttpUtil.isTransferEncodingChunked(response) || code == 204 || code == 304 || "HEAD".equals(method));
        }

        /** Kapsam kapısı bu isteği proxy (tarayıcı) trafiği olarak, akış kimliğiyle birlikte görür. */
        private <T> T proxySend(long flowId, java.util.function.Supplier<T> call) {
            return ScopeGuard.withFlow(flowId, () -> ScopeGuard.withSource(ScopeGuard.Source.PROXY, call));
        }

        private void record(String h, int p, boolean t, String method, String path,
                            byte[] req, byte[] res, long start, long flowId) {
            int status = 0;
            if (res != null) {
                String[] sl = RawHttp.firstLine(res).split(" ");
                if (sl.length > 1) {
                    try {
                        status = Integer.parseInt(sl[1]);
                    } catch (NumberFormatException ignored) {
                        // durum kodu çözülemedi, 0 kalır
                    }
                }
            }
            emit(new Entry(0, start, t, h, p, method, path, status, req, res,
                    System.currentTimeMillis() - start), flowId);
        }

        /**
         * İstek Intercept'te düşürüldüğünde çağrılır: hiçbir yanıt yok (hedefe hiç gidilmedi), bu
         * yüzden normal ağ hatasından (status 0) ayırt edilsin diye {@link Entry#STATUS_DROPPED}
         * kullanılır.
         */
        private void recordDropped(String h, int p, boolean t, String method, String path, byte[] req, long start, long flowId) {
            emit(new Entry(0, start, t, h, p, method, path, Entry.STATUS_DROPPED, req, null,
                    System.currentTimeMillis() - start), flowId);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            String target = host != null ? host + ":" + port : "unknown target";
            LOGGER.error("ProxyServer: unexpected exception for target " + target
                    + " from client " + ctx.channel().remoteAddress() + ": " + cause.getMessage(), cause);
            ctx.close();
        }
    }

    /**
     * WS yükseltme isteğine, normal HTTP isteklerinin gördüğü AYNI ön işlemi (Rewrite Rules, eklentiler,
     * sonra intercept) uygular ve {@link WebSocketTunnel#bridge} için kullanılacak nihai wire baytlarını
     * döner; dönen future {@code null} ile tamamlanırsa istek intercept'te düşürülmüş demektir. Bu metot
     * Netty'den/bir bağlantıdan bağımsızdır, bu yüzden testte doğrudan çağrılabilir.
     */
    public static CompletableFuture<byte[]> buildFinalUpgradeWire(byte[] rawWire, String host, int port, boolean tls,
                                                                   RewriteRules rewriteRules, ExtensionManager extensions,
                                                                   InterceptManager intercept) {
        return buildFinalUpgradeWire(new RequestPipeline(rewriteRules, extensions, null, null), rawWire, host, port, tls, intercept);
    }

    /** Upgrade requests get Rewrite Rules and extensions like any proxied request; the length is left alone. */
    private static final RequestPipeline.Options UPGRADE = new RequestPipeline.Options(true, true, false, false);

    /** The same through a given pipeline (the proxy passes its own, so there is one implementation of the stages). */
    static CompletableFuture<byte[]> buildFinalUpgradeWire(RequestPipeline pipeline, byte[] rawWire, String host, int port,
                                                            boolean tls, InterceptManager intercept) {
        RequestPipeline.Options stages = pipeline.willBeBlocked(RequestPipeline.Source.PROXY, host, port, null)
                ? RequestPipeline.withoutStages(UPGRADE) : UPGRADE;
        return pipeline.prepareRequest(stages, flow(ExtensionContext.Direction.REQUEST, host, port, tls, rawWire,
                        RequestPipeline.nextFlowId()), new RequestPipeline.Destination(host, port, tls), rawWire)
                .thenCompose(prepared -> intercept.submit(host, port, tls, prepared.wire()));
    }

    private static ExtensionContext.Flow flow(ExtensionContext.Direction d, String host, int port, boolean tls,
                                              byte[] requestWire, long flowId) {
        String[] parts = RawHttp.firstLine(requestWire).split(" ", 3);
        return new ExtensionContext.Flow(d, host, port, tls, parts.length > 1 ? parts[1] : "", flowId);
    }

    public record ParsedProxyTarget(String host, int port, boolean tls, String originFormUri) {
    }

    /**
     * Düz-HTTP proxy istek satırındaki mutlak URI'yi esnek biçimde ayrıştırır.
     * {@link java.net.URI} alt çizgili host adlarında ({@code my_host.local}) {@code getHost()==null}
     * döndürdüğü ve tarayıcıların kodlamadan gönderdiği {@code [], {}, |, ^, `} gibi sorgu
     * karakterlerinde {@link IllegalArgumentException} fırlattığı için burada doğrudan ayrıştırılır.
     */
    public static ParsedProxyTarget parseAbsoluteProxyUri(String rawUri) {
        if (rawUri == null) {
            return null;
        }
        boolean tls;
        int schemeEnd;
        if (rawUri.regionMatches(true, 0, "http://", 0, 7)) {
            tls = false;
            schemeEnd = 7;
        } else if (rawUri.regionMatches(true, 0, "https://", 0, 8)) {
            tls = true;
            schemeEnd = 8;
        } else {
            return null;
        }
        int len = rawUri.length();
        int authEnd = len;
        for (int i = schemeEnd; i < len; i++) {
            char c = rawUri.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authEnd = i;
                break;
            }
        }
        String authority = rawUri.substring(schemeEnd, authEnd);
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        if (authority.isEmpty()) {
            return null;
        }
        String host;
        int port = tls ? 443 : 80;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close <= 1) {
                return null;
            }
            host = authority.substring(1, close);
            if (close + 1 < authority.length()) {
                if (authority.charAt(close + 1) != ':') {
                    return null;
                }
                port = parsePortOrInvalid(authority.substring(close + 2));
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                host = authority.substring(0, colon);
                port = parsePortOrInvalid(authority.substring(colon + 1));
            } else {
                host = authority;
            }
        }
        if (host.isEmpty() || port <= 0) {
            return null;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c <= ' ' || c == '/' || c == '?' || c == '#') {
                return null;
            }
        }
        int frag = rawUri.indexOf('#', authEnd);
        String tail = frag >= 0 ? rawUri.substring(authEnd, frag) : rawUri.substring(authEnd);
        String originForm;
        if (tail.isEmpty()) {
            originForm = "/";
        } else if (tail.charAt(0) == '/') {
            originForm = tail;
        } else {
            // ör. http://example.com?a=1 -> /?a=1
            originForm = "/" + tail;
        }
        return new ParsedProxyTarget(host, port, tls, originForm);
    }

    private static int parsePortOrInvalid(String s) {
        if (s == null || s.isEmpty()) {
            return -1;
        }
        try {
            int p = Integer.parseInt(s);
            return (p >= 1 && p <= 65535) ? p : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static io.netty.channel.ChannelFuture respond(ChannelHandlerContext ctx, HttpResponseStatus status, String message, boolean keepAlive) {
        FullHttpResponse res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status,
                Unpooled.copiedBuffer(message, StandardCharsets.UTF_8));
        res.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        HttpUtil.setContentLength(res, res.content().readableBytes());
        var f = ctx.writeAndFlush(res);
        if (!keepAlive) {
            f.addListener(io.netty.channel.ChannelFutureListener.CLOSE);
        }
        return f;
    }

    /** What the browser page says; the common cases in plain words, everything else with its type. */
    static String rootMessage(Throwable t) {
        while (t.getCause() != null && (t instanceof java.util.concurrent.CompletionException)) {
            t = t.getCause();
        }
        if (t instanceof java.util.concurrent.CancellationException) {
            return "the request was cancelled in Harpoon (Cancel stream or Clear history) before the site answered. Reload to try again.";
        }
        if (t instanceof io.netty.channel.ConnectTimeoutException) {
            return "the site cannot be reached, it does not answer (" + t.getMessage() + "). It may be down or blocked on this network.";
        }
        if (t instanceof java.net.UnknownHostException) {
            return "the site's name cannot be resolved (" + t.getMessage() + "). Check the address and your DNS or VPN.";
        }
        if (t instanceof java.net.ConnectException) {
            return "the site refused the connection (" + t.getMessage() + ").";
        }
        return t.getClass().getSimpleName() + ": " + t.getMessage();
    }
}
