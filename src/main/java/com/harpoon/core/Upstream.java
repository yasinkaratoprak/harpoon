package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.DefaultLastHttpContent;
import io.netty.handler.codec.http.EmptyHttpHeaders;
import io.netty.handler.codec.http.FullHttpMessage;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http2.DefaultHttp2WindowUpdateFrame;
import io.netty.handler.codec.http2.Http2CodecUtil;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2GoAwayFrame;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2Settings;
import io.netty.handler.codec.http2.Http2SettingsFrame;
import io.netty.handler.codec.http2.Http2StreamChannelBootstrap;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.proxy.HttpProxyHandler;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.handler.proxy.Socks5ProxyHandler;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.netty.resolver.NoopAddressResolverGroup;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Hedef sunucuya tek bir istek gönderir ve yanıtı wire baytları olarak döner.
 * Pentest aracı olduğundan sertifika doğrulaması yapılmaz (kendinden imzalı hedefler test edilebilsin diye).
 */
public final class Upstream implements RequestSender {

    static final int MAX_BODY = 64 * 1024 * 1024;
    /**
     * HTTP/2 settings for both sides of the proxy. Netty's default header list limit of 8 KiB is below what browsers and
     * targets send (large cookies, tokens, CSP); an over-long list ends the stream or the whole connection.
     */
    static Http2Settings http2Settings() {
        return Http2Settings.defaultSettings().maxHeaderListSize(65_536);
    }

    /**
     * What a target may send before it hears from Harpoon, about as much as browsers allow. The default of 64 KiB, for
     * one response and for all of a connection, slows distant targets down and makes them queue parallel responses;
     * Node.js refuses further streams above 10 MB of that. Responses are collected in memory up to {@link #MAX_BODY}.
     */
    private static final int STREAM_WINDOW = 6 * 1024 * 1024;
    private static final int CONNECTION_WINDOW = 16 * 1024 * 1024;

    /**
     * Trailer fields of the responses {@link #send} returned, by array identity: the wire format is head and body only,
     * but the proxy still has to pass trailers on. Weak, so an entry lives as long as its response.
     */
    private static final java.util.Map<byte[], HttpHeaders> TRAILERS =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    /** The trailer fields received with {@code response} (the very array a send completed with); empty when none. */
    static HttpHeaders trailers(byte[] response) {
        HttpHeaders trailers = TRAILERS.get(response);
        return trailers == null ? EmptyHttpHeaders.INSTANCE : trailers;
    }

    private static final int DEFAULT_READ_TIMEOUT_SECONDS = 60;
    /** How long requests wait for a new HTTP/2 connection's SETTINGS (always its first frame) before using it anyway. */
    private static final int SETTINGS_WAIT_SECONDS = 5;

    private final EventLoopGroup group;
    private volatile TlsContexts tlsContexts;
    public TlsContexts tlsContexts() { return tlsContexts; }
    public void setTlsContexts(TlsContexts contexts) {
        tlsContexts = java.util.Objects.requireNonNull(contexts);
        h2Connections.values().forEach(f -> f.thenAccept(c -> { if (c != null) c.close(); }));
        h2Connections.clear();
    }
    private final int readTimeoutSeconds;
    private final ConcurrentMap<H2Key, CompletableFuture<Channel>> h2Connections = new ConcurrentHashMap<>();
    private volatile NetworkControls network = new NetworkControls(null);
    /** Proxied WebSockets: negotiate permessage-deflate on each leg when the browser offers it (project setting). */
    private volatile boolean webSocketDeflate = true;
    public boolean webSocketDeflate() { return webSocketDeflate; }
    public void setWebSocketDeflate(boolean on) { webSocketDeflate = on; }
    public NetworkControls network() { return network; }
    /** DNS overrides and shaping for every connection opened from here; a change drops pooled HTTP/2 connections. */
    public void setNetwork(NetworkControls controls) {
        network = java.util.Objects.requireNonNull(controls);
        controls.onChange(this::dropPooledConnections);
        dropPooledConnections();
    }
    private void dropPooledConnections() {
        h2Connections.values().forEach(f -> f.thenAccept(c -> { if (c != null) c.close(); }));
        h2Connections.clear();
    }
    /** Config + onun ÖNCEDEN ÇÖZÜLMÜŞ proxy adresi BİR ARADA, tek bir volatile alanda — iki ayrı
     *  volatile alan olsaydı, setProxyConfig ortasında bir okuyucu "yeni config + eski adres" ya
     *  da "eski config + yeni adres" gibi tutarsız bir çift görebilirdi. Adres,
     *  setProxyConfig çağrıldığında (nadiren, UI thread'inde) bir kez çözülür — her yeni
     *  bağlantıda (Netty event loop thread'inde) tekrar tekrar DNS'e gidip o thread'i
     *  bloklamamak için. */
    private volatile ResolvedProxy resolvedProxy = new ResolvedProxy(UpstreamProxyConfig.none(), null);

    private record ResolvedProxy(UpstreamProxyConfig config, InetSocketAddress address) {
    }

    /** Merkezi kapsam kapısı; {@code null} = kontrol yok (testler, bağımsız araçlar). Engine bunu her zaman ayarlar. */
    private volatile ScopeGuard scopeGuard;

    /**
     * Her {@link #send} bağlantı açmadan ÖNCE bu kapıya sorar; reddedilen istek hiç gönderilmez ve gelecek
     * {@link ScopeGuard.BlockedException} ile biter. Gönderenin kim olduğu {@link ScopeGuard#tag} ile gelir.
     */
    public void setScopeGuard(ScopeGuard guard) {
        this.scopeGuard = guard;
    }

    public ScopeGuard scopeGuard() {
        return scopeGuard;
    }

    public Upstream(EventLoopGroup group) throws Exception {
        this(group, DEFAULT_READ_TIMEOUT_SECONDS);
    }

    public Upstream(EventLoopGroup group, int readTimeoutSeconds) throws Exception {
        this.group = group;
        this.readTimeoutSeconds = Math.max(1, readTimeoutSeconds);
        this.tlsContexts = new TlsContexts();
    }

    /** The same upstream TLS context; WebSocket upgrades always use HTTP/1.1. */
    io.netty.handler.ssl.SslHandler webSocketTls(io.netty.channel.socket.SocketChannel ch, String host, int port) {
        return tlsContexts.handler(ch.alloc(), host, port, true);
    }

    /** Giden isteklerin yönlendirileceği üst proxy'yi ayarlar; {@code null} doğrudan bağlantıya döner. */
    public void setProxyConfig(UpstreamProxyConfig config) {
        UpstreamProxyConfig resolved = config == null ? UpstreamProxyConfig.none() : config;
        // Üst proxy'nin adresi burada (nadiren çağrılan bu metotta, genelde UI thread'inde) BİR
        // KEZ çözülür; bkz. resolvedProxy alanının javadoc'u.
        InetSocketAddress address = resolved.isEnabled()
                ? new InetSocketAddress(resolved.host(), resolved.port())
                : null;
        this.resolvedProxy = new ResolvedProxy(resolved, address);
        h2Connections.values().forEach(f -> f.thenAccept(Channel::close));
        h2Connections.clear();
    }

    public UpstreamProxyConfig proxyConfig() {
        return resolvedProxy.config();
    }

    /** Önceden çözülmüş {@link #resolvedProxy} bilgisini kullanarak yeni bir {@link ProxyHandler} döner
     *  (yapılandırılmamışsa {@code null}). {@link WebSocketTunnel} gibi kardeş bileşenlerin aynı üst
     *  proxy yapılandırmasını paylaşması için kullanılır. */
    ProxyHandler newProxyHandler() {
        ResolvedProxy rp = this.resolvedProxy;
        return buildProxyHandler(rp.config(), rp.address());
    }

    /** Geçerli yapılandırmaya göre pipeline'a eklenecek proxy handler'ını üretir (yapılandırılmamışsa {@code null}).
     *  Paket dışına da açık: testlerin ve ileride başka çağıranların doğrudan kullanabilmesi için.
     *  Üst proxy'nin adresini HER çağrıda yeniden çözer — tek seferlik/test kullanımı için uygundur;
     *  asıl gönderim yolu (bkz. {@code sendAttempt}) bunun yerine {@code setProxyConfig} tarafından
     *  önceden çözülmüş {@link #resolvedProxy}'yi kullanan örnek metodunu çağırır. */
    public static ProxyHandler buildProxyHandler(UpstreamProxyConfig config) {
        if (config == null || !config.isEnabled()) {
            return null;
        }
        return buildProxyHandler(config, new InetSocketAddress(config.host(), config.port()));
    }

    /**
     * {@code proxyAddress} ÇÖZÜLMÜŞ olmalıdır. Üst proxy'nin kendi adresi burada normal (yerel)
     * DNS ile çözülmüş gelir — bootstrap'a NoopAddressResolverGroup atandığında (bkz. sendAttempt)
     * bu çözümleyici HİÇBİR adresi çözmez; ProxyHandler'ın üst proxy'ye fiilen bağlanmak için
     * verdiği adres çözülmemiş kalırsa NIO connect() UnresolvedAddressException ile patlar.
     * Çözülmemiş kalması gereken tek adres, uzak DNS için proxy'ye CONNECT/SOCKS isteğinde
     * kullanılan HEDEF adresidir (bootstrap.connect(...) çağrısına verilen host/port) — proxy'nin
     * kendi adresi değil.
     */
    private static ProxyHandler buildProxyHandler(UpstreamProxyConfig config, InetSocketAddress proxyAddress) {
        if (config == null || !config.isEnabled()) {
            return null;
        }
        return switch (config.mode()) {
            case HTTP -> config.hasCredentials()
                    ? new HttpProxyHandler(proxyAddress, config.username(), config.password())
                    : new HttpProxyHandler(proxyAddress);
            case SOCKS5 -> config.hasCredentials()
                    ? new Socks5ProxyHandler(proxyAddress, config.username(), config.password())
                    : new Socks5ProxyHandler(proxyAddress);
            case NONE -> null;
        };
    }

    /** Scope checks are identical to the aggregate sender. The sink owns each delivered HttpObject. */
    public CompletableFuture<BodyStore.Stored> stream(String host, int port, boolean tls, byte[] request,
            BodyStore.Capture capture, java.util.function.Function<io.netty.handler.codec.http.HttpObject, java.util.concurrent.CompletionStage<Void>> sink) {
        ScopeGuard guard = scopeGuard;
        if (guard != null) {
            var decision = guard.checkCurrent(host, port);
            if (!decision.allowed()) {
                Thread.ofVirtual().start(() -> { try { capture.close(); } catch (IOException ignored) { } });
                return CompletableFuture.failedFuture(new ScopeGuard.BlockedException(decision));
            }
        }
        TlsContexts contexts = tlsContexts;
        String refused = tls ? contexts.refusal(host, "http/1.1") : null;
        if (refused != null) {
            // Kullanılamayan profil (ya da http/1.1 sunmayan): hiç bağlanılmaz, varsayılana düşülmez.
            Thread.ofVirtual().start(() -> { try { capture.close(); } catch (IOException ignored) { } });
            return CompletableFuture.failedFuture(new TlsContexts.IOExceptionForTls(refused));
        }
        var transport = StreamingResponse.send(group, newProxyHandler(), network, ch -> contexts.handler(ch.alloc(), host, port, true), host, port, tls, request, readTimeoutSeconds, capture, sink::apply);
        if (!tls) return transport;
        var result = new CompletableFuture<BodyStore.Stored>();
        transport.whenComplete((stored, error) -> {
            if (error == null) result.complete(stored);
            else result.completeExceptionally(contexts.explain(host, error));
        });
        result.whenComplete((stored, error) -> { if (result.isCancelled()) transport.cancel(true); });
        return result;
    }

    @Override
    public CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] requestWire) {
        ScopeGuard guard = scopeGuard;
        if (guard != null) {
            ScopeGuard.Decision d = guard.checkCurrent(host, port);
            if (!d.allowed()) {
                return CompletableFuture.failedFuture(new ScopeGuard.BlockedException(d));
            }
        }
        if (tls) {
            String refused = tlsContexts.refusal(host, null);
            if (refused != null) {
                // Kullanılamayan profil: hiç bağlanılmaz, varsayılan bağlama ya da istemci sertifikasız denemeye düşülmez.
                return CompletableFuture.failedFuture(new TlsContexts.IOExceptionForTls(refused));
            }
        }
        CompletableFuture<byte[]> result = new CompletableFuture<>();
        sendAttempt(host, port, tls, requestWire, result, true);
        if (!tls) return result;
        // Yalnızca gerçek TLS hataları profil adıyla açıklanır; bağlantı reddi, zaman aşımı, bozuk istek olduğu gibi kalır.
        CompletableFuture<byte[]> explained = result.handle((response, error) -> {
            if (error != null) {
                Throwable cause = error;
                while (cause instanceof java.util.concurrent.CompletionException && cause.getCause() != null) cause = cause.getCause();
                throw new java.util.concurrent.CompletionException(tlsContexts.explain(host, cause));
            }
            return response;
        });
        // Çağıranın iptali iç sonuca da geçer: iptal edilmiş bir GET/HEAD/OPTIONS yeniden denenmez.
        explained.whenComplete((response, error) -> { if (explained.isCancelled()) result.cancel(true); });
        return explained;
    }

    /** A request is retried at most once, and only when its method is safe/idempotent. */
    private void sendAttempt(String host, int port, boolean tls, byte[] requestWire,
                             CompletableFuture<byte[]> result, boolean allowRetry) {
        FullHttpRequest request;
        try {
            request = RawHttp.parseRequest(requestWire);
        } catch (RuntimeException e) {
            result.completeExceptionally(e);
            return;
        }
        // An error and the close that follows it both report a failure; only the first of them sends again.
        AtomicBoolean retried = new AtomicBoolean();
        Runnable again = !allowRetry ? null : () -> {
            if (retried.compareAndSet(false, true)) sendAttempt(host, port, tls, requestWire, result, false);
        };
        Runnable retry = isRetryable(request) ? again : null;
        ResolvedProxy resolved = this.resolvedProxy;
        UpstreamProxyConfig proxy = resolved.config();
        H2Key h2Key = tls ? H2Key.of(host, port, proxy, tlsContexts.revision()) : null;
        if (h2Key != null) {
            CompletableFuture<Channel> pooled = h2Connections.get(h2Key);
            if (pooled != null) {
                pooled.whenComplete((parent, error) -> {
                    if (error == null && parent == null) {
                        // Hedef ALPN'de HTTP/1.1 seçti; bu istek henüz tel üzerinden hiç gönderilmediği
                        // için (POST/PUT/DELETE dahil) doğrudan bağımsız bir TLS bağlantısıyla gönderilir.
                        openDirectConnection(host, port, true, request, result, retry, resolved, null, null);
                    } else if (error != null) {
                        request.release();
                        retryOrFail(result, retry, error);
                    } else if (!parent.isActive()) {
                        // Closed a moment ago and nothing was sent on it: any method may use a new connection.
                        request.release();
                        h2Connections.remove(h2Key, pooled);
                        retryOrFail(result, again, new IOException("HTTP/2 connection closed"));
                    } else {
                        openHttp2Stream(parent, request, result, retry);
                    }
                });
                return;
            }
        }
        CompletableFuture<Channel> h2Ready = tls ? new CompletableFuture<>() : null;
        if (h2Key != null) {
            CompletableFuture<Channel> raced = h2Connections.putIfAbsent(h2Key, h2Ready);
            if (raced != null) {
                raced.whenComplete((parent, error) -> {
                    if (error == null && parent == null) {
                        openDirectConnection(host, port, true, request, result, retry, resolved, null, null);
                    } else if (error != null) {
                        request.release();
                        retryOrFail(result, retry, error);
                    } else if (!parent.isActive()) {
                        // Closed a moment ago and nothing was sent on it: any method may use a new connection.
                        request.release();
                        h2Connections.remove(h2Key, raced);
                        retryOrFail(result, again, new IOException("HTTP/2 connection closed"));
                    } else {
                        openHttp2Stream(parent, request, result, retry);
                    }
                });
                return;
            }
        }
        openDirectConnection(host, port, tls, request, result, retry, resolved, h2Key, h2Ready);
    }

    private void openDirectConnection(String host, int port, boolean tls, FullHttpRequest request,
                                      CompletableFuture<byte[]> result, Runnable retry,
                                      ResolvedProxy resolved, H2Key h2Key, CompletableFuture<Channel> h2Ready) {
        UpstreamProxyConfig proxy = resolved.config();
        NetworkControls net = this.network;
        Bootstrap bootstrap = new Bootstrap()
                .group(group)
                .channel(NioSocketChannel.class)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 15_000)
                .handler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        var p = ch.pipeline();
                        net.shape(p);
                        // resolved.address(), setProxyConfig çağrıldığında (bu event loop
                        // thread'inde DEĞİL) önceden çözülmüştür ve resolved.config() ile BİRLİKTE
                        // yakalanmıştır; burada tekrar DNS'e gidip bu thread'i bloklamayız, ve
                        // config/adres çifti tutarsız olamaz (bkz. ResolvedProxy).
                        ProxyHandler proxyHandler = buildProxyHandler(proxy, resolved.address());
                        if (proxyHandler != null) {
                            // Pipeline'daki connect() çağrısını yakalayıp gerçek hedef yerine
                            // üst proxy'ye bağlanır, ardından CONNECT/SOCKS5 el sıkışmasını yapar.
                            p.addLast(proxyHandler);
                        }
                        if (tls) {
                            // Without a pool key the request is written as HTTP/1.1, so HTTP/2 must not be offered.
                            boolean http1Only = h2Key == null && tlsContexts.refusal(host, "http/1.1") == null;
                            p.addLast(tlsContexts.handler(ch.alloc(), host, port, http1Only));
                            // ALPN tamamlanmadan önce bağlantı koparsa (TLS handshake hatası/reset
                            // veya üst proxy reddi/EOF), Netty bunu SslHandshakeCompletionEvent,
                            // exceptionCaught ya da doğrudan channelInactive olarak bildirebilir.
                            // Temizlik tam olarak BİR KEZ yapılır (alpnHandled).
                            AtomicBoolean alpnHandled = new AtomicBoolean();
                            if (proxyHandler != null) {
                                proxyHandler.connectFuture().addListener(pf -> {
                                    if (!pf.isSuccess()) {
                                        failAlpn(ch, alpnHandled, pf.cause());
                                    }
                                });
                            }
                            p.addLast(new ApplicationProtocolNegotiationHandler(ApplicationProtocolNames.HTTP_1_1) {
                                @Override
                                protected void configurePipeline(ChannelHandlerContext ctx, String protocol) {
                                    if (!alpnHandled.compareAndSet(false, true)) {
                                        return;
                                    }
                                    if (tlsContexts.requiresHttp2(host) && !ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                        alpnHandled.set(false);
                                        failAlpn(ctx.channel(), alpnHandled,
                                                tlsContexts.failure(host, new IOException("Required HTTP/2 ALPN was not negotiated")));
                                        return;
                                    }
                                    if (ApplicationProtocolNames.HTTP_2.equals(protocol) && h2Key != null && h2Ready != null) {
                                        configureHttp2Client(ctx, h2Key, h2Ready, request, result, retry);
                                    } else if (ApplicationProtocolNames.HTTP_1_1.equals(protocol)
                                            || ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                        if (h2Key != null && h2Ready != null) {
                                            h2Connections.remove(h2Key, h2Ready);
                                            // null ile normal tamamlama: "hedef HTTP/1.1 seçti" sinyali;
                                            // bu h2Ready'yi bekleyen diğer eşzamanlı istekler hata almak
                                            // yerine kendi bağımsız HTTP/1.1 bağlantılarını açar.
                                            h2Ready.complete(null);
                                        }
                                        configureHttp1Client(ctx.pipeline(), request, result);
                                        ctx.channel().writeAndFlush(request);
                                    } else {
                                        alpnHandled.set(false);
                                        failAlpn(ctx.channel(), alpnHandled,
                                                tlsContexts.failure(host, new IOException("Unsupported ALPN protocol: " + protocol)));
                                    }
                                }

                                @Override
                                protected void handshakeFailure(ChannelHandlerContext ctx, Throwable cause) {
                                    failAlpn(ctx.channel(), alpnHandled, cause);
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    failAlpn(ctx.channel(), alpnHandled, cause);
                                }

                                @Override
                                public void channelInactive(ChannelHandlerContext ctx) throws Exception {
                                    failAlpn(ctx.channel(), alpnHandled,
                                            new IOException("Connection closed before TLS/ALPN negotiation completed"));
                                    super.channelInactive(ctx);
                                }
                            });
                        } else {
                            configureHttp1Client(p, request, result);
                        }
                    }

                    private void failAlpn(Channel ch, AtomicBoolean alpnHandled, Throwable cause) {
                        if (alpnHandled.compareAndSet(false, true)) {
                            cause = tlsContexts.explain(host, cause);
                            request.release();
                            if (h2Key != null && h2Ready != null) {
                                h2Connections.remove(h2Key, h2Ready);
                                h2Ready.completeExceptionally(cause);
                            }
                            retryOrFail(result, retry, cause);
                        }
                        ch.close();
                    }
                });
        // Bir üst proxy yapılandırıldığında DNS çözümlemesini yerelde değil proxy üzerinden
        // yaptırıyoruz (SOCKS5/Tor üzerinden anonim recon'da hedef adın yerelde sızmaması için).
        // Üst proxy yokken doğrudan bağlanılır; hosts.txt'teki bir override yalnızca hedef IP'yi değiştirir
        // (Host başlığı, SNI ve sertifika adı kontrolü host adıyla kalır). Proxy varken override hiç kullanılmaz.
        var connectFuture = net.connect(bootstrap, host, port, proxy.isEnabled());
        connectFuture.addListener(f -> {
            if (!f.isSuccess()) {
                request.release();
                if (h2Key != null && h2Ready != null) {
                    h2Connections.remove(h2Key, h2Ready);
                    h2Ready.completeExceptionally(f.cause());
                }
                retryOrFail(result, retry, f.cause());
                return;
            }
            // TLS bağlantısında istek, ALPN seçimi tamamlandıktan sonra yazılır. Düz HTTP'de
            // pipeline hazırdır ve istek doğrudan gönderilebilir.
            if (!tls) ((io.netty.channel.ChannelFuture) f).channel().writeAndFlush(request);
        });
    }

    private static boolean isRetryable(FullHttpRequest request) {
        return request.method().equals(io.netty.handler.codec.http.HttpMethod.GET)
                || request.method().equals(io.netty.handler.codec.http.HttpMethod.HEAD)
                || request.method().equals(io.netty.handler.codec.http.HttpMethod.OPTIONS);
    }

    private static void retryOrFail(CompletableFuture<byte[]> result, Runnable retry, Throwable failure) {
        if (result.isDone()) return;
        if (retry != null) retry.run(); else result.completeExceptionally(failure);
    }

    private void configureHttp1Client(io.netty.channel.ChannelPipeline p, FullHttpRequest request,
                                      CompletableFuture<byte[]> result) {
        // A target may answer (413, 401) and close without reading the upload: the failed write must not close the
        // channel before that answer is read. Then the end of the connection does.
        p.channel().config().setAutoClose(false);
        p.addLast(new RawRequestTarget());
        p.addLast(new HttpClientCodec(RawHttp.responseDecoderConfig(8192), false, false));
        p.addLast(new AnswerTimeout(readTimeoutSeconds));
        p.addLast(new ResponseAggregator(request.method()));
        p.addLast(new Collector(result, false));
    }

    /** Configures an ALPN-negotiated parent HTTP/2 connection and keeps it available for streams. */
    private void configureHttp2Client(ChannelHandlerContext ctx, H2Key key, CompletableFuture<Channel> ready,
                                      FullHttpRequest request, CompletableFuture<byte[]> result, Runnable retry) {
        var parent = ctx.channel();
        // Streams above the target's MAX_CONCURRENT_STREAMS wait for a free one instead of failing.
        parent.pipeline().addLast(Http2FrameCodecBuilder.forClient().initialSettings(http2Settings().initialWindowSize(STREAM_WINDOW))
                .encoderEnforceMaxConcurrentStreams(true).build());
        parent.writeAndFlush(new DefaultHttp2WindowUpdateFrame(CONNECTION_WINDOW - Http2CodecUtil.DEFAULT_WINDOW_SIZE));
        // GOAWAY mevcut stream'lerin bitmesine izin verir ama yeni stream kabul edilmez. Bu parent'ı
        // havuzdan anında çıkarıyoruz; böylece sonraki istek yeni bir h2 bağlantısına gider.
        parent.pipeline().addLast(new SimpleChannelInboundHandler<Http2GoAwayFrame>() {
            @Override protected void channelRead0(ChannelHandlerContext goAwayCtx, Http2GoAwayFrame frame) {
                h2Connections.remove(key, ready);
                goAwayCtx.fireChannelRead(frame.retain());
            }
        });
        parent.pipeline().addLast(new SimpleChannelInboundHandler<Http2SettingsFrame>() {
            @Override protected void channelRead0(ChannelHandlerContext settingsCtx, Http2SettingsFrame frame) {
                ready.complete(parent);
                settingsCtx.fireChannelRead(frame);
            }
        });
        parent.pipeline().addLast(new Http2MultiplexHandler(new ChannelInboundHandlerAdapter()));
        parent.closeFuture().addListener(ignored -> {
            h2Connections.remove(key, ready);
            ready.completeExceptionally(new IOException("HTTP/2 connection closed")); // no effect once it was shared
        });
        // This request goes at once; the ones waiting to share the connection start when its limits are known.
        parent.eventLoop().schedule(() -> ready.complete(parent), SETTINGS_WAIT_SECONDS, TimeUnit.SECONDS);
        openHttp2Stream(parent, request, result, retry);
    }

    /** Opens one independent stream; the parent stays reusable for concurrent requests. */
    private void openHttp2Stream(Channel parent, FullHttpRequest request, CompletableFuture<byte[]> result,
                                 Runnable retry) {
        new Http2StreamChannelBootstrap(parent)
                .handler(new ChannelInitializer<Channel>() {
                    @Override protected void initChannel(Channel stream) {
                        var p = stream.pipeline();
                        p.addLast(new AnswerTimeout(readTimeoutSeconds));
                        p.addLast(new Http2StreamFrameToHttpObjectCodec(false));
                        p.addLast(new ResponseAggregator(request.method()));
                        p.addLast(new Collector(result, false, retry));
                    }
                })
                .open()
                .addListener(open -> {
                    if (!open.isSuccess()) {
                        request.release();
                        parent.close();
                        retryOrFail(result, retry, open.cause());
                        return;
                    }
                    writeInParts((Channel) open.getNow(), request);
                });
    }

    private static final int UPLOAD_PART = 64 * 1024;

    /**
     * Writes a large upload in parts: a stream reports nothing between the start and the end of one write, so
     * {@link AnswerTimeout} would take a slow upload written at once for a silent server.
     */
    private static void writeInParts(Channel stream, FullHttpRequest request) {
        ByteBuf body = request.content();
        if (body.readableBytes() <= UPLOAD_PART) {
            stream.writeAndFlush(request);
            return;
        }
        stream.write(new DefaultHttpRequest(request.protocolVersion(), request.method(), request.uri(), request.headers()));
        while (body.readableBytes() > UPLOAD_PART) {
            stream.write(new DefaultHttpContent(body.readRetainedSlice(UPLOAD_PART)));
        }
        stream.writeAndFlush(new DefaultLastHttpContent(body.readRetainedSlice(body.readableBytes())));
        request.release();
    }

    private record H2Key(String host, int port, String proxy, long tlsRevision) {
        static H2Key of(String host, int port, UpstreamProxyConfig proxy, long revision) {
            return new H2Key(host, port, proxy.mode() + "|" + proxy.host() + "|" + proxy.port()
                    + "|" + proxy.username() + "|" + proxy.password(), revision);
        }
    }

    /**
     * Aggregates a response without Netty's "content-length: 0" on one that never has a body (HEAD, 204, 304): it
     * would claim that the resource itself is empty.
     */
    static final class ResponseAggregator extends HttpObjectAggregator {
        private final boolean head;

        ResponseAggregator(HttpMethod requestMethod) {
            super(MAX_BODY);
            this.head = HttpMethod.HEAD.equals(requestMethod);
        }

        @Override
        protected void finishAggregation(FullHttpMessage aggregated) throws Exception {
            boolean declared = HttpUtil.isContentLengthSet(aggregated);
            super.finishAggregation(aggregated);
            if (!declared && aggregated instanceof HttpResponse response && bodiless(head, response.status().code())) {
                aggregated.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
            }
        }
    }

    /** Whether a response with this status never has a body (RFC 9112, 6.3). */
    static boolean bodiless(boolean head, int status) {
        return head || status < 200 || status == 204 || status == 304;
    }

    private static final class Collector extends SimpleChannelInboundHandler<FullHttpResponse> {
        private final CompletableFuture<byte[]> result;
        private final boolean closeParent;
        private final Runnable retry;

        Collector(CompletableFuture<byte[]> result, boolean closeParent) {
            this(result, closeParent, null);
        }

        Collector(CompletableFuture<byte[]> result, boolean closeParent, Runnable retry) {
            this.result = result;
            this.closeParent = closeParent;
            this.retry = retry;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpResponse res) {
            if (res.decoderResult().isFailure()) {
                // The decoder stops at the damage, so what it hands over (a 200 without a body, say) is not the answer.
                result.completeExceptionally(new IOException("Malformed upstream response: "
                        + res.decoderResult().cause().getMessage(), res.decoderResult().cause()));
                ctx.close();
                return;
            }
            int code = res.status().code();
            if (code >= 100 && code < 200 && code != 101) {
                // 100 Continue / 102 Processing / 103 Early Hints gibi ara bilgilendirme yanıtlarını atla;
                // asıl nihai yanıt aynı bağlantı/stream üzerinden ardından gelecektir.
                return;
            }
            byte[] wire = RawHttp.toWire(res);
            if (!res.trailingHeaders().isEmpty()) {
                TRAILERS.put(wire, res.trailingHeaders().copy());
            }
            result.complete(wire);
            ctx.close();
            if (closeParent && ctx.channel().parent() != null) ctx.channel().parent().close();
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            retryOrFail(result, retry, new IOException("Connection closed before a response was received"));
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            retryOrFail(result, retry, cause);
            ctx.close();
            if (closeParent && ctx.channel().parent() != null) ctx.channel().parent().close();
        }
    }
}
