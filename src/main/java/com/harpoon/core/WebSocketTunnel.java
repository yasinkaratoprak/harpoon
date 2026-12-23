package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpHeaders;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.websocketx.BinaryWebSocketFrame;
import io.netty.handler.codec.http.websocketx.CloseWebSocketFrame;
import io.netty.handler.codec.http.websocketx.ContinuationWebSocketFrame;
import io.netty.handler.codec.http.websocketx.PingWebSocketFrame;
import io.netty.handler.codec.http.websocketx.PongWebSocketFrame;
import io.netty.handler.codec.http.websocketx.TextWebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketClientHandshaker;
import io.netty.handler.codec.http.websocketx.WebSocketClientHandshakerFactory;
import io.netty.handler.codec.http.websocketx.WebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketServerHandshaker;
import io.netty.handler.codec.http.websocketx.WebSocketServerHandshakerFactory;
import io.netty.handler.codec.http.websocketx.WebSocketVersion;
import io.netty.handler.proxy.ProxyHandler;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * İstemci tarafındaki bir WebSocket yükseltme isteğini hedef sunucuya karşı ayrıca el sıkışarak
 * köprüler ve iki bağlantı arasında ham çerçeveleri (ping/pong/close dahil) olduğu gibi aktarır.
 *
 * <p>Tasarım: önce hedefe bağlanıp WS el sıkışması yapılır (istemci rolünde, {@link WebSocketClientHandshaker}
 * ile); bu başarılı olunca istemciye 101 yanıtı yazılır ({@link WebSocketServerHandshaker} ile, sunucu
 * rolünde). Her iki el sıkışma da Netty'nin KENDİ {@code handshake()}/{@code finishHandshake()} metotlarına
 * bırakılır — bunlar paket-özel (protected) {@code newWebsocketDecoder()/newWebSocketEncoder()} metotlarını
 * zaten kendi içlerinde çağırıp pipeline'daki HTTP kod/aggregator'ı WS kod ile değiştiriyorlar, dışarıdan
 * tekrar üretmeye çalışmak hem gereksiz hem de bu metotlara dışarıdan erişilemediği için mümkün değil.
 * Her iki el sıkışma da AYNI event loop (istemci kanalının event loop'u) üzerinde, aralarında başka bir
 * G/Ç olayının işlenmesine izin vermeyecek şekilde art arda tamamlanır; bu sayede röle handler'ları
 * karşı taraf henüz hazır değilken bir çerçeve yazmaya çalışmaz (ayrıntı için sınıf sonundaki not yerine
 * bu dosyayı kullanan tarafa iletilecek özete bakılabilir).
 *
 * <p>permessage-deflate, tarayıcı önerdiğinde ve proje ayarı açıkken her bacakta AYRI anlaşılır ({@link WsDeflate}):
 * Harpoon gelen çerçeveyi açar, gideni kendi bağlamıyla sıkıştırır; röle, History, intercept ve kurallar her zaman
 * açık metni görür. Açılamayan bir çerçeve olduğu gibi iletilir, işaretlenir ve asla düzenlenmez. Ayar kapalıyken
 * eski davranış korunur (uzantı yok, allowExtensions=false).
 */
public final class WebSocketTunnel {

    /** Tek bir WS çerçevesinin taşıyabileceği en büyük yük (bellek koruması; RawHttp'in gösterim sınırıyla aynı mertebe). */
    private static final int MAX_FRAME_PAYLOAD = 8 * 1024 * 1024;
    private static final int MAX_CONTROL_FRAME_PAYLOAD = 125;
    private static final int HANDSHAKE_TIMEOUT_SECONDS = 15;
    private static final int FLUSH_TIMEOUT_SECONDS = 5;
    private static final WriteBufferWaterMark RELAY_WATER_MARK = new WriteBufferWaterMark(256 * 1024, 1024 * 1024);

    private static final AtomicLong NEXT_CONNECTION_ID = new AtomicLong(1);
    private static final AtomicLong NEXT_FRAME_ID = new AtomicLong(1);

    private static final ConcurrentHashMap<Long, Channel> CLIENT_CHANNELS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Long, Channel> TARGET_CHANNELS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Long, Consumer<WsFrame>> FRAME_SINKS = new ConcurrentHashMap<>();

    private WebSocketTunnel() {
    }

    /**
     * İstemciden gelen WS yükseltme isteğini hedefe karşı köprüler. Her şey try/catch ile sarılıdır;
     * herhangi bir aşamada hata olursa ilgili kanal(lar) sessizce kapatılır, tüm proxy çökmez.
     *
     * @return bu bağlantıya atanan benzersiz connectionId; kurulum en başta (senkron olarak) başarısız
     *         olursa 0L döner (0, hiçbir gerçek bağlantıya atanmaz; {@link #sendText} için no-op anlamına gelir).
     */
    public static long bridge(ChannelHandlerContext ctx, byte[] upgradeWire, String host, int port, boolean tls,
                               Consumer<WsFrame> onFrame, WebSocketInterceptManager intercept,
                               RewriteRules rewriteRules, ExtensionManager extensions, WebSocketSessionRules sessionRules) {
        return bridge(ctx, upgradeWire, host, port, tls, onFrame, intercept, rewriteRules, extensions, sessionRules, null);
    }

    public static long bridge(ChannelHandlerContext ctx, byte[] upgradeWire, String host, int port, boolean tls,
                               Consumer<WsFrame> onFrame, WebSocketInterceptManager intercept,
                               RewriteRules rewriteRules, ExtensionManager extensions, WebSocketSessionRules sessionRules,
                               Upstream upstream) {
        return bridge(ctx, upgradeWire, host, port, tls, onFrame, intercept, rewriteRules, extensions, sessionRules, upstream,
                answer -> { });
    }

    /**
     * @param onAnswer called exactly once with the target's answer to the upgrade request (its 101 or its refusal), or
     *                 with {@code null} when none came
     */
    static long bridge(ChannelHandlerContext ctx, byte[] upgradeWire, String host, int port, boolean tls,
                               Consumer<WsFrame> onFrame, WebSocketInterceptManager intercept,
                               RewriteRules rewriteRules, ExtensionManager extensions, WebSocketSessionRules sessionRules,
                               Upstream upstream, Consumer<byte[]> onAnswer) {
        FullHttpRequest clientReq;
        try {
            clientReq = RawHttp.parseRequest(upgradeWire);
        } catch (RuntimeException e) {
            onAnswer.accept(null);
            ctx.close();
            return 0L;
        }

        AtomicBoolean answerReported = new AtomicBoolean();
        Consumer<byte[]> answered = wire -> {
            if (answerReported.compareAndSet(false, true)) {
                onAnswer.accept(wire);
            }
        };
        // clientReq tam olarak bir kez serbest bırakılsın diye: birden fazla hata yolu aynı isteği
        // paylaşıyor (bkz. aşağıdaki çeşitli catch/listener dalları).
        AtomicBoolean reqReleased = new AtomicBoolean(false);
        Runnable releaseReq = () -> {
            answered.accept(null); // every way out ends here; no effect once the target has answered
            if (reqReleased.compareAndSet(false, true)) {
                clientReq.release();
            }
        };

        // Merkezi kapsam kapısı: tarayıcının WebSocket el sıkışması da proxy trafiğidir (BLOCK modunda yalnızca
        // "block out-of-scope proxy traffic" açıksa reddedilir). Reddedilirse hedefe hiç bağlanılmaz.
        ScopeGuard guard = upstream != null ? upstream.scopeGuard() : null;
        if (guard != null && !guard.check(ScopeGuard.Source.PROXY, host, port, null).allowed()) {
            releaseReq.run();
            ctx.close();
            return 0L;
        }
        // Kullanılamayan ya da http/1.1 sunmayan TLS profili: hedefe bağlanılmaz, neden tarayıcıya 502 ile iletilir
        // (pipeline içinde atılan bir istisna yalnızca kapalı kanal olarak görünürdü).
        String refused = tls && upstream != null ? upstream.tlsContexts().refusal(host, "http/1.1") : null;
        if (refused != null) {
            releaseReq.run();
            badGateway(ctx.channel(), refused);
            return 0L;
        }
        // Until the client has its answer (the target's refusal, a 101 or this 502), a failure is told to it, once.
        AtomicBoolean clientAnswered = new AtomicBoolean();
        Consumer<String> fail = reason -> {
            releaseReq.run();
            if (clientAnswered.compareAndSet(false, true)) {
                badGateway(ctx.channel(), "Harpoon proxy error: " + reason);
            }
        };

        try {
            String path = clientReq.uri();
            if (path == null || path.isEmpty()) {
                path = "/";
            }
            URI target = WebSocketHandshake.buildTargetUri(tls, host, port, path);

            // Hedefe karşı el sıkışmada, Netty'nin kendisinin ürettiği WS el sıkışma / hop-by-hop
            // başlıkları dışındaki TÜM başlıkları (Origin, Authorization, Cookie, User-Agent,
            // özel X-* başlıkları ve Rewrite Rules / Intercept düzenlemeleri dahil) taşıyoruz.
            DefaultHttpHeaders upstreamHeaders = new DefaultHttpHeaders();
            for (Map.Entry<String, String> h : clientReq.headers()) {
                if (!WebSocketHandshake.isHandshakeManagedHeader(h.getKey())) {
                    upstreamHeaders.add(h.getKey(), h.getValue());
                }
            }
            // Netty reads only the first line of a header on both legs: repeated lines become one list.
            for (var name : new CharSequence[] {HttpHeaderNames.SEC_WEBSOCKET_PROTOCOL, HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS}) {
                String all = WebSocketHandshake.joined(clientReq.headers(), name);
                if (all != null) {
                    clientReq.headers().set(name, all);
                }
            }
            String subprotocols = clientReq.headers().get(HttpHeaderNames.SEC_WEBSOCKET_PROTOCOL);
            // Tarayıcı permessage-deflate önerdiyse (normal tarayıcı davranışı) hedefe de biz öneririz; iki bacak ayrı anlaşılır.
            boolean deflate = upstream != null && upstream.webSocketDeflate()
                    && WsDeflate.offered(clientReq.headers().get(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS));
            var deflateOffer = deflate
                    ? WsDeflate.clientOffer(MAX_FRAME_PAYLOAD)
                    : null;
            if (deflateOffer != null) {
                upstreamHeaders.set(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS, WsDeflate.header(deflateOffer.newRequestData()));
            }

            long connectionId = NEXT_CONNECTION_ID.getAndIncrement();
            WebSocketClientHandshaker clientHandshaker = WebSocketClientHandshakerFactory.newHandshaker(
                    target, WebSocketVersion.V13, subprotocols, deflate, upstreamHeaders, MAX_FRAME_PAYLOAD,
                    true, false, -1, false, false); // Netty's defaults, except no generated Origin

            Channel clientChannel = ctx.channel();
            ProxyHandler proxyHandler = upstream != null ? upstream.newProxyHandler() : null;
            NetworkControls network = upstream != null ? upstream.network() : new NetworkControls(null);
            AtomicReference<ScheduledFuture<?>> handshakeTimeout = new AtomicReference<>();
            Runnable cancelHandshakeTimeout = () -> {
                ScheduledFuture<?> f = handshakeTimeout.getAndSet(null);
                if (f != null) {
                    f.cancel(false);
                }
            };
            Bootstrap bootstrap = new Bootstrap()
                    .group(clientChannel.eventLoop())
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 15_000)
                    .option(ChannelOption.WRITE_BUFFER_WATER_MARK, RELAY_WATER_MARK)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) throws Exception {
                            var p = ch.pipeline();
                            network.shape(p);
                            if (proxyHandler != null) {
                                p.addLast(proxyHandler);
                            }
                            if (tls) {
                                p.addLast(WebSocketHandshake.tls(upstream, ch, host, port));
                            }
                            p.addLast(new HttpClientCodec(RawHttp.responseDecoderConfig(8192), false, false));
                            // As for any other response: a refusal can carry a whole error page.
                            p.addLast(new Upstream.ResponseAggregator(HttpMethod.GET));
                            p.addLast(new SimpleChannelInboundHandler<FullHttpResponse>() {
                                @Override
                                protected void channelRead0(ChannelHandlerContext targetCtx, FullHttpResponse res) {
                                    cancelHandshakeTimeout.run();
                                    answered.accept(res.decoderResult().isFailure() ? null : RawHttp.toWire(res));
                                    if (res.status().code() != 101) {
                                        // Hedef yükseltmeyi reddetti (ör. 401/403/404): HTTP yanıtını istemciye ilet.
                                        releaseReq.run();
                                        clientAnswered.set(true);
                                        if (clientChannel.isActive()) {
                                            FullHttpResponse relay = res.retainedDuplicate();
                                            relay.headers().set(HttpHeaderNames.CONNECTION, "close");
                                            clientChannel.writeAndFlush(relay).addListener(ChannelFutureListener.CLOSE);
                                        }
                                        targetCtx.close();
                                        return;
                                    }
                                    try {
                                        clientHandshaker.finishHandshake(targetCtx.channel(), res);
                                        if (deflateOffer != null) {
                                            var ext = WsDeflate.acceptClient(deflateOffer,
                                                    WebSocketHandshake.joined(res.headers(), HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS));
                                            if (ext != null) WsDeflate.install(targetCtx.pipeline(), ext.newExtensionEncoder(), ext.newExtensionDecoder());
                                        }
                                    } catch (RuntimeException e) {
                                        fail.accept("the target's WebSocket handshake is not valid: " + e.getMessage());
                                        targetCtx.close();
                                        return;
                                    }
                                    clientAnswered.set(true);
                                    // Geçici el sıkışma-yanıtı dinleyicisi işini bitirdi, kendini çıkar.
                                    targetCtx.pipeline().remove(targetCtx.name());
                                    armBridge(ctx, targetCtx.channel(), clientHandshaker, clientReq,
                                            connectionId, host, port, tls, onFrame, intercept, rewriteRules, extensions, sessionRules, releaseReq, deflate);
                                }

                                @Override
                                public void channelInactive(ChannelHandlerContext targetCtx) throws Exception {
                                    cancelHandshakeTimeout.run();
                                    fail.accept("the target closed the connection before it answered the WebSocket handshake");
                                    super.channelInactive(targetCtx);
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext targetCtx, Throwable cause) {
                                    cancelHandshakeTimeout.run();
                                    fail.accept(describe(cause));
                                    targetCtx.close();
                                }
                            });
                        }
                    });
            ChannelFuture connectFuture = network.connect(bootstrap, host, port, proxyHandler != null);
            connectFuture.addListener(f -> {
                if (!f.isSuccess()) {
                    fail.accept(describe(f.cause()));
                    return;
                }
                Channel targetChannel = ((ChannelFuture) f).channel();
                handshakeTimeout.set(targetChannel.eventLoop().schedule(() -> {
                    fail.accept("the target did not answer the WebSocket handshake within " + HANDSHAKE_TIMEOUT_SECONDS + " s");
                    targetChannel.close();
                }, HANDSHAKE_TIMEOUT_SECONDS, TimeUnit.SECONDS));
                Runnable startHandshake = () -> {
                    try {
                        clientHandshaker.handshake(targetChannel);
                    } catch (RuntimeException e) {
                        cancelHandshakeTimeout.run();
                        fail.accept(describe(e));
                        targetChannel.close();
                    }
                };
                if (proxyHandler != null) {
                    proxyHandler.connectFuture().addListener(pf -> {
                        if (!pf.isSuccess()) {
                            cancelHandshakeTimeout.run();
                            fail.accept(describe(pf.cause()));
                            targetChannel.close();
                            return;
                        }
                        startHandshake.run();
                    });
                } else {
                    startHandshake.run();
                }
            });

            return connectionId;
        } catch (RuntimeException e) {
            fail.accept(describe(e));
            return 0L;
        }
    }

    private static String describe(Throwable cause) {
        return cause.getClass().getSimpleName() + ": " + cause.getMessage();
    }

    /** Answers a client whose upgrade request got nowhere; the connection ends with the answer. */
    private static void badGateway(Channel client, String reason) {
        byte[] text = (reason + "\n").getBytes(StandardCharsets.UTF_8);
        FullHttpResponse res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.BAD_GATEWAY,
                Unpooled.wrappedBuffer(text));
        res.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8")
                .setInt(HttpHeaderNames.CONTENT_LENGTH, text.length).set(HttpHeaderNames.CONNECTION, "close");
        client.writeAndFlush(res).addListener(ChannelFutureListener.CLOSE);
    }

    /**
     * Elle (UI'den) tek bir metin çerçevesi enjekte eder. Bağlantı yoksa/kapandıysa sessizce no-op.
     *
     * @param direction "C2S" hedefe (sunucuya) yazar, "S2C" istemciye (tarayıcıya) yazar.
     */
    public static void sendText(long connectionId, String direction, String text) {
        try {
            Channel dest = "C2S".equals(direction) ? TARGET_CHANNELS.get(connectionId) : CLIENT_CHANNELS.get(connectionId);
            if (dest == null || !dest.isActive()) {
                return;
            }
            dest.writeAndFlush(new TextWebSocketFrame(text));
            Consumer<WsFrame> sink = FRAME_SINKS.get(connectionId);
            if (sink != null) {
                byte[] payload = text.getBytes(StandardCharsets.UTF_8);
                sink.accept(new WsFrame(NEXT_FRAME_ID.getAndIncrement(), connectionId, System.currentTimeMillis(),
                        direction, "TEXT", payload));
            }
        } catch (RuntimeException e) {
            // elle gönderim başarısız oldu: sessizce yut, proxy/arayüz çökmesin
        }
    }

    /**
     * Hedefle el sıkışma tamamlandıktan sonra çağrılır: istemciye 101 yanıtını yazar, her iki pipeline'ı
     * da ham WS röle handler'ı ile donatır ve bağlantıyı haritalara kaydeder. Hedef el sıkışmasının
     * başarıyla tamamlanmasından bu noktaya, sonra da istemci el sıkışmasının (senkron) kurulumuna kadar
     * her şey AYNI event loop görevinde, araya başka bir G/Ç olayı giremeden akar — bu yüzden röle
     * handler'ları eklendiğinde karşı taraf da zaten hazırdır (yarış durumu yoktur).
     */
    private static void armBridge(ChannelHandlerContext clientCtx, Channel targetChannel,
                                   WebSocketClientHandshaker clientHandshaker, FullHttpRequest clientReq,
                                   long connectionId, String host, int port, boolean tls, Consumer<WsFrame> onFrame,
                                   WebSocketInterceptManager intercept, RewriteRules rewriteRules,
                                   ExtensionManager extensions, WebSocketSessionRules sessionRules, Runnable releaseReq,
                                   boolean deflate) {
        Channel clientChannel = clientCtx.channel();
        if (!clientChannel.isActive()) {
            // Hedef el sıkışması biterken istemci bağlantıyı zaten kesmiş: hedefi de kapat, çık.
            releaseReq.run();
            targetChannel.close();
            return;
        }
        try {
            // Hedefin kabul ettiği alt protokolü istemciye de yansıt (tutarlılık için).
            String acceptedSubprotocol = clientHandshaker.actualSubprotocol();
            // Tarayıcı bacağı hedeften bağımsız anlaşılır: Harpoon tarayıcıya karşı sunucudur.
            var serverDeflate = deflate
                    ? WsDeflate.negotiateServer(clientReq.headers().get(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS), MAX_FRAME_PAYLOAD)
                    : null;
            WebSocketServerHandshaker serverHandshaker = new WebSocketServerHandshakerFactory(
                    clientHandshaker.uri().toString(), acceptedSubprotocol, serverDeflate != null, MAX_FRAME_PAYLOAD)
                    .newHandshaker(clientReq);
            if (serverHandshaker == null) {
                WebSocketServerHandshakerFactory.sendUnsupportedVersionResponse(clientChannel);
                releaseReq.run();
                targetChannel.close();
                clientChannel.close();
                return;
            }

            // ProxyServer'ın bu isteği ilk karşılayan handler'ını çıkar (Netty'nin kendi
            // WebSocketServerProtocolHandshakeHandler'ının da yaptığı gibi: handshake() çağrılmadan önce).
            clientCtx.pipeline().remove(clientCtx.name());
            ChannelFuture handshakeWrite;
            try {
                // handshake(): aggregator'ı kaldırır, wsdecoder/wsencoder'ı eski HTTP kod'dan önce ekler,
                // 101 yanıtını yazar, yazma başarıyla bitince eski HTTP kod'u kaldırır (hepsi Netty içinde).
                if (serverDeflate == null) {
                    handshakeWrite = serverHandshaker.handshake(clientChannel, clientReq);
                } else {
                    var answer = new DefaultHttpHeaders().set(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS, WsDeflate.header(serverDeflate.newReponseData()));
                    handshakeWrite = serverHandshaker.handshake(clientChannel, clientReq, answer, clientChannel.newPromise());
                    WsDeflate.install(clientChannel.pipeline(), serverDeflate.newExtensionEncoder(), serverDeflate.newExtensionDecoder());
                }
            } finally {
                releaseReq.run();
            }

            clientChannel.config().setWriteBufferWaterMark(RELAY_WATER_MARK);
            WsRelayHandler s2c = new WsRelayHandler(connectionId, "S2C", clientChannel, onFrame, intercept, rewriteRules, extensions, sessionRules, host, port, tls);
            WsRelayHandler c2s = new WsRelayHandler(connectionId, "C2S", targetChannel, onFrame, intercept, rewriteRules, extensions, sessionRules, host, port, tls);
            s2c.opposite = c2s;
            c2s.opposite = s2c;
            targetChannel.pipeline().addLast(s2c);
            clientChannel.pipeline().addLast(c2s);

            CLIENT_CHANNELS.put(connectionId, clientChannel);
            TARGET_CHANNELS.put(connectionId, targetChannel);
            FRAME_SINKS.put(connectionId, onFrame);

            clientChannel.closeFuture().addListener(f -> {
                cleanup(connectionId);
                sessionRules.clearConnection(connectionId);
                closeWhenFlushed(targetChannel);
            });
            targetChannel.closeFuture().addListener(f -> {
                cleanup(connectionId);
                sessionRules.clearConnection(connectionId);
                closeWhenFlushed(clientChannel);
            });
            handshakeWrite.addListener(f -> {
                if (!f.isSuccess()) {
                    cleanup(connectionId);
                    targetChannel.close();
                    clientChannel.close();
                }
            });
        } catch (RuntimeException e) {
            // releaseReq zaten çalıştıysa (çoğu durumda öyledir) bu çağrı no-op'tur; yukarıdaki
            // try bloğunun en başında (handshaker kurulumu sırasında) bir istisna olması ihtimaline
            // karşı burada da çağırmak clientReq'in kesinlikle serbest kalmasını garantiler.
            releaseReq.run();
            cleanup(connectionId);
            targetChannel.close();
            clientChannel.close();
        }
    }

    /**
     * Closes {@code ch} once everything written to it has been sent, so the frames before a close frame are not lost;
     * a peer that no longer reads keeps the connection for {@link #FLUSH_TIMEOUT_SECONDS} at most.
     */
    private static void closeWhenFlushed(Channel ch) {
        if (!ch.isActive()) {
            return;
        }
        try {
            ScheduledFuture<?> limit = ch.eventLoop().schedule(() -> ch.close(), FLUSH_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            ch.closeFuture().addListener(f -> limit.cancel(false));
        } catch (java.util.concurrent.RejectedExecutionException shuttingDown) {
            ch.close();
            return;
        }
        ch.config().setAutoRead(false);
        ch.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(ChannelFutureListener.CLOSE);
    }

    private static void cleanup(long connectionId) {
        CLIENT_CHANNELS.remove(connectionId);
        TARGET_CHANNELS.remove(connectionId);
        FRAME_SINKS.remove(connectionId);
    }

    private static String opcodeName(WebSocketFrame frame) {
        if (frame instanceof TextWebSocketFrame) {
            return "TEXT";
        }
        if (frame instanceof BinaryWebSocketFrame) {
            return "BINARY";
        }
        if (frame instanceof PingWebSocketFrame) {
            return "PING";
        }
        if (frame instanceof PongWebSocketFrame) {
            return "PONG";
        }
        if (frame instanceof CloseWebSocketFrame) {
            return "CLOSE";
        }
        // ContinuationWebSocketFrame (parçalı/fragmented mesajların ara ya da son parçası): WsFrame'in
        // sabit beş tipine girmiyor; röle bunu aynen ilettiği için işlevsel bir etkisi yok, ama UI'de
        // görüntüleme amacıyla BINARY'e düşürülür (yalnızca etiket yanlış olabilir, veri kaybı olmaz).
        return "BINARY";
    }

    /**
     * WebSocket veri frame'inin payload'una mevcut Rewrite Rules kurallarını uygular. C2S yönü
     * request, S2C yönü response hedefli kuralları kullanır; geçerli UTF-8 metin frame'leri UTF-8
     * olarak eşleştirilip kodlanırken ikili payload'lar ISO-8859-1 bayt eşlemesiyle güvenle taşınır.
     */
    public static byte[] applyFrameRewrite(RewriteRules rules, String direction, byte[] payload) {
        if (rules == null || payload == null || payload.length == 0) {
            return payload;
        }
        return "C2S".equals(direction)
                ? rules.applyRequestUtf8IfValid(payload)
                : rules.applyResponseUtf8IfValid(payload);
    }

    private static boolean isDataFrame(WebSocketFrame frame) {
        return frame instanceof TextWebSocketFrame || frame instanceof BinaryWebSocketFrame
                || frame instanceof ContinuationWebSocketFrame;
    }

    private static boolean isPingOrPong(WebSocketFrame frame) {
        return frame instanceof PingWebSocketFrame || frame instanceof PongWebSocketFrame;
    }

    /**
     * Bir yöndeki WS çerçevelerini karşı kanala aktarır ve her çerçeveyi {@code onFrame} ile bildirir.
     * Her iki yönde de ayrı bir örneği pipeline'a eklenir (biri istemci tarafında, biri hedef tarafında).
     */
    private static final class WsRelayHandler extends SimpleChannelInboundHandler<WebSocketFrame> {
        private record PendingFrame(WebSocketFrame frame, String opcode, byte[] payload, boolean undecoded) {
            PendingFrame(WebSocketFrame frame, String opcode, byte[] payload) { this(frame, opcode, payload, false); }
        }

        private final long connectionId;
        private final String direction;
        private final Channel peer;
        private final Consumer<WsFrame> onFrame;
        private final WebSocketInterceptManager intercept;
        private final RewriteRules rewriteRules;
        private final ExtensionManager extensions;
        private final WebSocketSessionRules sessionRules;
        private final String host;
        private final int port;
        private final boolean tls;
        /** Aynı TCP okumasında birden fazla frame çözüldüğünde ya da intercept açık/kapalı geçişi
         *  sırasında sıranın bozulmaması için bu yöndeki frame'ler tek kuyruktan sırayla işlenir
         *  (yalnızca bu kanalın Netty event loop thread'inde erişilir). */
        private final ArrayDeque<PendingFrame> queue = new ArrayDeque<>();
        /** Henüz işlenmemiş (bir önceki çerçevenin eklenti sonucunu bekleyen) ham çerçeveler; yalnızca event loop'ta. */
        private final ArrayDeque<WebSocketFrame> inbound = new ArrayDeque<>();
        private boolean awaitingExtension;
        private ChannelHandlerContext selfCtx;
        private WsRelayHandler opposite;
        private boolean waitingDecision;
        private boolean closeSentToPeer;
        private String fragmentedOpcode = "BINARY";

        WsRelayHandler(long connectionId, String direction, Channel peer, Consumer<WsFrame> onFrame,
                       WebSocketInterceptManager intercept, RewriteRules rewriteRules, ExtensionManager extensions,
                       WebSocketSessionRules sessionRules, String host, int port, boolean tls) {
            this.connectionId = connectionId;
            this.direction = direction;
            this.peer = peer;
            this.onFrame = onFrame;
            this.intercept = intercept;
            this.rewriteRules = rewriteRules;
            this.extensions = extensions;
            this.sessionRules = sessionRules;
            this.host = host;
            this.port = port;
            this.tls = tls;
        }

        @Override
        public void handlerAdded(ChannelHandlerContext ctx) {
            this.selfCtx = ctx;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, WebSocketFrame frame) {
            inbound.add(frame.retain());
            pump(ctx);
            updateAutoRead(ctx);
        }

        /** Gelen çerçeveleri sırayla işler; biri eklenti sonucunu beklerken sonrakiler {@code inbound}'da kalır. */
        private void pump(ChannelHandlerContext ctx) {
            while (!awaitingExtension && !inbound.isEmpty()) {
                process(ctx, inbound.poll());
            }
        }

        /** {@code frame}'in sahipliği buraya geçer (bir retain); kuyruğa girer ya da serbest bırakılır. */
        private void process(ChannelHandlerContext ctx, WebSocketFrame frame) {
            byte[] originalPayload = ByteBufUtil.getBytes(frame.content());
            String opcode = resolveOpcode(frame);
            if (WsDeflate.undecoded(ctx, frame)) {
                // Açılamayan permessage-deflate verisi: olduğu gibi iletilir, hiçbir kural/eklenti/intercept dokunmaz.
                queue.add(new PendingFrame(frame, opcode + " (compressed, could not decompress: passed through unchanged)", originalPayload, true));
                drainQueue(ctx);
                return;
            }
            if (!isDataFrame(frame)) {
                byte[] payload = isPingOrPong(frame) && originalPayload.length > MAX_CONTROL_FRAME_PAYLOAD
                        ? Arrays.copyOf(originalPayload, MAX_CONTROL_FRAME_PAYLOAD) : originalPayload;
                enqueue(ctx, frame, opcode, originalPayload, payload);
                return;
            }
            byte[] rewritten = applyFrameRewrite(rewriteRules, direction, originalPayload);
            // Eklentiler kendi havuzlarında, süre sınırıyla çalışır; bu event loop sonucu BEKLEMEZ. Çerçeve sırası
            // için sonuç gelene kadar bu yönün sonraki çerçeveleri inbound'da tutulur ve okuma duraklatılır.
            CompletableFuture<byte[]> ext = extensions.applyWebSocketFrameAsync(new ExtensionContext.Flow("S2C".equals(direction)
                            ? ExtensionContext.Direction.WS_SERVER_TO_CLIENT : ExtensionContext.Direction.WS_CLIENT_TO_SERVER,
                    host, port, tls, "", connectionId), opcode, rewritten);
            if (ext.isDone()) {   // etkin eklenti yok (ya da sonuç hazır): aynı iş parçacığında hemen devam
                byte[] r = ext.isCompletedExceptionally() ? null : ext.getNow(null);
                afterExtensions(ctx, frame, opcode, originalPayload, r == null ? rewritten : r);
                return;
            }
            awaitingExtension = true;
            ctx.channel().config().setAutoRead(false);
            ext.whenComplete((r, err) -> {
                try {
                    ctx.executor().execute(() -> {
                        awaitingExtension = false;
                        afterExtensions(ctx, frame, opcode, originalPayload, err != null || r == null ? rewritten : r);
                        pump(ctx);
                        updateAutoRead(ctx);
                    });
                } catch (java.util.concurrent.RejectedExecutionException shuttingDown) {
                    frame.release();
                }
            });
        }

        private void afterExtensions(ChannelHandlerContext ctx, WebSocketFrame frame, String opcode, byte[] originalPayload, byte[] payload) {
            if ("S2C".equals(direction)) {
                sessionRules.onServerFrame(connectionId, host, port, tls, payload);
            } else {
                payload = sessionRules.applyClientFrame(connectionId, payload);
            }
            enqueue(ctx, frame, opcode, originalPayload, payload);
        }

        private void enqueue(ChannelHandlerContext ctx, WebSocketFrame frame, String opcode, byte[] originalPayload, byte[] payload) {
            WebSocketFrame out = frame;
            if (payload != originalPayload) {
                out = frame.replace(Unpooled.wrappedBuffer(payload));
                frame.release();
            }
            queue.add(new PendingFrame(out, opcode, payload));
            drainQueue(ctx);
        }

        private String resolveOpcode(WebSocketFrame frame) {
            if (frame instanceof TextWebSocketFrame) {
                if (!frame.isFinalFragment()) {
                    fragmentedOpcode = "TEXT";
                }
                return "TEXT";
            }
            if (frame instanceof BinaryWebSocketFrame) {
                if (!frame.isFinalFragment()) {
                    fragmentedOpcode = "BINARY";
                }
                return "BINARY";
            }
            if (frame instanceof ContinuationWebSocketFrame) {
                String current = fragmentedOpcode;
                if (frame.isFinalFragment()) {
                    fragmentedOpcode = "BINARY";
                }
                return current;
            }
            return opcodeName(frame);
        }

        private void emitHistory(String opcode, byte[] payload) {
            if (onFrame != null) {
                onFrame.accept(new WsFrame(NEXT_FRAME_ID.getAndIncrement(), connectionId,
                        System.currentTimeMillis(), direction, opcode, payload));
            }
        }

        private void drainQueue(ChannelHandlerContext ctx) {
            while (!waitingDecision && !queue.isEmpty()) {
                PendingFrame next = queue.poll();
                if (next.frame() instanceof CloseWebSocketFrame) {
                    closeSentToPeer = true;
                    emitHistory(next.opcode(), next.payload());
                    boolean handshakeDone = opposite != null && opposite.closeSentToPeer;
                    if (peer.isActive()) {
                        peer.writeAndFlush(next.frame());
                        if (handshakeDone) {
                            closeWhenFlushed(peer);
                            closeWhenFlushed(ctx.channel());
                        } else {
                            // Karşı tarafın RFC 6455 Close yanıtını göndermesine fırsat tanı; yanıt gelmezse 2 sn sonra kapat.
                            ctx.channel().config().setAutoRead(false);
                            ctx.executor().schedule(() -> {
                                closeWhenFlushed(peer);
                                closeWhenFlushed(ctx.channel());
                            }, 2, TimeUnit.SECONDS);
                        }
                    } else {
                        next.frame().release();
                        ctx.close();
                    }
                    releaseRemainingQueue();
                    return;
                }
                // Ping/Pong kalp atışı frame'leri intercept kuyruğunda tutulmaz (zaman aşımını önler).
                if (!intercept.isEnabled() || isPingOrPong(next.frame()) || next.undecoded()) {
                    emitHistory(next.opcode(), next.payload());
                    if (peer.isActive()) {
                        peer.writeAndFlush(next.frame());
                    } else {
                        next.frame().release();
                    }
                    continue;
                }
                waitingDecision = true;
                ctx.channel().config().setAutoRead(false);
                intercept.submit(connectionId, direction, next.opcode(), next.payload()).whenComplete((edited, error) ->
                        ctx.executor().execute(() -> {
                            try {
                                if (error == null && edited != null) {
                                    emitHistory(next.opcode(), edited);
                                    if (peer.isActive()) {
                                        peer.writeAndFlush(next.frame().replace(Unpooled.wrappedBuffer(edited)));
                                    }
                                }
                            } finally {
                                next.frame().release();
                                waitingDecision = false;
                                drainQueue(ctx);
                                updateAutoRead(ctx);
                            }
                        }));
            }
        }

        @Override
        public void channelWritabilityChanged(ChannelHandlerContext ctx) throws Exception {
            if (opposite != null && opposite.selfCtx != null) {
                ChannelHandlerContext oppCtx = opposite.selfCtx;
                if (oppCtx.executor().inEventLoop()) {
                    opposite.updateAutoRead(oppCtx);
                } else {
                    oppCtx.executor().execute(() -> opposite.updateAutoRead(oppCtx));
                }
            }
            super.channelWritabilityChanged(ctx);
        }

        private void updateAutoRead(ChannelHandlerContext ctx) {
            if (ctx.channel().isActive() && !closeSentToPeer) {
                boolean shouldRead = !waitingDecision && !awaitingExtension && queue.isEmpty() && inbound.isEmpty() && (!peer.isActive() || peer.isWritable());
                if (ctx.channel().config().isAutoRead() != shouldRead) {
                    ctx.channel().config().setAutoRead(shouldRead);
                }
            }
        }

        private void releaseRemainingQueue() {
            PendingFrame pending;
            while ((pending = queue.poll()) != null) {
                pending.frame().release();
            }
            WebSocketFrame raw;
            while ((raw = inbound.poll()) != null) {
                raw.release();
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            // Düzgün WS kapanışı dışındaki her durum (ani TCP kopması, hata vb.) için son güvenlik ağı:
            // bu taraf hangi sebeple kapanmış olursa olsun karşı tarafı da kapat, kayıtları temizle.
            releaseRemainingQueue();
            cleanup(connectionId);
            closeWhenFlushed(peer);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            ctx.close();
        }
    }
}
