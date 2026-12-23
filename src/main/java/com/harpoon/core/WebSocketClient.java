package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.websocketx.*;
import io.netty.util.AttributeKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** One explicit replay connection. No reconnect loops or automatic sequence sends. */
public final class WebSocketClient implements AutoCloseable {
    /** Opcode of a synthetic log row (direction "INFO"): Harpoon's note on why a connection ended, never a frame to send, save or compose. */
    public static final String NOTICE = "NOTICE";
    private static final AttributeKey<Boolean> CLOSE_SEEN = AttributeKey.valueOf("harpoon.replay.closeSeen");
    private static final long SEND_INTERVAL = TimeUnit.MILLISECONDS.toNanos(50);
    private final EventLoopGroup group;
    private final Upstream upstream;
    private final Consumer<WsFrame> receive;
    private final AtomicLong ids = new AtomicLong();
    private Channel channel;
    private WsSession target;
    private CompletableFuture<Void> opening, sequence;
    private long lastSend, lastConnect;
    private boolean closed;
    public WebSocketClient(EventLoopGroup group, Upstream upstream, Consumer<WsFrame> receive) {
        this.group = group; this.upstream = upstream; this.receive = receive;
    }
    private void checkScope(WsSession session) {
        var guard = upstream.scopeGuard();
        if (guard != null) {
            var decision = guard.check(ScopeGuard.Source.REQUESTER, session.host(), session.port(), null);
            if (!decision.allowed()) throw new ScopeGuard.BlockedException(decision);
        }
    }
    public synchronized boolean connected() { return channel != null && channel.isActive() && opening != null && opening.isDone() && !opening.isCompletedExceptionally(); }
    public synchronized CompletableFuture<Void> connect(WsSession session) {
        if (closed) return CompletableFuture.failedFuture(new IllegalStateException("Workspace closed"));
        try { checkScope(session); } catch (RuntimeException ex) { return CompletableFuture.failedFuture(ex); }
        if (System.nanoTime() - lastConnect < TimeUnit.MILLISECONDS.toNanos(250)) return CompletableFuture.failedFuture(new IllegalStateException("Wait 250 ms between connections"));
        lastConnect = System.nanoTime(); disconnect(); target = session;
        CompletableFuture<Void> ready = new CompletableFuture<>(); opening = ready;
        FullHttpRequest request;
        try { request = RawHttp.parseRequest(session.handshake()); }
        catch (RuntimeException ex) { ready.completeExceptionally(new IllegalArgumentException("Invalid WebSocket handshake")); return ready; }
        final WebSocketClientHandshaker handshaker;
        try {
            if (!request.method().equals(HttpMethod.GET) || !request.uri().startsWith("/") || request.uri().startsWith("//") || request.content().isReadable())
                throw new IllegalArgumentException("Handshake must be a body-free origin-form GET");
            var headers = new DefaultHttpHeaders();
            for (var header : request.headers()) if (!WebSocketHandshake.isHandshakeManagedHeader(header.getKey()) && !HttpHeaderNames.CONTENT_LENGTH.contentEqualsIgnoreCase(header.getKey())) headers.add(header.getKey(),header.getValue());
            handshaker = WebSocketClientHandshakerFactory.newHandshaker(WebSocketHandshake.buildTargetUri(session.tls(),session.host(),session.port(),request.uri()),
                    WebSocketVersion.V13,WebSocketHandshake.joined(request.headers(),HttpHeaderNames.SEC_WEBSOCKET_PROTOCOL),false,headers,WsSession.MAX_PAYLOAD,
                    true,false,-1,false,false); // Netty's defaults, except no generated Origin: a handshake without one goes out without one
        } catch (RuntimeException ex) { request.release(); ready.completeExceptionally(new IllegalArgumentException("Invalid WebSocket handshake")); return ready; }
        request.release();
        // Kullanılamayan ya da http/1.1 sunmayan TLS profili bağlanmadan bildirilir (pipeline içindeki istisna kaybolurdu).
        String refused = session.tls() ? upstream.tlsContexts().refusal(session.host(), "http/1.1") : null;
        if (refused != null) { ready.completeExceptionally(new TlsContexts.IOExceptionForTls(refused)); return ready; }
        var proxy = upstream.newProxyHandler();
        var bootstrap = new Bootstrap().group(group).channel(NioSocketChannel.class).option(ChannelOption.CONNECT_TIMEOUT_MILLIS,15000)
            .option(ChannelOption.WRITE_BUFFER_WATER_MARK,new WriteBufferWaterMark(64*1024,1024*1024))
            .handler(new ChannelInitializer<SocketChannel>() {
                @Override protected void initChannel(SocketChannel ch) throws Exception {
                    upstream.network().shape(ch.pipeline());
                    if (proxy != null) ch.pipeline().addLast(proxy);
                    if (session.tls()) ch.pipeline().addLast(WebSocketHandshake.tls(upstream,ch,session.host(),session.port()));
                    ch.pipeline().addLast(new HttpClientCodec(RawHttp.responseDecoderConfig(8192),false,false),new HttpObjectAggregator(65536),new SimpleChannelInboundHandler<Object>() {
                        @Override protected void channelRead0(ChannelHandlerContext ctx,Object object) {
                            if (!handshaker.isHandshakeComplete()) {
                                if (!(object instanceof FullHttpResponse response)) { fail(ctx,new IOException("Invalid handshake response")); return; }
                                try { handshaker.finishHandshake(ctx.channel(),response); ready.complete(null); }
                                catch (RuntimeException ex) { fail(ctx,new IOException("WebSocket upgrade rejected; check headers and authentication")); }
                                return;
                            }
                            if (object instanceof WebSocketFrame frame) {
                                String opcode = opcode(frame); byte[] payload=ByteBufUtil.getBytes(frame.content());
                                emit("S2C",opcode,payload);
                                if (frame instanceof PingWebSocketFrame) {
                                    ctx.writeAndFlush(new PongWebSocketFrame(frame.content().retainedDuplicate())); emit("C2S","PONG",payload);
                                }
                                if (frame instanceof CloseWebSocketFrame) {
                                    // The answer to our own close frame ends the connection; it is not answered again.
                                    if (Boolean.TRUE.equals(ctx.channel().attr(CLOSE_SEEN).getAndSet(Boolean.TRUE))) { ctx.close(); return; }
                                    emit("C2S","CLOSE",payload);
                                    ctx.writeAndFlush(frame.retainedDuplicate()).addListener(ChannelFutureListener.CLOSE);
                                }
                            }
                        }
                        private boolean explained; private String error;
                        private void fail(ChannelHandlerContext ctx,Throwable ex) { ready.completeExceptionally(ex);ctx.close(); }
                        @Override public void channelInactive(ChannelHandlerContext ctx) {
                            ready.completeExceptionally(handshakeError(session,new IOException("WebSocket connection closed"))); boolean ours;
                            synchronized(WebSocketClient.this) { ours = channel == ctx.channel(); if(ours) cancelSequence(); }
                            // Disconnect/reconnect clear `channel` first, so only an end the user did not ask for is explained here.
                            if (ours && handshaker.isHandshakeComplete() && !explained && ctx.channel().attr(CLOSE_SEEN).get() == null)
                                notice("Connection dropped without a close frame (1006)" + (error == null ? "" : " after " + error));
                        }
                        @Override public void exceptionCaught(ChannelHandlerContext ctx,Throwable ex) {
                            if (!handshaker.isHandshakeComplete()) { fail(ctx,session.tls()?upstream.tlsContexts().failure(session.host(),ex):new IOException("WebSocket connection failed ("+ex.getClass().getSimpleName()+")")); return; }
                            // After the upgrade the reason is shown in the log; Netty's decoder has already answered a violation with its own close frame.
                            if (ex instanceof CorruptedWebSocketFrameException bad) { if (!explained) { explained = true; notice("Protocol error from server: " + clean(String.valueOf(bad.getMessage())) + "; connection closed (" + bad.closeStatus().code() + ")"); } }
                            else if (error == null) error = clean(ex.getClass().getSimpleName() + (ex.getMessage() == null ? "" : ": " + ex.getMessage()));
                            ctx.close();
                        }
                    });
                }
            });
        var future = upstream.network().connect(bootstrap,session.host(),session.port(),proxy != null);
        channel = future.channel();
        var timeout = future.channel().eventLoop().schedule(() -> ready.completeExceptionally(handshakeError(session,new TimeoutException("WebSocket handshake timed out"))),15,TimeUnit.SECONDS);
        ready.whenComplete((v,error) -> { timeout.cancel(false); if (error != null) future.channel().close(); });
        future.addListener(connected -> {
            if (!connected.isSuccess()) { ready.completeExceptionally(session.tls()?upstream.tlsContexts().failure(session.host(),connected.cause()):new IOException("WebSocket connect failed")); return; }
            if (ready.isDone()) { future.channel().close(); return; }
            Runnable handshake = () -> handshaker.handshake(future.channel()).addListener(sent -> { if (!sent.isSuccess()) ready.completeExceptionally(handshakeError(session,sent.cause())); });
            if (proxy == null) handshake.run(); else proxy.connectFuture().addListener(tunnel -> { if (tunnel.isSuccess()) handshake.run(); else ready.completeExceptionally(handshakeError(session,new IOException("Upstream proxy connection failed"))); });
        });
        return ready;
    }
    public synchronized CompletableFuture<Void> send(WsSession.Message message) {
        if (!connected()) return CompletableFuture.failedFuture(new IllegalStateException("Connect first"));
        try { checkScope(target); } catch (RuntimeException ex) { return CompletableFuture.failedFuture(ex); }
        long now = System.nanoTime();
        if (now-lastSend < SEND_INTERVAL) return CompletableFuture.failedFuture(new IllegalStateException("Maximum send rate is 20 frames/second"));
        if (!channel.isWritable()) return CompletableFuture.failedFuture(new IllegalStateException("WebSocket write buffer is full"));
        lastSend = now;
        WebSocketFrame frame = switch(message.opcode()) {
            case "TEXT" -> new TextWebSocketFrame(Unpooled.wrappedBuffer(message.payload()));
            case "BINARY" -> new BinaryWebSocketFrame(Unpooled.wrappedBuffer(message.payload()));
            case "PING" -> new PingWebSocketFrame(Unpooled.wrappedBuffer(message.payload()));
            case "PONG" -> new PongWebSocketFrame(Unpooled.wrappedBuffer(message.payload()));
            case "CLOSE" -> new CloseWebSocketFrame(true,0,Unpooled.wrappedBuffer(message.payload()));
            default -> throw new IllegalArgumentException("Unsupported opcode");
        };
        CompletableFuture<Void> result = new CompletableFuture<>(); Channel out = channel;
        // Written on the event loop: added from here, the listener could run after the answer has been read, which then
        // looked like a close by the server and was answered with a second close frame.
        out.eventLoop().execute(() -> out.writeAndFlush(frame).addListener(sent -> {
            if (sent.isSuccess()) { if (message.opcode().equals("CLOSE")) out.attr(CLOSE_SEEN).set(Boolean.TRUE); emit("C2S",message.opcode(),message.payload());result.complete(null); }
            else result.completeExceptionally(new IOException("WebSocket frame send failed"));
        }));
        return result.orTimeout(15,TimeUnit.SECONDS);
    }
    public synchronized CompletableFuture<Void> sequence(List<WsSession.Message> messages) {
        if (sequence != null && !sequence.isDone()) return CompletableFuture.failedFuture(new IllegalStateException("A sequence is already running"));
        List<WsSession.Message> snapshot = List.copyOf(messages);
        if (snapshot.size() > 1000 || snapshot.stream().mapToLong(m -> m.payload().length).sum() > 4 * 1024 * 1024) return CompletableFuture.failedFuture(new IllegalArgumentException("Sequence exceeds 1000 frames or 4 MiB"));
        CompletableFuture<Void> result = new CompletableFuture<>(); sequence=result;
        Thread worker = Thread.ofVirtual().name("websocket-replay-sequence").start(() -> {
            try {
                for (var message:snapshot) {
                    Thread.sleep(Math.max(50,message.delayMillis()));
                    CompletableFuture<Void> sent;
                    // A step that lands inside the limiter window (e.g. right after a manual send) waits for it instead of failing;
                    // send() still re-checks connection and scope when the frame really goes out.
                    while (true) {
                        long wait;
                        synchronized(this) { if (result.isCancelled()) return; wait = SEND_INTERVAL-(System.nanoTime()-lastSend); if (wait <= 0) { sent = send(message); break; } }
                        TimeUnit.NANOSECONDS.sleep(wait);
                    }
                    sent.orTimeout(15,TimeUnit.SECONDS).join();
                }
                result.complete(null);
            } catch (InterruptedException ex) { Thread.currentThread().interrupt();result.cancel(false); }
            catch (Throwable ex) { result.completeExceptionally(ex); }
        });
        result.whenComplete((v,error)-> { if(result.isCancelled())worker.interrupt(); });
        return result;
    }
    public synchronized void cancelSequence() { if(sequence!=null)sequence.cancel(true); }
    public synchronized void disconnect() {
        cancelSequence(); if(opening!=null&&!opening.isDone())opening.cancel(true); if(channel!=null) {channel.close();channel=null;}
    }
    @Override public synchronized void close() { closed=true;disconnect(); }
    private Throwable handshakeError(WsSession session,Throwable cause) {
        return session.tls() ? upstream.tlsContexts().failure(session.host(),cause) : new IOException("WebSocket handshake/connection failed");
    }
    /** True for Harpoon's own log rows ({@link #NOTICE}); such a row is not a frame. */
    public static boolean isNotice(WsFrame frame) { return frame != null && NOTICE.equals(frame.opcode()); }
    /** Derived from target input: control, format and separator characters neutralised, length bounded. */
    static String clean(String text) {
        StringBuilder out = new StringBuilder();
        text.codePoints().limit(300).map(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT || Character.getType(c) == Character.SURROGATE
                || Character.getType(c) == Character.LINE_SEPARATOR || Character.getType(c) == Character.PARAGRAPH_SEPARATOR ? '?' : c).forEach(out::appendCodePoint);
        return text.codePoints().limit(301).count() > 300 ? out.append('…').toString() : out.toString();
    }
    private void notice(String text) { emit("INFO",NOTICE,text.getBytes(StandardCharsets.UTF_8)); }
    private void emit(String direction,String opcode,byte[] payload) {
        try { receive.accept(new WsFrame(ids.incrementAndGet(),0,System.currentTimeMillis(),direction,opcode,payload)); } catch(RuntimeException ignored) { }
    }
    private static String opcode(WebSocketFrame frame) {
        if(frame instanceof TextWebSocketFrame)return "TEXT";if(frame instanceof BinaryWebSocketFrame)return "BINARY";
        if(frame instanceof PingWebSocketFrame)return "PING";if(frame instanceof PongWebSocketFrame)return "PONG";
        if(frame instanceof CloseWebSocketFrame)return "CLOSE";return "CONTINUATION";
    }
}
