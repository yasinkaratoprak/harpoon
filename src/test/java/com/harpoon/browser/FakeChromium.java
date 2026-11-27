package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.websocketx.CloseWebSocketFrame;
import io.netty.handler.codec.http.websocketx.TextWebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketServerProtocolConfig;
import io.netty.handler.codec.http.websocketx.WebSocketServerProtocolHandler;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Chromium'un uzaktan hata ayıklama uç noktalarının (HTTP {@code /json/*} + tarayıcı WebSocket'i) çok küçük, sahte
 * bir taklidi; gerçek bir tarayıcı olmadan CdpClient/CdpTargets/BrowserTab davranışını sınamak içindir.
 *
 * <p>Komutlar: {@code Test.echo} (params'ı geri yansıtır), {@code Test.slow} (delayMs sonra yansıtır),
 * {@code Test.silent} (hiç yanıtlamaz), {@code Test.fail} (protokol hatası), {@code Test.emit} (yanıt + count olay),
 * {@code Target.attachToTarget} (sessionId = "S-" + targetId), {@code Network/Page/Runtime.enable} (boş sonuç).
 */
public final class FakeChromium implements AutoCloseable {

    private final EventLoopGroup group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    private final Channel server;
    private final int port;
    private final Set<Channel> sockets = ConcurrentHashMap.newKeySet();
    private final List<JsonNode> commands = new CopyOnWriteArrayList<>();
    /** /json/* uç noktalarına gelen HTTP istek sayısı (ağa gerçekten bir şey gitmediğini doğrulamak için). */
    public final AtomicInteger httpRequests = new AtomicInteger();
    /** Null değilse /json/version bu (ör. düşmanca) WebSocket adresini bildirir. */
    public volatile String versionWebSocketUrl;

    // ---- cookies and storage of the one fake page (BrowserStateInspector) ----
    /** The page's origin as {@code location.origin} reports it; change it to simulate a navigation. */
    public volatile String pageOrigin = "https://app.example.test";
    public final List<Map<String, Object>> cookies = new CopyOnWriteArrayList<>();
    public final Map<String, String> localStorage = java.util.Collections.synchronizedMap(new LinkedHashMap<>());
    public final Map<String, String> sessionStorage = java.util.Collections.synchronizedMap(new LinkedHashMap<>());
    /** Every Runtime.evaluate expression received, verbatim. */
    public final List<String> evaluated = new CopyOnWriteArrayList<>();
    private final AtomicInteger scriptSeq = new AtomicInteger();
    /** The only code shapes the fake "runs": the inspector's constant functions, arguments parsed as JSON. */
    private static final java.util.regex.Pattern GUARDED = java.util.regex.Pattern.compile(
            "\\(function\\(([a-z,]+)\\)\\{if\\(location\\.origin!==o\\)throw new Error\\([^;]*\\);"
            + "(localStorage|sessionStorage)\\.(setItem|removeItem|clear)\\(([a-z,]*)\\);return true;\\}\\)\\((.*)\\)");

    public FakeChromium() throws Exception {
        WebSocketServerProtocolConfig config = WebSocketServerProtocolConfig.newBuilder()
                .websocketPath("/devtools/browser/fake")
                .maxFramePayloadLength(1 << 20)
                .build();
        server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(1 << 20),
                                new WebSocketServerProtocolHandler(config), new Http(), new Ws());
                    }
                })
                .bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0)).sync().channel();
        port = ((InetSocketAddress) server.localAddress()).getPort();
    }

    public int port() {
        return port;
    }

    public String browserUrl() {
        return "ws://127.0.0.1:" + port + "/devtools/browser/fake";
    }

    /** Şimdiye kadar alınan tüm komutlar (en eskiden en yeniye). */
    public List<JsonNode> commands() {
        return List.copyOf(commands);
    }

    /** Verilen yöntemle ilk komutu bekler; zaman aşımında null. */
    public JsonNode awaitCommand(String method, long timeoutMillis) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (System.currentTimeMillis() < deadline) {
            for (JsonNode c : commands) {
                if (method.equals(c.path("method").asText())) {
                    return c;
                }
            }
            Thread.sleep(10);
        }
        return null;
    }

    /** Bağlı tüm istemcilere bir olay gönderir ({@code sessionId} null ise tarayıcı düzeyinde). */
    public void push(String sessionId, String method, Object params) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("method", method);
        event.put("params", params == null ? Map.of() : params);
        if (sessionId != null) {
            event.put("sessionId", sessionId);
        }
        pushRaw(Json.write(event));
    }

    /** Bağlı tüm istemcilere ham metin gönderir (bozuk/aşırı büyük mesajları sınamak için). */
    public void pushRaw(String text) {
        for (Channel ch : sockets) {
            ch.writeAndFlush(new TextWebSocketFrame(text));
        }
    }

    public boolean hasClient() {
        return !sockets.isEmpty();
    }

    /** Sunucu tarafından tüm WebSocket bağlantılarını kapatır. */
    public void closeClients() {
        for (Channel ch : sockets) {
            ch.writeAndFlush(new CloseWebSocketFrame()).addListener(ChannelFutureListener.CLOSE);
        }
    }

    @Override
    public void close() throws Exception {
        server.close().sync();
        for (Channel ch : sockets) {
            ch.close();
        }
        group.shutdownGracefully(0, 2, TimeUnit.SECONDS).sync();
    }

    private String versionJson() {
        String ws = versionWebSocketUrl != null ? versionWebSocketUrl : browserUrl();
        return Json.write(Map.of("Browser", "FakeChromium/1.0", "webSocketDebuggerUrl", ws));
    }

    private String listJson() {
        String base = "ws://127.0.0.1:" + port + "/devtools/page/";
        return Json.write(List.of(
                Map.of("id", "T1", "type", "page", "title", "Example", "url", "http://127.0.0.1/",
                        "webSocketDebuggerUrl", base + "T1"),
                Map.of("id", "T2", "type", "page", "title", "Attached elsewhere", "url", "http://127.0.0.1/two"),
                Map.of("id", "W1", "type", "service_worker", "title", "sw", "url", "http://127.0.0.1/sw.js",
                        "webSocketDebuggerUrl", base + "W1"),
                Map.of("id", "X1", "type", "page", "title", "Hostile", "url", "http://127.0.0.1/x",
                        "webSocketDebuggerUrl", "ws://evil.example/devtools/page/X1")));
    }

    /** {@code /json/version} ve {@code /json/list} için HTTP yanıtları. */
    private final class Http extends SimpleChannelInboundHandler<FullHttpRequest> {
        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
            httpRequests.incrementAndGet();
            String body;
            HttpResponseStatus status = HttpResponseStatus.OK;
            switch (request.uri()) {
                case "/json/version" -> body = versionJson();
                case "/json/list" -> body = listJson();
                default -> {
                    status = HttpResponseStatus.NOT_FOUND;
                    body = "{}";
                }
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            DefaultFullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status,
                    Unpooled.wrappedBuffer(bytes));
            response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/json; charset=UTF-8")
                    .set(HttpHeaderNames.CONTENT_LENGTH, bytes.length)
                    .set(HttpHeaderNames.CONNECTION, "close");
            ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
        }
    }

    /** WebSocket komutları. */
    private final class Ws extends SimpleChannelInboundHandler<TextWebSocketFrame> {
        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object event) throws Exception {
            if (event instanceof WebSocketServerProtocolHandler.HandshakeComplete) {
                sockets.add(ctx.channel());
            }
            super.userEventTriggered(ctx, event);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            sockets.remove(ctx.channel());
            super.channelInactive(ctx);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            ctx.close();
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, TextWebSocketFrame frame) {
            JsonNode message = Json.parse(frame.text());
            commands.add(message);
            long id = message.path("id").asLong();
            String method = message.path("method").asText();
            String session = message.hasNonNull("sessionId") ? message.get("sessionId").asText() : null;
            JsonNode params = message.path("params");
            switch (method) {
                case "Test.echo" -> reply(ctx, id, session, Map.of("echo", params));
                case "Test.slow" -> ctx.executor().schedule(
                        () -> reply(ctx, id, session, Map.of("echo", params)),
                        params.path("delayMs").asLong(100), TimeUnit.MILLISECONDS);
                case "Test.silent" -> {
                    // hiç yanıt verilmez
                }
                case "Test.fail" -> error(ctx, id, session, -32000, "boom");
                case "Test.emit" -> {
                    reply(ctx, id, session, Map.of());
                    for (int i = 1; i <= params.path("count").asInt(1); i++) {
                        push(params.hasNonNull("eventSession") ? params.get("eventSession").asText() : null,
                                "Test.event", Map.of("seq", i));
                    }
                }
                case "Target.attachToTarget" ->
                        reply(ctx, id, session, Map.of("sessionId", "S-" + params.path("targetId").asText()));
                case "Network.enable", "Page.enable", "Runtime.enable",
                        "Runtime.addBinding", "Runtime.removeBinding",
                        "Runtime.releaseObject",
                        "Page.removeScriptToEvaluateOnNewDocument" -> reply(ctx, id, session, Map.of());
                case "Page.getFrameTree" ->
                        reply(ctx, id, session, Map.of("frameTree", Map.of("frame", Map.of("id", "F-1", "securityOrigin", pageOrigin))));
                case "Page.addScriptToEvaluateOnNewDocument" ->
                        reply(ctx, id, session, Map.of("identifier", "SCRIPT-" + scriptSeq.incrementAndGet()));
                case "Runtime.callFunctionOn" ->
                        reply(ctx, id, session, Map.of("result", Map.of("type", "boolean", "value", true)));
                case "Runtime.evaluate" -> evaluate(ctx, id, session, params.path("expression").asText());
                case "Network.getCookies" -> reply(ctx, id, session, Map.of("cookies", List.copyOf(cookies)));
                case "Network.setCookie" -> {
                    Map<String, Object> c = new LinkedHashMap<>();
                    String domain = params.hasNonNull("domain") ? params.get("domain").asText()
                            : java.net.URI.create(params.path("url").asText()).getHost();
                    c.put("name", params.path("name").asText()); c.put("value", params.path("value").asText());
                    c.put("domain", domain); c.put("path", params.path("path").asText("/"));
                    c.put("expires", params.path("expires").asDouble(-1)); c.put("secure", params.path("secure").asBoolean());
                    c.put("httpOnly", params.path("httpOnly").asBoolean()); c.put("sameSite", params.path("sameSite").asText(""));
                    cookies.removeIf(x -> x.get("name").equals(c.get("name")) && x.get("domain").equals(domain) && x.get("path").equals(c.get("path")));
                    cookies.add(c);
                    reply(ctx, id, session, Map.of("success", true));
                }
                case "Network.deleteCookies" -> {
                    cookies.removeIf(x -> x.get("name").equals(params.path("name").asText())
                            && (!params.has("domain") || x.get("domain").equals(params.get("domain").asText()))
                            && (!params.has("path") || x.get("path").equals(params.get("path").asText())));
                    reply(ctx, id, session, Map.of());
                }
                default -> error(ctx, id, session, -32601, "'" + method + "' wasn't found");
            }
        }

        private void evaluate(ChannelHandlerContext ctx, long id, String session, String expression) {
            evaluated.add(expression);
            if (expression.equals("location.origin")) {
                reply(ctx, id, session, Map.of("result", Map.of("type", "string", "value", pageOrigin)));
                return;
            }
            if (expression.equals("globalThis")) {
                reply(ctx, id, session, Map.of("result", Map.of("type", "object", "objectId", "OBJ-1")));
                return;
            }
            if (expression.contains("__harpoonCspStop") || expression.contains("s&&s.stop")) {
                reply(ctx, id, session, Map.of("result", Map.of("type", "undefined")));
                return;
            }
            if (expression.startsWith("(function(){var r={origin:location.origin")) {
                Map<String, Object> page = new LinkedHashMap<>();
                page.put("origin", pageOrigin); page.put("href", pageOrigin + "/app");
                synchronized (localStorage) { page.put("local", localStorage.entrySet().stream().map(e -> List.of(e.getKey(), e.getValue())).toList()); }
                synchronized (sessionStorage) { page.put("session", sessionStorage.entrySet().stream().map(e -> List.of(e.getKey(), e.getValue())).toList()); }
                reply(ctx, id, session, Map.of("result", Map.of("type", "string", "value", Json.write(page))));
                return;
            }
            var m = GUARDED.matcher(expression);
            if (!m.matches()) {
                error(ctx, id, session, -32000, "the fake browser does not run arbitrary code");
                return;
            }
            JsonNode args = Json.parse("[" + m.group(5) + "]");
            if (!args.get(0).asText().equals(pageOrigin)) {
                reply(ctx, id, session, Map.of("result", Map.of("type", "object"), "exceptionDetails", Map.of("text", "Uncaught",
                        "exception", Map.of("description", "Error: Harpoon: this tab is now on " + pageOrigin + ", not " + args.get(0).asText()))));
                return;
            }
            Map<String, String> area = m.group(2).equals("localStorage") ? localStorage : sessionStorage;
            switch (m.group(3)) {
                case "setItem" -> area.put(args.get(1).asText(), args.get(2).asText());
                case "removeItem" -> area.remove(args.get(1).asText());
                default -> area.clear();
            }
            reply(ctx, id, session, Map.of("result", Map.of("type", "boolean", "value", true)));
        }

        private void reply(ChannelHandlerContext ctx, long id, String session, Object result) {
            Map<String, Object> message = new LinkedHashMap<>();
            message.put("id", id);
            message.put("result", result);
            if (session != null) {
                message.put("sessionId", session);
            }
            ctx.writeAndFlush(new TextWebSocketFrame(Json.write(message)));
        }

        private void error(ChannelHandlerContext ctx, long id, String session, int code, String text) {
            Map<String, Object> message = new LinkedHashMap<>();
            message.put("id", id);
            message.put("error", Map.of("code", code, "message", text));
            if (session != null) {
                message.put("sessionId", session);
            }
            ctx.writeAndFlush(new TextWebSocketFrame(Json.write(message)));
        }
    }
}
