package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Minimal Chrome DevTools Protocol istemcisi: {@code java.net.http.WebSocket} üzerinden JSON-RPC.
 *
 * <ul>
 *   <li>Yalnızca loopback (127.0.0.1 / ::1) hedeflere bağlanır; diğerleri ağa hiçbir şey gönderilmeden reddedilir.</li>
 *   <li>Her komut {@code {id, method, params}} olarak gider; yanıt {@code id} ile eşleşir ve komut başına zaman
 *       aşımı vardır. Tarayıcıdan gelen hata {@link CdpException} olur.</li>
 *   <li>Adlandırılmış olaylar abonelere dağıtılır; {@code Target.attachToTarget} (flatten) ile birden çok sekme için
 *       oturum açılır ve komutlar {@code sessionId} ile oturuma yönlendirilir.</li>
 * </ul>
 *
 * <p>Tarayıcıdan gelen her mesaj güvenilmez veridir: bozuk/aşırı büyük mesajlar atılır, hiçbiri kod ya da ayar
 * değiştirmez. Olay dinleyicileri WebSocket iş parçacığında çağrılır ve hızlı dönmelidir (UI için toplu aktarın).
 */
public final class CdpClient implements AutoCloseable {

    /** Komut başına varsayılan zaman aşımı. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    /** {@link Json} sınırından büyük mesaj ayrıştırılamaz; bellek şişmesin diye toplanırken atılır. */
    static final int MAX_MESSAGE_CHARS = Json.MAX_BYTES;

    /** HttpClient'ı tembel oluşturan taşıyıcı; iş parçacıkları daemon'dur. */
    private static final class Http {
        static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build();
    }

    private static final class Subscription {
        final String method;   // null: tüm olaylar
        final Consumer<CdpEvent> listener;

        Subscription(String method, Consumer<CdpEvent> listener) {
            this.method = method;
            this.listener = listener;
        }
    }

    private final Duration timeout;
    private final AtomicLong nextId = new AtomicLong();
    private final Map<Long, CompletableFuture<JsonNode>> pending = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<Subscription> subscriptions = new CopyOnWriteArrayList<>();
    private final CompletableFuture<Void> closedFuture = new CompletableFuture<>();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Object sendLock = new Object();
    /** WebSocket aynı anda tek gönderime izin verir; gönderimler bu zincirle sıraya dizilir. */
    private CompletableFuture<WebSocket> sendChain = CompletableFuture.completedFuture(null);
    private volatile WebSocket socket;

    private CdpClient(Duration timeout) {
        this.timeout = Objects.requireNonNull(timeout);
    }

    /** Verilen loopback WebSocket URL'sine bağlanır (varsayılan komut zaman aşımıyla). */
    public static CdpClient connect(String webSocketUrl) throws IOException {
        return connect(webSocketUrl, DEFAULT_TIMEOUT);
    }

    /**
     * @throws IllegalArgumentException URL loopback bir {@code ws://} adresi değilse (hiçbir bağlantı denenmez)
     * @throws IOException              bağlanılamazsa
     */
    public static CdpClient connect(String webSocketUrl, Duration commandTimeout) throws IOException {
        URI uri = Loopback.require(webSocketUrl, "ws");
        CdpClient client = new CdpClient(commandTimeout);
        CompletableFuture<WebSocket> opening = Http.CLIENT.newWebSocketBuilder().connectTimeout(CONNECT_TIMEOUT)
                .buildAsync(uri, client.new Listener());
        try {
            WebSocket ws = opening.get(CONNECT_TIMEOUT.toSeconds() + 2, TimeUnit.SECONDS);
            client.socket = ws;
            return client;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new IOException("Cannot connect to " + uri.getHost() + ":" + uri.getPort() + " - "
                    + (cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage()), cause);
        } catch (TimeoutException e) {
            throw new IOException("Timed out connecting to " + uri.getHost() + ":" + uri.getPort(), e);
        } catch (InterruptedException e) {
            opening.thenAccept(WebSocket::abort);   // the handshake goes on without us; nobody would close its socket
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while connecting", e);
        }
    }

    /** Tarayıcı düzeyinde bir komut gönderir ({@code params} Jackson ile serileştirilebilir olmalı, null olabilir). */
    public CompletableFuture<JsonNode> send(String method, Object params) {
        return dispatchCommand(null, method, params, timeout);
    }

    /** Bir oturuma (bkz. {@link #attachToTarget}) yönlendirilmiş komut gönderir. */
    public CompletableFuture<JsonNode> sendToSession(String sessionId, String method, Object params) {
        return dispatchCommand(Objects.requireNonNull(sessionId), method, params, timeout);
    }

    /** Komuta özel zaman aşımıyla gönderir ({@code sessionId} null ise tarayıcı düzeyinde). */
    public CompletableFuture<JsonNode> send(String sessionId, String method, Object params, Duration commandTimeout) {
        return dispatchCommand(sessionId, method, params, commandTimeout);
    }

    /** {@code Target.attachToTarget} (flatten) ile hedefe bağlanır ve komutlar için oturum kimliğini döner. */
    public CompletableFuture<String> attachToTarget(String targetId) {
        return send("Target.attachToTarget", Map.of("targetId", targetId, "flatten", true)).thenApply(result -> {
            String sessionId = result.path("sessionId").asText("");
            if (sessionId.isEmpty()) {
                throw new CdpException("Target.attachToTarget returned no sessionId");
            }
            return sessionId;
        });
    }

    /** Oturumu kapatır (hedef açık kalır). */
    public CompletableFuture<JsonNode> detachFromTarget(String sessionId) {
        return send("Target.detachFromTarget", Map.of("sessionId", sessionId));
    }

    /** Verilen adlı olaya abone olur; dönen {@link Runnable} aboneliği kaldırır. */
    public Runnable subscribe(String method, Consumer<CdpEvent> listener) {
        return add(new Subscription(Objects.requireNonNull(method), Objects.requireNonNull(listener)));
    }

    /** Tüm olaylara abone olur; dönen {@link Runnable} aboneliği kaldırır. */
    public Runnable subscribeAll(Consumer<CdpEvent> listener) {
        return add(new Subscription(null, Objects.requireNonNull(listener)));
    }

    public boolean isOpen() {
        return !closed.get();
    }

    /** Bağlantı kapandığında (biz kapattık ya da tarayıcı/ağ kapattı) tamamlanır. */
    public CompletableFuture<Void> whenClosed() {
        return closedFuture.copy();
    }

    /** Bekleyen tüm komutları hata ile bitirir, aboneleri bırakır ve bağlantıyı kapatır; tekrar çağrılabilir. */
    @Override
    public void close() {
        closed.set(true);
        failPending(new CdpException("CDP connection closed"));
        subscriptions.clear();
        WebSocket ws = socket;
        if (ws != null && !ws.isOutputClosed()) {
            try {
                ws.sendClose(WebSocket.NORMAL_CLOSURE, "bye").orTimeout(2, TimeUnit.SECONDS)
                        .whenComplete((r, e) -> ws.abort());
            } catch (RuntimeException e) {
                ws.abort();
            }
        }
        closedFuture.complete(null);
    }

    /** Henüz yanıtlanmamış komut sayısı (testler için). */
    int pendingCount() {
        return pending.size();
    }

    // ---- komut gönderme ----

    private CompletableFuture<JsonNode> dispatchCommand(String sessionId, String method, Object params,
                                                        Duration commandTimeout) {
        Objects.requireNonNull(method);
        CompletableFuture<JsonNode> result = new CompletableFuture<>();
        if (closed.get()) {
            result.completeExceptionally(new CdpException("CDP connection is closed"));
            return result;
        }
        long id = nextId.incrementAndGet();
        pending.put(id, result);
        result.whenComplete((r, e) -> pending.remove(id));   // yanıt, hata, zaman aşımı ya da iptalde temizlenir
        result.orTimeout(commandTimeout.toMillis(), TimeUnit.MILLISECONDS);

        String text;
        try {
            Map<String, Object> message = new LinkedHashMap<>();
            message.put("id", id);
            message.put("method", method);
            if (params != null) {
                message.put("params", params);
            }
            if (sessionId != null) {
                message.put("sessionId", sessionId);
            }
            text = Json.write(message);
        } catch (RuntimeException e) {
            result.completeExceptionally(new CdpException("Cannot encode command " + method, e));
            return result;
        }
        synchronized (sendLock) {
            CompletableFuture<WebSocket> next = sendChain.handle((ws, ignored) -> socket)
                    .thenCompose(ws -> ws.sendText(text, true));
            next.whenComplete((ws, error) -> {
                if (error != null) {
                    result.completeExceptionally(new CdpException("Cannot send " + method, error));
                }
            });
            sendChain = next;
        }
        return result;
    }

    private Runnable add(Subscription subscription) {
        subscriptions.add(subscription);
        return () -> subscriptions.remove(subscription);
    }

    // ---- gelen mesajlar ----

    private void handle(String text) {
        JsonNode node;
        try {
            node = Json.parse(text);
        } catch (RuntimeException e) {
            return;   // bozuk ya da sınırı aşan mesaj: güvenilmez veri, yok sayılır
        }
        JsonNode id = node.get("id");
        if (id != null && id.canConvertToLong()) {
            CompletableFuture<JsonNode> waiting = pending.remove(id.asLong());
            if (waiting == null) {
                return;   // zaman aşımına uğramış ya da bilinmeyen id
            }
            JsonNode error = node.get("error");
            if (error != null && !error.isNull()) {
                waiting.completeExceptionally(
                        new CdpException(error.path("code").asInt(0), error.path("message").asText("CDP error")));
            } else {
                waiting.complete(node.path("result"));
            }
            return;
        }
        String method = node.path("method").asText("");
        if (!method.isEmpty()) {
            String sessionId = node.hasNonNull("sessionId") ? node.get("sessionId").asText() : null;
            dispatchEvent(new CdpEvent(method, sessionId, node.path("params")));
        }
    }

    private void dispatchEvent(CdpEvent event) {
        for (Subscription s : subscriptions) {
            if (s.method == null || s.method.equals(event.method())) {
                try {
                    s.listener.accept(event);
                } catch (RuntimeException e) {
                    // bir abonenin hatası diğerlerini ya da okuma döngüsünü bozmasın
                }
            }
        }
    }

    private void failPending(CdpException error) {
        for (CompletableFuture<JsonNode> f : pending.values()) {
            f.completeExceptionally(error);
        }
    }

    private void remoteClosed(String reason) {
        closed.set(true);
        failPending(new CdpException(reason));
        subscriptions.clear();
        closedFuture.complete(null);
    }

    private final class Listener implements WebSocket.Listener {
        private final StringBuilder partial = new StringBuilder();
        private boolean discarding;

        @Override
        public void onOpen(WebSocket ws) {
            socket = ws;
            ws.request(1);
        }

        @Override
        public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
            if (!discarding) {
                if (partial.length() + data.length() > MAX_MESSAGE_CHARS) {
                    discarding = true;   // aşırı büyük mesaj: kalanını da atla, bağlantı açık kalır
                    partial.setLength(0);
                } else {
                    partial.append(data);
                }
            }
            if (last) {
                String message = discarding ? null : partial.toString();
                partial.setLength(0);
                discarding = false;
                if (message != null) {
                    handle(message);
                }
            }
            ws.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket ws, int statusCode, String reason) {
            remoteClosed("CDP connection closed by the browser");
            return null;
        }

        @Override
        public void onError(WebSocket ws, Throwable error) {
            remoteClosed("CDP connection failed");
        }
    }
}
