package com.harpoon.core;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * WebSocket bağlantılarında session macro'larını köprüler. Bir S2C data frame'i içerik tabanlı
 * kuralı tetiklediğinde macro arka planda çalışır. Kuralın seçtiği değişken, aynı bağlantının
 * sonraki C2S frame'lerinde {@code {{variableName}}} yer tutucusuna yazılır.
 */
public final class WebSocketSessionRules implements AutoCloseable {

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(WebSocketSessionRules.class);
    private static final int WORKER_THREADS = 4;

    private final SessionRules rules;
    private final Upstream upstream;
    private final AtomicInteger threadSeq = new AtomicInteger(1);
    private final ExecutorService worker = Executors.newFixedThreadPool(WORKER_THREADS, r -> {
        Thread t = new Thread(r, "harpoon-ws-session-" + threadSeq.getAndIncrement());
        t.setDaemon(true);
        return t;
    });
    private final Map<Long, Map<String, String>> values = new ConcurrentHashMap<>();
    private final Map<String, Object> refreshing = new ConcurrentHashMap<>();
    /** {@link SessionRule.TriggerType#ALWAYS} kurallarının her S2C frame'de fırtına yaratmaması için
     *  bağlantı başına bir kez tetiklenmesini izler. */
    private final Set<String> alwaysTriggered = ConcurrentHashMap.newKeySet();

    public WebSocketSessionRules(SessionRules rules, Upstream upstream) {
        this.rules = rules;
        this.upstream = upstream;
    }

    /** Starts matching refresh macros asynchronously; returns immediately to the Netty event loop. */
    public void onServerFrame(long connectionId, String host, int port, boolean tls, byte[] payload) {
        if (payload == null || payload.length == 0) return;
        for (SessionRule rule : rules.rules()) {
            if (!rule.isEnabled() || !rule.matchesHost(host) || !rule.triggersWebSocketPayload(payload)) continue;
            SessionAction macro = rules.findAction(rule.macroName()).orElse(null);
            if (macro == null || rule.extractedVariableName().isEmpty()) continue;
            if (rule.triggerType() == SessionRule.TriggerType.ALWAYS) {
                String onceKey = connectionId + "\u0000" + System.identityHashCode(rule);
                if (!alwaysTriggered.add(onceKey)) {
                    continue;
                }
            }
            String key = connectionId + "\u0000" + rule.macroName() + "\u0000" + rule.extractedVariableName();
            Object runToken = new Object();
            if (refreshing.putIfAbsent(key, runToken) != null) continue;
            worker.execute(() -> {
                String extracted = null;
                boolean ok = false;
                try {
                    extracted = macro.run(ScopeGuard.tag(ScopeGuard.Source.MACRO, upstream), host, port, tls)
                            .getOrDefault(rule.extractedVariableName(), "");
                    ok = true;
                } catch (RuntimeException e) {
                    // Macro failure leaves the existing value intact and never breaks the WS bridge.
                    // Through the diagnostics logger, which redacts credentials; System.err bypassed it.
                    LOGGER.warn("WebSocket session macro \"{}\" failed: {}", rule.macroName(), e.getMessage());
                } finally {
                    // clearConnection() macro çalışırken çağrıldıysa key haritadan silinmiştir;
                    // remove(key, runToken) false döner ve kapanmış bağlantı için sızıntı oluşmaz.
                    if (refreshing.remove(key, runToken) && ok) {
                        values.computeIfAbsent(connectionId, ignored -> new ConcurrentHashMap<>())
                                .put(rule.extractedVariableName(), extracted);
                    }
                }
            });
        }
    }

    /** Applies the connection's cached macro values to a client-to-server frame payload. */
    public byte[] applyClientFrame(long connectionId, byte[] payload) {
        return replaceVariables(payload, values.get(connectionId));
    }

    /** UTF-8 geçerliyse UTF-8 (Türkçe/Unicode değerler bozulmasın diye), aksi halde bayt-korumalı ISO-8859-1 ikamesi. */
    public static byte[] replaceVariables(byte[] payload, Map<String, String> variables) {
        if (payload == null || payload.length == 0 || variables == null || variables.isEmpty()) return payload;
        Charset cs = RawHttp.isValidUtf8(payload) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
        String before = new String(payload, cs);
        String after = Macro.fill(before, variables);
        return after.equals(before) ? payload : after.getBytes(cs);
    }

    public void clearConnection(long connectionId) {
        values.remove(connectionId);
        String prefix = connectionId + "\u0000";
        refreshing.keySet().removeIf(key -> key.startsWith(prefix));
        alwaysTriggered.removeIf(key -> key.startsWith(prefix));
    }

    @Override public void close() {
        worker.shutdownNow();
        values.clear();
        refreshing.clear();
        alwaysTriggered.clear();
    }
}
