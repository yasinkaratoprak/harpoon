package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** Opt-in, top-level document postMessage evidence. All page data is untrusted. */
public final class PostMessageLogger implements AutoCloseable {
    public static final int MAX_PAYLOAD = 8192;
    private static final int MAX_META = 1024;
    private final CdpClient client;
    private final String sessionId, origin, binding;
    private final Consumer<Message> listener;
    private final AtomicBoolean active = new AtomicBoolean();
    private volatile String scriptId;
    private final java.util.List<Runnable> subscriptions = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final java.util.Map<Long, Boolean> contexts = new java.util.concurrent.ConcurrentHashMap<>();
    private volatile String topFrameId;
    private CompletableFuture<Void> starting;
    private CompletableFuture<Void> closing;

    /** payload is JSON text when replayable; otherwise it is a truncated or non-JSON preview. */
    public record Message(String direction, String origin, String targetOrigin, String payload,
                          String stack, boolean replayable) { }

    public PostMessageLogger(CdpClient client, String sessionId, String expectedOrigin, Consumer<Message> listener) {
        this.client = java.util.Objects.requireNonNull(client);
        this.sessionId = java.util.Objects.requireNonNull(sessionId);
        this.origin = java.util.Objects.requireNonNull(expectedOrigin);
        this.listener = java.util.Objects.requireNonNull(listener);
        if (!(origin.startsWith("http://") || origin.startsWith("https://")) || origin.length() > MAX_META)
            throw new IllegalArgumentException("An HTTP(S) page origin is required");
        binding = "__harpoonMessage_" + UUID.randomUUID().toString().replace("-", "");
    }

    /** Install for future documents only. The user must explicitly reload the attached tab. */
    public synchronized CompletableFuture<Void> start() {
        if (closing != null || starting != null || !active.compareAndSet(false, true))
            return CompletableFuture.failedFuture(new IllegalStateException("Already started"));
        subscriptions.add(client.subscribe("Runtime.executionContextCreated", e -> {
            if (!sessionId.equals(e.sessionId())) return;
            JsonNode c = e.params().path("context"), aux = c.path("auxData");
            if (aux.path("isDefault").asBoolean() && topFrameId != null
                    && topFrameId.equals(aux.path("frameId").asText()) && origin.equals(c.path("origin").asText()))
                contexts.put(c.path("id").asLong(), true);
        }));
        subscriptions.add(client.subscribe("Runtime.executionContextDestroyed", e -> {
            if (sessionId.equals(e.sessionId())) contexts.remove(e.params().path("executionContextId").asLong());
        }));
        subscriptions.add(client.subscribe("Runtime.executionContextsCleared", e -> {
            if (sessionId.equals(e.sessionId())) contexts.clear();
        }));
        subscriptions.add(client.subscribe("Runtime.bindingCalled", e -> {
            if (!active.get() || !sessionId.equals(e.sessionId()) || !binding.equals(e.params().path("name").asText())
                    || !contexts.containsKey(e.params().path("executionContextId").asLong())) return;
            try {
                Message m = decode(e.params().path("payload").asText());
                if (m != null && active.get()) listener.accept(m);
            } catch (RuntimeException ignored) { /* page data is untrusted */ }
        }));
        starting = client.sendToSession(sessionId, "Page.enable", Map.of())
                .thenCompose(r -> client.sendToSession(sessionId, "Page.getFrameTree", Map.of()))
                .thenCompose(r -> {
                    topFrameId = r.path("frameTree").path("frame").path("id").asText("");
                    if (topFrameId.isEmpty()) return CompletableFuture.failedFuture(new IllegalStateException("No top frame"));
                    return client.sendToSession(sessionId, "Runtime.enable", Map.of());
                })
                .thenCompose(r -> client.sendToSession(sessionId, "Runtime.addBinding", Map.of("name", binding)))
                .thenCompose(r -> client.sendToSession(sessionId, "Page.addScriptToEvaluateOnNewDocument", Map.of("source", shim(binding, origin))))
                .thenAccept(r -> {
                    scriptId = r.path("identifier").asText("");
                    if (scriptId.isEmpty()) throw new IllegalStateException("No script identifier returned");
                });
        starting.whenComplete((v, e) -> { if (e != null) closeAsync(); });
        return starting;
    }

    private CompletableFuture<Void> removeScript(String id) {
        return client.sendToSession(sessionId, "Page.removeScriptToEvaluateOnNewDocument", Map.of("identifier", id)).thenAccept(r -> { });
    }

    /** Wait for installation to settle before removing the script and binding, including on a rapid disconnect. */
    public synchronized CompletableFuture<Void> closeAsync() {
        if (closing != null) return closing;
        active.set(false);
        subscriptions.forEach(Runnable::run);
        subscriptions.clear();
        contexts.clear();
        CompletableFuture<Void> pending = starting == null ? CompletableFuture.completedFuture(null) : starting.handle((v, e) -> null);
        closing = pending.thenCompose(v -> {
            CompletableFuture<?> remove = scriptId == null || scriptId.isEmpty() ? CompletableFuture.completedFuture(null)
                    : removeScript(scriptId).exceptionally(e -> null);
            return remove.thenCompose(x -> client.sendToSession(sessionId, "Runtime.evaluate", Map.of("expression",
                    "(function(){if(location.origin!==" + BrowserStateInspector.jsString(origin) + ")return;var s=globalThis["
                            + BrowserStateInspector.jsString(binding) + "];if(s&&s.stop)s.stop();})()")))
                    .handle((x, e) -> null)
                    .thenCompose(x -> client.sendToSession(sessionId, "Runtime.removeBinding", Map.of("name", binding)).handle((r, e) -> null));
        });
        return closing;
    }

    @Override public void close() { closeAsync(); }

    /** User-initiated replay of the recorded JSON value to the attached top-level window. */
    public CompletableFuture<Void> replay(Message message, String targetOrigin) {
        if (!active.get()) return CompletableFuture.failedFuture(new IllegalStateException("Logger is not active"));
        if (message == null || !message.replayable() || message.payload().length() > MAX_PAYLOAD)
            return CompletableFuture.failedFuture(new IllegalArgumentException("This payload cannot be replayed"));
        if (targetOrigin == null || targetOrigin.isBlank() || targetOrigin.length() > MAX_META)
            return CompletableFuture.failedFuture(new IllegalArgumentException("A target origin is required"));
        try { Json.parse(message.payload()); } catch (IllegalArgumentException e) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("Payload is not valid JSON"));
        }
        // CDP arguments carry values as data, never as pieces of the function source.
        return client.sendToSession(sessionId, "Runtime.evaluate", Map.of("expression", "globalThis"))
                .thenCompose(r -> {
                    String objectId = r.path("result").path("objectId").asText("");
                    if (objectId.isEmpty()) return CompletableFuture.failedFuture(new IllegalStateException("Page context unavailable"));
                    return client.sendToSession(sessionId, "Runtime.callFunctionOn", replayArguments(objectId, origin, message.payload(), targetOrigin))
                            .whenComplete((v, e) -> client.sendToSession(sessionId, "Runtime.releaseObject", Map.of("objectId", objectId)));
                }).thenAccept(r -> {
                    if (r.has("exceptionDetails")) throw new IllegalStateException("Replay failed or page origin changed");
                });
    }

    static Map<String, Object> replayArguments(String objectId, String origin, String payload, String target) {
        return Map.of("objectId", objectId, "functionDeclaration", "function(o,p,t){if(location.origin!==o || window!==window.top)throw new Error('Origin changed');window.postMessage(JSON.parse(p),t);}",
                "arguments", java.util.List.of(Map.of("value", origin), Map.of("value", payload), Map.of("value", target)),
                "returnByValue", true);
    }

    static Message decode(String input) {
        if (input.length() > 20000) return null;
        JsonNode n = Json.parse(input);
        String direction = n.path("direction").asText("");
        if (!direction.equals("sent") && !direction.equals("received")) return null;
        String payload = cap(n.path("payload").asText(""), MAX_PAYLOAD);
        boolean replayable = n.path("replayable").asBoolean(false) && n.path("payload").asText("").length() <= MAX_PAYLOAD;
        if (replayable) try { Json.parse(payload); } catch (IllegalArgumentException e) { replayable = false; }
        return new Message(direction, cap(n.path("origin").asText(""), MAX_META), cap(n.path("targetOrigin").asText(""), MAX_META),
                payload, cap(n.path("stack").asText(""), MAX_META), replayable);
    }

    private static String cap(String s, int limit) { return s.length() <= limit ? s : s.substring(0, limit); }

    static String shim(String binding, String expectedOrigin) {
        return "(function(){'use strict';const name=" + BrowserStateInspector.jsString(binding)
                + ",expected=" + BrowserStateInspector.jsString(expectedOrigin) + ";"
                + "if(window!==window.top||location.origin!==expected)return;"
                + "const send=globalThis[name], native=window.postMessage;if(typeof send!=='function')return;"
                + "let active=true,count=0,epoch=Date.now();"
                + "function emit(direction,origin,targetOrigin,value){try{let now=Date.now();if(now-epoch>=1000){epoch=now;count=0;}if(!active||++count>200)return;"
                + "let payload,replayable=true;try{payload=JSON.stringify(value);if(typeof payload!=='string'){payload=String(value);replayable=false;}}catch(e){payload='[unserializable]';replayable=false;}"
                + "if(payload.length>" + MAX_PAYLOAD + "){payload=payload.slice(0," + MAX_PAYLOAD + ");replayable=false;}"
                + "let stack='';try{stack=String(new Error().stack||'').slice(0," + MAX_META + ");}catch(e){}"
                + "send(JSON.stringify({direction,origin:String(origin||'').slice(0," + MAX_META + "),targetOrigin:String(targetOrigin||'').slice(0," + MAX_META + "),payload,stack,replayable}));}catch(e){}}"
                + "function wrapped(message,target){let t=typeof target==='string'?target:(target==null?'':'[options]');emit('sent',location.origin,t,message);return Reflect.apply(native,this,arguments);}"
                + "function received(e){emit('received',e.origin,'',e.data);}"
                + "window.postMessage=wrapped;window.addEventListener('message',received);"
                + "Object.defineProperty(globalThis,name,{configurable:true,value:{stop:function(){active=false;window.removeEventListener('message',received);if(window.postMessage===wrapped)window.postMessage=native;delete globalThis[name];}}});"
                + "})();";
    }
}
