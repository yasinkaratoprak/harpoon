package com.harpoon.core;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** Holds live WebSocket frames until the UI forwards, edits, or drops them. */
public final class WebSocketInterceptManager {
    public static final class Held {
        public final long id;
        public final long connectionId;
        public final String direction;
        public final String opcode;
        public final byte[] payload;
        private final CompletableFuture<byte[]> decision = new CompletableFuture<>();

        Held(long id, long connectionId, String direction, String opcode, byte[] payload) {
            this.id = id;
            this.connectionId = connectionId;
            this.direction = direction;
            this.opcode = opcode;
            this.payload = payload;
        }

        public void forward(byte[] editedPayload) { decision.complete(editedPayload); }
        public void drop() { decision.complete(null); }
        public boolean isDone() { return decision.isDone(); }
    }

    private final AtomicLong ids = new AtomicLong();
    private final Set<Held> pending = new LinkedHashSet<>();
    private volatile boolean enabled;
    private volatile Consumer<Held> listener = h -> h.forward(h.payload);

    public boolean isEnabled() { return enabled; }

    public void setEnabled(boolean enabled) {
        List<Held> toRelease = null;
        synchronized (this) {
            this.enabled = enabled;
            if (!enabled && !pending.isEmpty()) {
                toRelease = List.copyOf(pending);
                pending.clear();
            }
        }
        if (toRelease != null) {
            for (Held held : toRelease) {
                held.forward(held.payload);
            }
        }
    }

    public void setListener(Consumer<Held> listener) {
        this.listener = listener == null ? h -> h.forward(h.payload) : listener;
    }

    /** Returns the edited payload, or {@code null} when the frame is dropped. */
    public CompletableFuture<byte[]> submit(long connectionId, String direction, String opcode, byte[] payload) {
        Held held;
        Consumer<Held> currentListener;
        synchronized (this) {
            if (!enabled) return CompletableFuture.completedFuture(payload);
            byte[] copy = payload == null ? new byte[0] : Arrays.copyOf(payload, payload.length);
            held = new Held(ids.incrementAndGet(), connectionId, direction, opcode, copy);
            pending.add(held);
            currentListener = this.listener;
        }
        held.decision.whenComplete((r, e) -> {
            synchronized (this) {
                pending.remove(held);
            }
        });
        currentListener.accept(held);
        synchronized (this) {
            if (!enabled && pending.remove(held)) {
                held.forward(held.payload);
            }
        }
        return held.decision;
    }
}
