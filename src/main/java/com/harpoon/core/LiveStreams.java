package com.harpoon.core;

import java.util.*;

/** Bounded live response previews. UI polls snapshots, avoiding a Platform.runLater per packet. */
public final class LiveStreams {
    public static final class Stream {
        public final UUID id = UUID.randomUUID();
        public final String target;
        private String preview = "";
        private boolean complete, sse;
        private String status = "Receiving";
        private Runnable cancel = () -> { };
        Stream(String target) { this.target = target; }
        public synchronized void append(String text) { preview = preview + text; if (preview.length() > 65536) preview = preview.substring(preview.length() - 65536); }
        public synchronized String preview() { return preview; }
        public synchronized boolean complete() { return complete; }
        public synchronized boolean sse() { return sse; }
        public synchronized void sse(boolean value) { sse = value; }
        public synchronized String status() { return status; }
        public synchronized void finish(String value) { complete = true; status = value; cancel = () -> { }; }
        public synchronized void cancellation(Runnable action) { cancel = action; }
        public void cancel() { Runnable action; synchronized (this) { action = cancel; } action.run(); }
        @Override public String toString() { return target; }
    }
    private final LinkedHashMap<UUID, Stream> streams = new LinkedHashMap<>();
    public synchronized Stream start(String target) {
        if (streams.size() >= 64) {
            var old = streams.values().stream().filter(Stream::complete).findFirst();
            if (old.isPresent()) streams.remove(old.get().id);
            else return null; // All previews busy; traffic still streams and is recorded.
        }
        Stream value = new Stream(target); streams.put(value.id, value); return value;
    }
    public synchronized List<Stream> snapshot() { return List.copyOf(streams.values()); }
    public void clear() { for (var stream : snapshot()) stream.cancel(); synchronized (this) { streams.clear(); } }
}
