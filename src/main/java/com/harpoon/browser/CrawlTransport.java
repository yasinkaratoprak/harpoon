package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/** Small seam for a real CDP client or a deterministic test transport. */
public interface CrawlTransport extends AutoCloseable {
    CompletableFuture<JsonNode> send(String session, String method, Object params);
    Runnable subscribe(Consumer<CdpEvent> listener);
    @Override void close();
    static CrawlTransport of(CdpClient client) {
        return new CrawlTransport() {
            public CompletableFuture<JsonNode> send(String session, String method, Object params) {
                return session == null ? client.send(method, params) : client.sendToSession(session, method, params);
            }
            public Runnable subscribe(Consumer<CdpEvent> listener) { return client.subscribeAll(listener); }
            public void close() { client.close(); }
        };
    }
}
