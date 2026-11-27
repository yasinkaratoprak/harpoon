package com.harpoon.ai;

import com.harpoon.core.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.Proxy;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

/** Immutable reviewed body. Only send() performs network I/O; run it on a cancellable worker. */
public final class AiRequest {
    private final AiSettings settings;
    private final AiPrompt.Prepared prompt;
    private final AiProvider provider;
    private final String body;
    private final URI endpoint;
    private boolean sent;
    public AiRequest(AiSettings settings, AiPrompt.Prepared prompt) {
        this.settings = settings;
        this.prompt = prompt;
        provider = AiProvider.of(settings.provider());
        endpoint = provider.endpoint(settings);
        body = provider.body(settings, prompt);
        int bytes = byteCount();
        // One token per UTF-8 byte + framing reserve is deliberately conservative, not a provider tokenizer.
        if (bytes > settings.maxInputBytes() || bytes + 256 > settings.maxInputTokens())
            throw new IllegalArgumentException("Input exceeds the byte/token safety cap; select less data or raise limits in Settings.");
    }
    public String body() { return body; }
    public URI endpoint() { return endpoint; }
    public int byteCount() { return body.getBytes(StandardCharsets.UTF_8).length; }
    public AiPrompt.Prepared prompt() { return prompt; }
    public String send(String key, Path project) throws Exception {
        synchronized (this) {
            if (sent) throw new IllegalStateException("This preview has already been sent.");
            sent = true;
        }
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        audit(project, "send", 0, key);
        HttpRequest.Builder builder = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(settings.timeoutSeconds()))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if (settings.provider() == AiSettings.Provider.ANTHROPIC) builder.header("anthropic-version", "2026-10-21");
        if (!key.isBlank() && settings.provider() != AiSettings.Provider.OLLAMA) builder.header("Authorization", "Bearer " + key);
        // Ignore JVM/system proxies, cookies and redirects so local-only cannot silently egress through them.
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(settings.timeoutSeconds()))
                .followRedirects(HttpClient.Redirect.NEVER).proxy(new ProxySelector() {
                    public List<Proxy> select(URI uri) { return List.of(Proxy.NO_PROXY); }
                    public void connectFailed(URI uri, SocketAddress sa, IOException e) { }
                }).build();
        CompletableFuture<HttpResponse<byte[]>> pending = null;
        try {
            pending = client.sendAsync(builder.build(), info -> new BoundedBody());
            var response = pending.get(settings.timeoutSeconds(), TimeUnit.SECONDS);
            if (response.statusCode() < 200 || response.statusCode() >= 300)
                throw new IOException("Provider returned HTTP " + response.statusCode() + "; response body withheld.");
            String text = provider.text(Json.parse(response.body()));
            if (text.isBlank()) throw new IOException("Provider returned no text suggestion.");
            audit(project, "complete", response.body().length, key);
            return text;
        } catch (Exception e) {
            audit(project, Thread.currentThread().isInterrupted() || e instanceof InterruptedException ? "cancelled" : "failed", 0, key);
            throw e;
        } finally {
            if (pending != null) pending.cancel(true);
            client.shutdownNow();
        }
    }
    private void audit(Path project, String outcome, int outputBytes, String key) throws IOException {
        String model = settings.model();
        if (!key.isBlank()) model = model.replace(key, "[REDACTED]");
        // The redactor aborts on interruption; the audit row of a cancelled request must still be written.
        boolean interrupted = Thread.interrupted();
        try { model = new AiRedactor(List.of()).redact(model).text(); }
        finally { if (interrupted) Thread.currentThread().interrupt(); }
        String row = Json.write(Map.of("at", Instant.now().toString(), "provider", settings.provider().name(), "model", model,
                "templateHash", prompt.templateHash(), "entryIds", prompt.entryIds(), "redactions", prompt.redactions(),
                "inputBytes", byteCount(), "outputBytes", outputBytes, "outcome", outcome)) + "\n";
        Files.writeString(project.resolve("ai-audit.ndjson"), row, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        public CompletionStage<byte[]> getBody() { return result; }
        public void onSubscribe(Flow.Subscription s) { subscription = s; s.request(1); }
        public void onNext(List<ByteBuffer> chunks) {
            for (ByteBuffer chunk : chunks) {
                if (bytes.size() + chunk.remaining() > 1_000_000) {
                    subscription.cancel(); result.completeExceptionally(new IOException("Provider response exceeds 1 MB.")); return;
                }
                byte[] data = new byte[chunk.remaining()]; chunk.get(data); bytes.writeBytes(data);
            }
            subscription.request(1);
        }
        public void onError(Throwable error) { result.completeExceptionally(new IOException("Provider connection failed.")); }
        public void onComplete() { result.complete(bytes.toByteArray()); }
    }
}
