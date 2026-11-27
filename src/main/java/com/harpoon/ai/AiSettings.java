package com.harpoon.ai;

import com.harpoon.browser.Loopback;
import java.net.URI;

/** Global settings, with no credential or project data. Base URL includes /v1 for hosted adapters. */
public record AiSettings(Provider provider, String baseUrl, String model, int timeoutSeconds,
                         int maxInputBytes, int maxInputTokens, boolean localOnly) {
    public enum Provider { ANTHROPIC, OPENAI_COMPATIBLE, OLLAMA }
    public AiSettings {
        if (provider == null || model == null || model.isBlank() || model.length() > 200)
            throw new IllegalArgumentException("Choose a provider and model (up to 200 characters).");
        URI uri;
        try { uri = URI.create(baseUrl); } catch (RuntimeException e) { throw new IllegalArgumentException("Invalid base URL."); }
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                || !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme())))
            throw new IllegalArgumentException("Use an HTTP(S) base URL without credentials, query or fragment.");
        boolean loopback = Loopback.isLoopbackHost(uri.getHost());
        if ((localOnly || provider == Provider.OLLAMA) && !loopback)
            throw new IllegalArgumentException("Local-only / Ollama requires literal 127.0.0.1 or [::1].");
        if (!loopback && !"https".equals(uri.getScheme())) throw new IllegalArgumentException("Remote providers require HTTPS.");
        if (timeoutSeconds < 1 || timeoutSeconds > 300 || maxInputBytes < 1024 || maxInputBytes > 1_000_000
                || maxInputTokens < 1024 || maxInputTokens > 1_000_000)
            throw new IllegalArgumentException("Timeout: 1–300 seconds; input limits: 1024–1000000.");
    }
    public static AiSettings defaults() {
        return new AiSettings(Provider.OLLAMA, "http://127.0.0.1:11434", "local-model", 60, 65_536, 32_768, true);
    }
    public URI endpoint(String path) { return URI.create(baseUrl.replaceAll("/+$", "") + path); }
}
