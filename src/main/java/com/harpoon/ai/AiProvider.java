package com.harpoon.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;
import java.net.URI;
import java.util.List;
import java.util.Map;

/** Adapters only encode and decode data; they never interpret model output as actions. */
public interface AiProvider {
    URI endpoint(AiSettings settings);
    Map<String, Object> payload(AiSettings settings, AiPrompt.Prepared prompt);
    String text(JsonNode response);
    default String body(AiSettings s, AiPrompt.Prepared p) { return Json.writePretty(payload(s, p)); }
    static AiProvider of(AiSettings.Provider provider) {
        return switch (provider) {
            case ANTHROPIC -> new Anthropic();
            case OPENAI_COMPATIBLE -> new OpenAiCompatible();
            case OLLAMA -> new Ollama();
        };
    }
    static List<Map<String, String>> messages(AiPrompt.Prepared p) {
        return List.of(Map.of("role", "system", "content", p.system()), Map.of("role", "user", "content", p.user()));
    }
    final class Anthropic implements AiProvider {
        public URI endpoint(AiSettings s) { return s.endpoint("/messages"); }
        public Map<String, Object> payload(AiSettings s, AiPrompt.Prepared p) {
            return Map.of("model", s.model(), "system", p.system(), "messages", List.of(Map.of("role", "user", "content", p.user())),
                    "max_tokens", 2048, "stream", false);
        }
        public String text(JsonNode r) {
            StringBuilder out = new StringBuilder();
            for (var b : r.path("content")) if ("text".equals(b.path("type").asText())) out.append(b.path("text").asText()).append('\n');
            return out.toString().strip();
        }
    }
    final class OpenAiCompatible implements AiProvider {
        public URI endpoint(AiSettings s) { return s.endpoint("/chat/completions"); }
        public Map<String, Object> payload(AiSettings s, AiPrompt.Prepared p) {
            return Map.of("model", s.model(), "messages", messages(p), "max_completion_tokens", 2048, "stream", false, "store", false);
        }
        public String text(JsonNode r) { return r.path("choices").path(0).path("message").path("content").asText(""); }
    }
    final class Ollama implements AiProvider {
        public URI endpoint(AiSettings s) { return s.endpoint("/api/chat"); }
        public Map<String, Object> payload(AiSettings s, AiPrompt.Prepared p) {
            return Map.of("model", s.model(), "messages", messages(p), "stream", false, "options", Map.of("num_predict", 2048));
        }
        public String text(JsonNode r) { return r.path("message").path("content").asText(""); }
    }
}
