package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Tarayıcının uzaktan hata ayıklama uç noktasından ({@code /json/list}, {@code /json/version}) açık sekmeleri ve
 * tarayıcı düzeyi WebSocket adresini okur. Yalnızca loopback hostlara gider; yanıt güvenilmez veridir: boyutu
 * sınırlıdır ve içindeki WebSocket adresleri loopback değilse atılır (bu adrese asla bağlanılmaz).
 */
public final class CdpTargets {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

    private static final class Http {
        static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    }

    /**
     * Açık bir hedef (sekme, service worker ...).
     *
     * @param webSocketDebuggerUrl hedefin kendi WebSocket adresi; hedef başka bir istemciye bağlıysa ya da adres
     *                             loopback değilse null
     */
    public record Target(String id, String type, String title, String url, String webSocketDebuggerUrl) {
        public boolean isPage() {
            return "page".equals(type);
        }
    }

    private CdpTargets() {
    }

    /** {@code GET /json/list}: açık hedefler. Host loopback değilse hiçbir istek gönderilmeden reddedilir. */
    public static List<Target> list(String host, int port) throws IOException {
        JsonNode array = get(host, port, "/json/list");
        if (!array.isArray()) {
            throw new IOException("Unexpected /json/list response");
        }
        List<Target> out = new ArrayList<>();
        for (JsonNode n : array) {
            String id = n.path("id").asText("");
            if (id.isEmpty()) {
                continue;
            }
            String ws = n.hasNonNull("webSocketDebuggerUrl") ? n.get("webSocketDebuggerUrl").asText() : null;
            out.add(new Target(id, n.path("type").asText(""), n.path("title").asText(""), n.path("url").asText(""),
                    ws != null && Loopback.isLoopbackUrl(ws, "ws") ? ws : null));
        }
        return List.copyOf(out);
    }

    /** {@code GET /json/version}: tarayıcı düzeyi WebSocket adresi (loopback değilse reddedilir). */
    public static String browserWebSocketUrl(String host, int port) throws IOException {
        JsonNode version = get(host, port, "/json/version");
        String ws = version.path("webSocketDebuggerUrl").asText("");
        if (ws.isEmpty()) {
            throw new IOException("The browser did not report a DevTools WebSocket URL");
        }
        if (!Loopback.isLoopbackUrl(ws, "ws")) {
            throw new IOException("Refusing a non-loopback DevTools WebSocket URL reported by the endpoint");
        }
        return ws;
    }

    private static JsonNode get(String host, int port, String path) throws IOException {
        if (!Loopback.isLoopbackHost(host)) {
            throw new IllegalArgumentException("Refusing non-loopback host (only 127.0.0.1 and ::1 are allowed): " + host);
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535: " + port);
        }
        String h = host.strip();
        String authority = h.contains(":") && !h.startsWith("[") ? "[" + h + "]" : h;
        URI uri = URI.create("http://" + authority + ":" + port + path);
        HttpRequest request = HttpRequest.newBuilder(uri).timeout(TIMEOUT).GET().build();
        try {
            HttpResponse<InputStream> response = Http.CLIENT.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = response.body()) {
                if (response.statusCode() != 200) {
                    throw new IOException("DevTools endpoint answered HTTP " + response.statusCode());
                }
                byte[] body = in.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (body.length > MAX_RESPONSE_BYTES) {
                    throw new IOException("DevTools endpoint response is too large");
                }
                return Json.parse(body);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while contacting the DevTools endpoint", e);
        } catch (IllegalArgumentException e) {
            throw new IOException("The DevTools endpoint returned invalid JSON", e);
        }
    }
}
