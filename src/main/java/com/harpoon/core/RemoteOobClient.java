package com.harpoon.core;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * {@link OobBackend}'in uzak uygulaması: kullanıcının kendi VPS'inde {@code OobServerMain} ile
 * başsız çalışan bir {@link OobServer}'a HTTP üzerinden bağlanır ({@code enableRemoteApi} ile
 * açılmış, bearer anahtarıyla korunan {@code /api/health} ve {@code /api/events} uçları).
 *
 * <p>Token üretimi tamamen yerelde olur — sunucuya "kayıt" gerekmez, her token kabul edilir.
 * Hedefe verilen OOB URL'si token'ı alan adının kendisine gömer
 * ({@code http://<token>.<baseDomain>/oob/<token>}); böylece doğru kurulmuş bir DNS
 * delegasyonu, tek bir etkileşimde hem DNS sorgusunu hem HTTP isteğini aynı token altında
 * tetikler (interactsh ile aynı yöntem).
 *
 * <p>{@code events()} her çağrıda sunucuya taze bir istek atar (ActiveScanner'ın tek seferlik,
 * zamana duyarlı kontrolü için); {@code allEvents()} arka planda birkaç saniyede bir yenilenen
 * bir önbellekten anında döner (OOB sekmesinin JavaFX iş parçacığını bloklamaması için).
 */
public final class RemoteOobClient implements OobBackend {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final long POLL_SECONDS = 3;

    private final String baseDomain;
    private final URI apiBase;
    private final String apiKey;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();

    /** Tek referans olarak atomik değiştirilir; okuyucular hiçbir zaman yarı boşalmış liste görmez. */
    private volatile List<OobEvent> cache = List.of();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private ScheduledExecutorService poller;

    /**
     * @param baseDomain OOB etkileşimlerinin tetiklendiği alan adı (ör. {@code oob.example.com});
     *                   bu alan adının NS ile VPS'in IP'sine delege edilmiş olması gerekir.
     * @param apiBaseUrl koleksiyoncunun HTTP(S) adresi, ör. {@code http://203.0.113.9:8888}
     *                   (OobServerMain'e verilen httpPort ile aynı); şema/port buradan okunur.
     * @param apiKey     koleksiyoncuda {@code enableRemoteApi} ile açılmış anahtarla birebir aynı olmalı.
     */
    public RemoteOobClient(String baseDomain, String apiBaseUrl, String apiKey) {
        this.baseDomain = Objects.requireNonNull(baseDomain, "baseDomain");
        this.apiBase = URI.create(stripTrailingSlash(Objects.requireNonNull(apiBaseUrl, "apiBaseUrl")));
        this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
    }

    @Override
    public synchronized void start() throws IOException {
        if (running.get()) {
            throw new IllegalStateException("Remote OOB client is already running");
        }
        HttpResponse<String> resp;
        try {
            resp = send("GET", "/api/health");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while contacting the OOB collector", e);
        } catch (IOException e) {
            throw new IOException("Could not reach the OOB collector at " + apiBase + ": " + e.getMessage(), e);
        }
        if (resp.statusCode() == 401) {
            throw new IOException("The collector rejected the API key (401) — check the key configured on the VPS.");
        }
        if (resp.statusCode() != 200) {
            throw new IOException("Collector health check failed: HTTP " + resp.statusCode());
        }

        refreshQuietly();
        poller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "harpoon-oob-remote-poll");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(this::refreshQuietly, POLL_SECONDS, POLL_SECONDS, TimeUnit.SECONDS);
        running.set(true);
    }

    @Override
    public synchronized void stop() {
        running.set(false);
        if (poller != null) {
            poller.shutdownNow();
            poller = null;
        }
    }

    @Override
    public boolean isRunning() {
        return running.get();
    }

    @Override
    public String baseDomain() {
        return baseDomain;
    }

    /** Her zaman 53 — gerçek bir delege edilmiş koleksiyoncunun DNS'i dinlemesi beklenen standart port. */
    @Override
    public int dnsPort() {
        return 53;
    }

    @Override
    public int httpPort() {
        int p = apiBase.getPort();
        if (p != -1) {
            return p;
        }
        return "https".equals(apiBase.getScheme()) ? 443 : 80;
    }

    @Override
    public String newToken() {
        return OobTokens.generate();
    }

    @Override
    public String dnsHost(String token) {
        return token + "." + baseDomain;
    }

    /** {@code bindHost} yok sayılır — bu arka uç kendi genel adresini ({@code baseDomain}) zaten bilir. */
    @Override
    public String httpUrl(String bindHost, String token) {
        String scheme = "https".equals(apiBase.getScheme()) ? "https" : "http";
        int port = httpPort();
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        String hostPart = dnsHost(token) + (defaultPort ? "" : ":" + port);
        return scheme + "://" + hostPart + "/oob/" + token;
    }

    /** Uzak koleksiyoncuya şifresiz HTTP üzerinden (loopback dışı bir adrese) bağlanılıp bağlanılmadığı. */
    public boolean isPlainHttpToNonLoopback() {
        if (!"http".equalsIgnoreCase(apiBase.getScheme())) {
            return false;
        }
        String h = apiBase.getHost();
        if (h == null) {
            return true;
        }
        return !("localhost".equalsIgnoreCase(h) || "127.0.0.1".equals(h) || "::1".equals(h) || "[::1]".equals(h));
    }

    @Override
    public List<OobEvent> events(String token) {
        try {
            HttpResponse<String> resp = send("GET", "/api/events?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8));
            return resp.statusCode() == 200 ? parseEvents(resp.body()) : List.of();
        } catch (Exception e) {
            return List.of();
        }
    }

    @Override
    public List<OobEvent> allEvents() {
        return cache;
    }

    @Override
    public void clear() {
        try {
            send("DELETE", "/api/events");
        } catch (Exception ignored) {
            // Sunucu tarafı silinemedi (ör. geçici ağ sorunu); yine de yerel görünümü temizle.
        }
        cache = List.of();
    }

    private void refreshQuietly() {
        try {
            HttpResponse<String> resp = send("GET", "/api/events");
            if (resp.statusCode() == 200) {
                List<OobEvent> fresh = parseEvents(resp.body());
                cache = List.copyOf(fresh);
            }
        } catch (Exception e) {
            // Geçici ağ hatası: bir sonraki turda yeniden denenir, mevcut önbellek korunur.
        }
    }

    private static List<OobEvent> parseEvents(String body) {
        if (body == null || body.isBlank()) {
            return List.of();
        }
        return body.lines().map(OobEvent::fromLine).filter(Objects::nonNull).toList();
    }

    private HttpResponse<String> send(String method, String pathAndQuery) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(apiBase.resolve(pathAndQuery))
                .timeout(TIMEOUT)
                .header("Authorization", "Bearer " + apiKey)
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
