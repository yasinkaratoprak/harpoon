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
    private final boolean allowPlainHttp;
    private final String pinnedFingerprint;
    private final HttpClient http;
    /** Callback port the collector reported in its health check, or -1 (derive it from the API URL). */
    private volatile int reportedHttpPort = -1;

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
        this(baseDomain, apiBaseUrl, apiKey, null, false);
    }

    /**
     * @param pinnedFingerprint SHA-256 fingerprint of the collector's API certificate, as printed
     *                          by {@code OobServerMain} (SR-02). When set, the API URL must be
     *                          {@code https} and only that certificate is trusted. When
     *                          {@code null} or blank, an {@code https} URL is checked against the
     *                          system's trusted CAs (for a collector behind a reverse proxy with a
     *                          public certificate).
     * @param allowPlainHttp    allow a plain {@code http} URL to a non-loopback collector, which
     *                          sends the API key and the interactions in clear text; loopback
     *                          addresses are always allowed
     */
    public RemoteOobClient(String baseDomain, String apiBaseUrl, String apiKey,
                           String pinnedFingerprint, boolean allowPlainHttp) {
        this.baseDomain = Objects.requireNonNull(baseDomain, "baseDomain");
        this.apiBase = URI.create(stripTrailingSlashes(Objects.requireNonNull(apiBaseUrl, "apiBaseUrl")) + "/");
        this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
        this.allowPlainHttp = allowPlainHttp;
        String scheme = apiBase.getScheme() == null ? "" : apiBase.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new IllegalArgumentException("Collector API URL must start with https:// or http://");
        }
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (pinnedFingerprint != null && !pinnedFingerprint.isBlank()) {
            if (!scheme.equals("https")) {
                throw new IllegalArgumentException("A certificate fingerprint needs an https:// collector API URL");
            }
            this.pinnedFingerprint = OobTls.normalizeFingerprint(pinnedFingerprint);
            b.sslContext(OobTls.pinnedClientContext(this.pinnedFingerprint));
        } else {
            this.pinnedFingerprint = null;
        }
        this.http = b.build();
    }

    /** Whether the client trusts exactly one pinned certificate instead of the system CAs. */
    public boolean isPinned() {
        return pinnedFingerprint != null;
    }

    @Override
    public synchronized void start() throws IOException {
        if (running.get()) {
            throw new IllegalStateException("Remote OOB client is already running");
        }
        if (isPlainHttpToNonLoopback() && !allowPlainHttp) {
            throw new IOException("Refusing to send the API key over plain HTTP to " + apiBase.getHost()
                    + ". Use the collector's https:// API address with its certificate fingerprint,"
                    + " or explicitly allow plain HTTP.");
        }
        HttpResponse<String> resp;
        try {
            resp = send("GET", "/api/health");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while contacting the OOB collector", e);
        } catch (IOException e) {
            throw new IOException("Could not reach the OOB collector at " + apiBase + ": " + RawH1Sender.message(e), e);
        }
        if (resp.statusCode() == 401) {
            throw new IOException("The collector rejected the API key (401) — check the key configured on the VPS.");
        }
        if (resp.statusCode() != 200) {
            throw new IOException("Collector health check failed: HTTP " + resp.statusCode());
        }
        reportedHttpPort = parseReportedHttpPort(resp.body());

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

    /**
     * Reads the {@code http-port <n>} line that a collector serving its API over its own HTTPS port
     * adds to {@code /api/health}; older collectors and reverse-proxy setups send none.
     */
    static int parseReportedHttpPort(String body) {
        if (body == null) {
            return -1;
        }
        for (String line : body.split("\\R")) {
            String l = line.trim();
            if (l.startsWith("http-port ")) {
                try {
                    int p = Integer.parseInt(l.substring("http-port ".length()).trim());
                    return p > 0 && p <= 65535 ? p : -1;
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    @Override
    public int httpPort() {
        int reported = reportedHttpPort;
        if (reported > 0) {
            return reported;
        }
        int p = apiBase.getPort();
        if (p != -1) {
            return p;
        }
        return "https".equalsIgnoreCase(apiBase.getScheme()) ? 443 : 80;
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
        // Callbacks on a port the collector reported are plain HTTP; otherwise they share the API URL's scheme.
        String scheme = reportedHttpPort > 0 ? "http" : ("https".equalsIgnoreCase(apiBase.getScheme()) ? "https" : "http");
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
        HttpRequest req = HttpRequest.newBuilder(apiBase.resolve(pathAndQuery.substring(1)))   // relative: the collector may live under a path
                .timeout(TIMEOUT)
                .header("Authorization", "Bearer " + apiKey)
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private static String stripTrailingSlashes(String s) {
        return s.replaceFirst("/+$", "");
    }
}
