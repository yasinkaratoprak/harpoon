package com.harpoon.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.harpoon.core.scan.ScanControl;

/**
 * Kapsamdaki bir başlangıç adresinden başlayıp BFS ile sayfaları gezinen (crawler) motor.
 * Yetkili pentest / CTF laboratuvarı içindir; ActiveScanner ile AYNI güvenlik disiplinini uygular.
 *
 * <p>Güvenlik ve etik çerçevesi (kesinlikle uyulur):
 * <ul>
 *   <li>Kapsam zorunludur: kapsam boşsa ya da başlangıç host'u kapsam dışındaysa tarama hiç
 *       başlatılmaz, {@link IllegalStateException} ile reddedilir. Keşfedilen her yeni link de
 *       kendi host'u kapsam dışındaysa yalnızca listelenir, ZİYARET EDİLMEZ — gezinme yalnızca
 *       kapsamdaki hostlarda olur.</li>
 *   <li>Otomatik olarak yalnızca GET istekleri takip edilir. Form action'ları (POST hedefi
 *       olabilecek adresler) keşfedilip listelenir ama OTOMATİK GÖNDERİLMEZ.</li>
 *   <li>Sayfa başına nezaket gecikmesi (~250ms), toplam sayfa (istek) sayısı tavanı
 *       (varsayılan 50, maks 300) ve maksimum derinlik tavanı (varsayılan 3, maks 3) zorunludur;
 *       {@link Options} bu tavanları aşan değerleri kırpar.</li>
 *   <li>Her istek SIRAYLA gönderilir (paralel flood yoktur): tüm akış tek iş parçacıklı bir
 *       executor'da, {@code upstream.send(...).join()} ile bloklayıcı/seri yürütülür.</li>
 * </ul>
 */
public final class CrawlerEngine {

    /** Her sayfa isteğinden önce beklenen nezaket gecikmesi (hedefi bombalamamak için). */
    private static final long PAGE_DELAY_MS = 250L;
    /** Tek bir sayfadan işlenecek en fazla link sayısı (dev sayfalar listeyi/kuyruğu boğmasın diye). */
    private static final int MAX_LINKS_PER_PAGE = 500;

    /** Gezilebilir linkler: href/src değerleri (yalnızca GET ile takip edilir). */
    private static final Pattern LINK = Pattern.compile("(?i)(?:href|src)\\s*=\\s*[\"']([^\"']+)[\"']");
    /** Form hedefleri: action değerleri (keşfedilir, listelenir ama otomatik gönderilmez). */
    private static final Pattern FORM = Pattern.compile("(?i)action\\s*=\\s*[\"']([^\"']+)[\"']");

    /** Tarama ayarları; tavanlar compact constructor'da güvenli aralığa kırpılır. */
    public record Options(int maxPages, int maxDepth) {
        public Options {
            maxPages = Math.min(Math.max(1, maxPages), 300);
            maxDepth = Math.min(Math.max(0, maxDepth), 3);
        }
    }

    /**
     * Keşfedilen tek bir adres. {@code status == -1} "form/POST hedefi olabilir, otomatik ziyaret
     * edilmedi"; {@code status == 0} "henüz ziyaret edilmedi (kuyrukta / kapsam dışı / çok derin)";
     * {@code status > 0} ise ziyaret edilen sayfanın HTTP durum kodu.
     */
    public record Discovered(String url, String host, int depth, int status, boolean visited) {
    }

    private CrawlerEngine() {
    }

    /**
     * seedHost/seedPort/seedTls/seedPath'ten başlayıp BFS ile kapsamdaki sayfaları gezinir.
     * Her ziyaret edilen sayfa {@code onEntry.accept(entry)} ile bildirilir (Engine'in proxy
     * callback'iyle AYNI şekilde History/SiteMap/pasif tarayıcıya otomatik düşsün diye).
     * {@code onDiscovered}, her keşfedilen (ziyaret edilmiş ya da kapsam dışı/form action olduğu
     * için atlanmış) linki anlık olarak bildirir (UI canlı liste güncellesin diye).
     * Tamamlanınca (ya da {@link Handle#cancel()} çağrılınca) {@code onDone} çalıştırılır.
     *
     * @throws IllegalStateException kapsam boşsa ya da seedHost kapsam dışındaysa (tarama başlamaz).
     */
    public static Handle crawl(RequestSender upstream, Scope scope, String seedHost, int seedPort, boolean seedTls,
                               String seedPath, Options options, Consumer<Entry> onEntry,
                               Consumer<Discovered> onDiscovered, Runnable onDone) {
        // 1. Kapı: Kapsam zorunlu. Kapsam boşsa ya da başlangıç host'u kapsam dışındaysa reddet.
        if (scope.isEmpty() || !scope.contains(seedHost)) {
            throw new IllegalStateException(
                    "Add the start host to Scope before crawling: " + seedHost);
        }

        String pathPart = normalize(seedPath);
        AtomicBoolean cancelled = new AtomicBoolean();

        // Tüm akış tek iş parçacıklı bir executor'da seri yürütülür (paralel flood yok).
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread th = new Thread(r, "crawler-worker");
            th.setDaemon(true);
            return th;
        });
        Crawl crawlRun = new Crawl(upstream, scope, options, onEntry, onDiscovered, cancelled,
                ScanControl.politeDelay(PAGE_DELAY_MS, cancelled::get));
        CompletableFuture
                .runAsync(() -> crawlRun.run(seedTls, seedHost, seedPort, pathPart), executor)
                .whenComplete((r, e) -> {
                    try {
                        onDone.run();
                    } finally {
                        executor.shutdown();
                    }
                });
        return new Handle(cancelled);
    }

    /**
     * Tarama kuyruğunun (ScanScheduler) giriş noktası: {@link #crawl} ile aynı BFS ve aynı güvenlik kapıları, ama
     * çağıranın iş parçacığında bloklayıcı çalışır ve sabit nezaket gecikmesi yerine {@code control}'ü kullanır
     * (duraklat / sürdür / iptal, host başına hız, istek bütçesi). {@link ScanControl#allows} bir linki
     * reddederse (ör. çıkış/logout adresi) link listelenir ama ziyaret edilmez.
     *
     * @throws IllegalStateException kapsam boşsa ya da seedHost kapsam dışındaysa (hiç istek gönderilmez)
     */
    public static void crawlBlocking(RequestSender upstream, Scope scope, String seedHost, int seedPort, boolean seedTls,
                                     String seedPath, Options options, ScanControl control, Consumer<Entry> onEntry,
                                     Consumer<Discovered> onDiscovered) {
        if (scope.isEmpty() || !scope.contains(seedHost)) {
            throw new IllegalStateException(
                    "Add the start host to Scope before crawling: " + seedHost);
        }
        new Crawl(upstream, scope, options, onEntry, onDiscovered, new AtomicBoolean(), control)
                .run(seedTls, seedHost, seedPort, normalize(seedPath));
    }

    // ---- yardımcılar ----

    /** Başlangıç yolunu "/" ile başlayan geçerli bir yola normalize eder. */
    private static String normalize(String seedPath) {
        if (seedPath == null || seedPath.isBlank()) {
            return "/";
        }
        String p = seedPath.strip();
        return p.startsWith("/") ? p : "/" + p;
    }

    /**
     * Basit bir GET isteği üretir: {@code GET <pathPart> HTTP/1.1} + Host + kısa User-Agent + Accept +
     * {@code Connection: close}. İkili değil, ISO-8859-1 bayt dizisi olarak döner.
     */
    private static byte[] getRequest(boolean tls, String host, int port, String pathPart) {
        boolean defaultPort = port == (tls ? 443 : 80);
        String hostHeader = defaultPort ? host : host + ":" + port;
        StringBuilder sb = new StringBuilder();
        sb.append("GET ").append(pathPart).append(" HTTP/1.1\r\n");
        sb.append("Host: ").append(hostHeader).append("\r\n");
        sb.append("User-Agent: Harpoon-Crawler\r\n");
        sb.append("Accept: text/html,application/xhtml+xml\r\n");
        sb.append("Connection: close\r\n");
        sb.append("\r\n");
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Adresi (varsayılan portu gizleyerek) tekil anahtar/gösterim dizesine çevirir (Entry.url ile tutarlı). */
    private static String url(boolean tls, String host, int port, String pathPart) {
        boolean defaultPort = port == (tls ? 443 : 80);
        return (tls ? "https://" : "http://") + host + (defaultPort ? "" : ":" + port) + pathPart;
    }

    /** Yanıt başlıklarında Content-Type'ın HTML olduğunu kontrol eder (link yalnızca HTML'den çıkarılır). */
    private static boolean isHtml(String headerLines) {
        String k = headerLines.toLowerCase(Locale.ROOT);
        int i = k.indexOf("content-type:");
        if (i < 0) {
            return false; // içerik türü belirtilmemişse (ikili olabilir) link çıkarma
        }
        int end = k.indexOf('\n', i);
        String value = end < 0 ? k.substring(i) : k.substring(i, end);
        return value.contains("html");
    }

    /** BFS kuyruğundaki tek bir hedef: şema, host, port, yol ve o yolun keşfedildiği derinlik. */
    private record Target(boolean tls, String host, int port, String path, int depth) {
    }

    // ---- çekirdek BFS (tek iş parçacığında seri/bloklayıcı) ----

    /**
     * Tek bir tarama koşusunun paylaşılan durumunu (kuyruk, ziyaret seti, istek sayacı) ve akışını
     * tutar. Tek bir iş parçacığında çalıştığı için eşzamanlılık koruması gerekmez.
     */
    private static final class Crawl {
        private final RequestSender upstream;
        private final Scope scope;
        private final Options options;
        private final Consumer<Entry> onEntry;
        private final Consumer<Discovered> onDiscovered;
        private final AtomicBoolean cancelled;
        private final ScanControl control;
        private final Deque<Target> queue = new ArrayDeque<>();
        private final Set<String> seen = new HashSet<>();
        private int request = 0;

        Crawl(RequestSender upstream, Scope scope, Options options, Consumer<Entry> onEntry,
              Consumer<Discovered> onDiscovered, AtomicBoolean cancelled, ScanControl control) {
            this.upstream = upstream;
            this.scope = scope;
            this.options = options;
            this.onEntry = onEntry;
            this.onDiscovered = onDiscovered;
            this.cancelled = cancelled;
            this.control = control;
        }

        void run(boolean seedTls, String seedHost, int seedPort, String seedPath) {
            String seedUrl = url(seedTls, seedHost, seedPort, seedPath);
            seen.add(seedUrl);
            queue.add(new Target(seedTls, seedHost, seedPort, seedPath, 0));
            onDiscovered.accept(new Discovered(seedUrl, seedHost, 0, 0, false));

            // Sayfa (istek) tavanına, kuyruk boşalmasına ya da iptale kadar sırayla gez.
            while (!queue.isEmpty() && !cancelled.get() && !control.isCancelled() && request < options.maxPages()) {
                Target t = queue.poll();
                byte[] requestWire = getRequest(t.tls(), t.host(), t.port(), t.path());
                long[] t0 = new long[1];
                CompletableFuture<byte[]> incoming;
                try {
                    // Kontrol önce bekletir (tek başına ~250ms nezaket gecikmesi; kuyrukta hız/duraklatma), sonra gönderir.
                    incoming = control.send(t.host(), () -> {
                        request++;
                        t0[0] = System.nanoTime();
                        return upstream.send(t.host(), t.port(), t.tls(), requestWire);
                    });
                } catch (CancellationException e) {
                    break; // iptal ya da istek bütçesi bitti
                } catch (RuntimeException e) {
                    continue; // ör. host artık kapsamda değil; sıradaki hedefe geç
                }
                byte[] resp;
                try {
                    resp = incoming.join();
                } catch (RuntimeException e) {
                    continue; // sayfa alınamadı; sıradaki hedefe geç
                }
                long elapsedMs = (System.nanoTime() - t0[0]) / 1_000_000L;
                int statusCode = RawHttp.responseStatus(resp);

                // Ziyaret edilen sayfa: History/SiteMap/pasif tarayıcıya düşsün diye Entry bildir.
                onEntry.accept(new Entry(0, System.currentTimeMillis(), t.tls(), t.host(), t.port(),
                        "GET", t.path(), statusCode, requestWire, resp, elapsedMs));
                onDiscovered.accept(new Discovered(url(t.tls(), t.host(), t.port(), t.path()),
                        t.host(), t.depth(), statusCode, true));

                processLinks(resp, t);
            }
        }

        /** Yanıt HTML ise link/form adaylarını çıkarıp sınıflandırır (kuyruğa alma/listeleme). */
        private void processLinks(byte[] resp, Target t) {
            String textValue;
            try {
                textValue = RawHttp.toView(resp, true).text();
            } catch (RuntimeException e) {
                return;
            }
            int sep = textValue.indexOf("\n\n");
            String headerLines = sep < 0 ? textValue : textValue.substring(0, sep);
            if (!isHtml(headerLines)) {
                return; // yalnızca HTML yanıtlardan link çıkarılır
            }
            String body = sep < 0 ? "" : textValue.substring(sep + 2);
            String base = url(t.tls(), t.host(), t.port(), t.path());
            int childDepth = t.depth() + 1;
            int counter = 0;

            // Gezilebilir linkler (href/src) — kapsamdaysa GET ile takip edilir.
            Matcher m = LINK.matcher(body);
            while (m.find() && counter < MAX_LINKS_PER_PAGE) {
                counter++;
                processCandidate(m.group(1), base, childDepth, false);
            }
            // Form action'ları — keşfedilir ve listelenir ama OTOMATİK GÖNDERİLMEZ.
            Matcher f = FORM.matcher(body);
            while (f.find() && counter < MAX_LINKS_PER_PAGE) {
                counter++;
                processCandidate(f.group(1), base, childDepth, true);
            }
        }

        /**
         * Tek bir aday adresi çözümler ve sınıflandırır: form ise yalnızca listele; kapsam dışıysa
         * ya da derinlik tavanını aşıyorsa listele ama kuyruğa ekleme; aksi halde kuyruğa ekle ve
         * (henüz ziyaret edilmedi olarak) bildir. Aynı adres iki kez işlenmez.
         */
        private void processCandidate(String raw, String base, int level, boolean form) {
            String candidate = raw == null ? "" : raw.strip();
            if (candidate.isEmpty() || candidate.startsWith("#")) {
                return; // boş ya da yalnızca sayfa-içi çapa
            }
            URI resolved;
            try {
                resolved = new URI(base).resolve(candidate);
            } catch (URISyntaxException | RuntimeException e) {
                return; // ayrıştırılamayan/bozuk URL atlanır
            }
            String scheme = resolved.getScheme();
            if (scheme == null) {
                return;
            }
            scheme = scheme.toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) {
                return; // yalnızca http/https; javascript:, mailto:, tel:, data: ... atlanır
            }
            String host = resolved.getHost();
            if (host == null) {
                return;
            }
            boolean tls = scheme.equals("https");
            int port = resolved.getPort() == -1 ? (tls ? 443 : 80) : resolved.getPort();
            String pathPart = resolved.getRawPath();
            if (pathPart == null || pathPart.isEmpty()) {
                pathPart = "/";
            }
            if (resolved.getRawQuery() != null) {
                pathPart = pathPart + "?" + resolved.getRawQuery();
            }
            String fullUrl = url(tls, host, port, pathPart);
            if (!seen.add(fullUrl)) {
                return; // aynı adres daha önce işlendi
            }

            // 1) Form action: keşfet ve listele; OTOMATİK ZİYARET ETME (status = -1).
            if (form) {
                onDiscovered.accept(new Discovered(fullUrl, host, level, -1, false));
                return;
            }
            // 2) Kapsam dışı host: bildir ama kuyruğa EKLEME (gezinme kapsamla sınırlıdır).
            if (!scope.contains(host)) {
                onDiscovered.accept(new Discovered(fullUrl, host, level, 0, false));
                return;
            }
            // 3) Derinlik tavanını aşan ya da profilin istemediği (ör. logout) link: bildir ama kuyruğa EKLEME.
            if (level > options.maxDepth() || !control.allows("GET", pathPart)) {
                onDiscovered.accept(new Discovered(fullUrl, host, level, 0, false));
                return;
            }
            // 4) Kapsam içi, derinlik uygun, yeni: kuyruğa ekle VE (henüz ziyaret edilmedi) bildir.
            queue.add(new Target(tls, host, port, pathPart, level));
            onDiscovered.accept(new Discovered(fullUrl, host, level, 0, false));
        }
    }

    /** Çalışan bir taramayı durdurmak için tutamak (iptal bayrağı FuzzerEngine.Handle deseniyle tutarlı). */
    public static final class Handle {
        private final AtomicBoolean cancelled;

        Handle(AtomicBoolean cancelled) {
            this.cancelled = cancelled;
        }

        /** Taramayı durdurur; sürmekte olan istek tamamlanınca döngü sona erer ve onDone çalışır. */
        public void cancel() {
            cancelled.set(true);
        }
    }
}
