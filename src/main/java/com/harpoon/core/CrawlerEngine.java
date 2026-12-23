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
import java.util.concurrent.CompletionException;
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
 *   <li>Yönlendirmeler (3xx Location) yalnızca aynı kapılardan geçerse (kapsam, profil, sayfa tavanı)
 *       takip edilir; hedef sayfa yönlendiren sayfanın derinliğini alır.</li>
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
    private static final Pattern LINK = Pattern.compile("(?i)(?:href|src)\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)')");
    /** Form hedefleri: action değerleri (keşfedilir, listelenir ama otomatik gönderilmez). */
    private static final Pattern FORM = Pattern.compile("(?i)action\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)')"
            + "|<form\\s(?:[^<>]{0,1000}?\\s)?action\\s*=\\s*([^\\s\"'<>]+)");
    /** {@code <meta http-equiv="refresh" content="5; url=/next">}: a redirect written into the page. */
    private static final Pattern META_REFRESH = Pattern.compile("(?i)<meta\\s(?=[^<>]{0,1000}?http-equiv\\s*=\\s*[\"']?refresh\\b)"
            + "[^<>]{0,1000}?content\\s*=\\s*[\"']?[\\d.\\s]*[;,]\\s*(?:url\\s*=\\s*)?[\"']?([^\"'<>]+)");
    /** A link-carrying tag; unquoted attributes are only trusted inside one, not in script text ({@code a.href=x}). */
    private static final Pattern LINK_TAG = Pattern.compile("(?i)<(?:a|area|iframe|frame|link|img|script)\\s[^<>]{1,4000}>");
    private static final Pattern UNQUOTED_LINK = Pattern.compile("(?i)\\s(?:href|src)\\s*=\\s*([^\\s\"'<>]+)");
    /** {@code <base href>}: what the page's relative links resolve against. */
    private static final Pattern BASE_TAG = Pattern.compile(
            "(?i)<base\\s[^<>]{0,1000}?href\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)'|([^\\s\"'<>]+))");
    private static final Pattern ENTITY = Pattern.compile("(?i)&(?:#x([0-9a-f]{1,6})|#([0-9]{1,7})|(amp|quot|apos|lt|gt));?");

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
     * @throws IllegalStateException kapsam boşsa ya da seedHost kapsam dışındaysa (hiç istek gönderilmez); or when the
     *                               start page could not be fetched, so nothing was crawled
     */
    public static void crawlBlocking(RequestSender upstream, Scope scope, String seedHost, int seedPort, boolean seedTls,
                                     String seedPath, Options options, ScanControl control, Consumer<Entry> onEntry,
                                     Consumer<Discovered> onDiscovered) {
        if (scope.isEmpty() || !scope.contains(seedHost)) {
            throw new IllegalStateException(
                    "Add the start host to Scope before crawling: " + seedHost);
        }
        Crawl crawl = new Crawl(upstream, scope, options, onEntry, onDiscovered, new AtomicBoolean(), control);
        crawl.run(seedTls, seedHost, seedPort, normalize(seedPath));
        if (crawl.startFailure != null && !control.isCancelled()) {
            Throwable cause = crawl.startFailure;
            while (cause instanceof CompletionException && cause.getCause() != null) {
                cause = cause.getCause();
            }
            throw new IllegalStateException("The start page could not be fetched: "
                    + (cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage()), cause);
        }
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

    /** First group of a match that took part in it (the quoted, single-quoted or unquoted form of an attribute). */
    private static String attributeValue(Matcher m) {
        for (int g = 1; g <= m.groupCount(); g++) {
            if (m.group(g) != null) {
                return m.group(g);
            }
        }
        return "";
    }

    /** An attribute value as the browser reads it: {@code ?a=1&amp;b=2} means {@code ?a=1&b=2}. */
    static String decodeEntities(String value) {
        if (value.indexOf('&') < 0) {
            return value;
        }
        return ENTITY.matcher(value).replaceAll(m -> {
            String name = m.group(3);
            if (name == null) {
                int cp = m.group(1) != null ? Integer.parseInt(m.group(1), 16) : Integer.parseInt(m.group(2));
                return Matcher.quoteReplacement(cp > 0 && Character.isValidCodePoint(cp) ? Character.toString(cp) : m.group());
            }
            // Inside an attribute "&lt=1" (no semicolon, then '=' or a letter) is a parameter, not an entity.
            boolean bareParameter = !m.group().endsWith(";") && m.end() < value.length()
                    && (value.charAt(m.end()) == '=' || Character.isLetterOrDigit(value.charAt(m.end())));
            return Matcher.quoteReplacement(bareParameter ? m.group() : switch (name.toLowerCase(Locale.ROOT)) {
                case "amp" -> "&";
                case "quot" -> "\"";
                case "apos" -> "'";
                case "lt" -> "<";
                default -> ">";
            });
        });
    }

    /**
     * Resolves a link the way a browser does, where {@link URI#resolve} does not: a query-only link ({@code ?page=2})
     * keeps the file name of the page, characters a URI may not contain (spaces, letters such as {@code ş}) are
     * percent-encoded instead of losing the link, and {@code ..} never climbs above the root.
     *
     * @return the absolute URI without its fragment, or null when there is nothing to request
     */
    static URI resolve(String base, String link) {
        String l = link.strip().replaceAll("[\\t\\r\\n]", "");
        int hash = l.indexOf('#');
        if (hash >= 0) {
            l = l.substring(0, hash);
        }
        if (l.isEmpty() || l.contains("{{") || l.contains("${")) {
            return null;    // nothing to request, or a client-side template placeholder
        }
        l = encodeIllegal(l);
        try {
            URI b = new URI(base);
            URI u;
            if (l.startsWith("?")) {
                String b0 = base.indexOf('#') < 0 ? base : base.substring(0, base.indexOf('#'));
                u = new URI((b0.indexOf('?') < 0 ? b0 : b0.substring(0, b0.indexOf('?'))) + l);
            } else {
                u = b.resolve(l);
            }
            String path = u.getRawPath();
            if (u.getRawAuthority() != null && path != null && path.startsWith("/..")) {
                String fixed = path.replaceFirst("^(?:/\\.\\.)+(?=/|$)", "");
                u = new URI(u.getScheme() + "://" + u.getRawAuthority() + (fixed.isEmpty() ? "/" : fixed)
                        + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery()));
            }
            return u;
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;    // not a URL (for example a template placeholder in the host part)
        }
    }

    /** Percent-encodes (UTF-8) what a URI may not contain; existing {@code %XX} and delimiters stay as they are. */
    private static String encodeIllegal(String link) {
        StringBuilder sb = new StringBuilder(link.length() + 16);
        for (int i = 0; i < link.length(); ) {
            int cp = link.codePointAt(i);
            boolean escape = cp == '%' && i + 2 < link.length() && Character.digit(link.charAt(i + 1), 16) >= 0
                    && Character.digit(link.charAt(i + 2), 16) >= 0;
            if (escape || cp > ' ' && cp < 0x7f && "\"<>\\^`{|}%".indexOf(cp) < 0) {
                sb.append((char) cp);
            } else {
                for (byte b : Character.toString(cp).getBytes(StandardCharsets.UTF_8)) {
                    sb.append('%').append(String.format("%02X", b & 0xff));
                }
            }
            i += Character.charCount(cp);
        }
        return sb.toString();
    }

    /** "host" or "host:port" of a name {@link URI} refuses to parse as a host, such as {@code my_app} in Docker. */
    private static final Pattern AUTHORITY = Pattern.compile("(?:[^@]*@)?([A-Za-z0-9._-]+)(?::([0-9]{1,5}))?");

    /** The Location header of a response head, or null. */
    private static String location(String headerLines) {
        for (String line : headerLines.split("\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("Location")) {
                return line.substring(colon + 1).strip();
            }
        }
        return null;
    }

    /** How the crawler came across an address. */
    private enum Via { LINK, FORM, REDIRECT }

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
        /** Form targets already listed; kept apart from {@link #seen}, because a link may still lead there. */
        private final Set<String> listedForms = new HashSet<>();
        private int request = 0;
        private boolean fetched;
        /** Why the start page could not be fetched; null when it was (or was never tried). */
        private RuntimeException startFailure;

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
                    failed(e);
                    continue; // ör. host artık kapsamda değil; sıradaki hedefe geç
                }
                byte[] resp;
                try {
                    resp = incoming.join();
                } catch (RuntimeException e) {
                    failed(e);
                    continue; // sayfa alınamadı; sıradaki hedefe geç
                }
                fetched = true;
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

        /** Until the start page has been fetched it is the only target, so the failure is its own. */
        private void failed(RuntimeException e) {
            if (!fetched) {
                startFailure = e;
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
            int status = RawHttp.responseStatus(resp);
            String location = status >= 300 && status < 400 ? location(headerLines) : null;
            if (location != null) {
                // The page a redirect leads to stands in for the page that redirected: same depth, next in line.
                processCandidate(location, url(t.tls(), t.host(), t.port(), t.path()), t.depth(), Via.REDIRECT);
            }
            if (!isHtml(headerLines)) {
                return; // yalnızca HTML yanıtlardan link çıkarılır
            }
            String body = sep < 0 ? "" : textValue.substring(sep + 2);
            String base = url(t.tls(), t.host(), t.port(), t.path());
            int childDepth = t.depth() + 1;
            int counter = 0;

            Matcher baseTag = BASE_TAG.matcher(body);
            if (baseTag.find()) {
                URI declared = resolve(base, decodeEntities(attributeValue(baseTag)));
                if (declared != null && declared.getRawAuthority() != null) {
                    base = declared.toString();
                }
            }

            // Gezilebilir linkler (href/src) — kapsamdaysa GET ile takip edilir.
            Matcher m = LINK.matcher(body);
            while (m.find() && counter < MAX_LINKS_PER_PAGE) {
                counter++;
                processCandidate(decodeEntities(attributeValue(m)), base, childDepth, Via.LINK);
            }
            Matcher tag = LINK_TAG.matcher(body);
            while (tag.find() && counter < MAX_LINKS_PER_PAGE) {
                Matcher u = UNQUOTED_LINK.matcher(tag.group());
                if (u.find()) {
                    counter++;
                    processCandidate(decodeEntities(u.group(1)), base, childDepth, Via.LINK);
                }
            }
            Matcher refresh = META_REFRESH.matcher(body);
            if (refresh.find()) {
                processCandidate(decodeEntities(refresh.group(1)), base, childDepth, Via.LINK);
            }
            // Form action'ları — keşfedilir ve listelenir ama OTOMATİK GÖNDERİLMEZ.
            Matcher f = FORM.matcher(body);
            while (f.find() && counter < MAX_LINKS_PER_PAGE) {
                counter++;
                processCandidate(decodeEntities(attributeValue(f)), base, childDepth, Via.FORM);
            }
        }

        /**
         * Tek bir aday adresi çözümler ve sınıflandırır: form ise yalnızca listele; kapsam dışıysa
         * ya da derinlik tavanını aşıyorsa listele ama kuyruğa ekleme; aksi halde kuyruğa ekle ve
         * (henüz ziyaret edilmedi olarak) bildir. Aynı adres iki kez işlenmez.
         */
        private void processCandidate(String raw, String base, int level, Via via) {
            String candidate = raw == null ? "" : raw.strip();
            if (candidate.isEmpty() || candidate.startsWith("#")) {
                return; // boş ya da yalnızca sayfa-içi çapa
            }
            URI resolved = resolve(base, candidate);
            if (resolved == null) {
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
            int explicitPort = resolved.getPort();
            if (host == null) {
                Matcher a = AUTHORITY.matcher(resolved.getRawAuthority() == null ? "" : resolved.getRawAuthority());
                if (!a.matches()) {
                    return;
                }
                host = a.group(1);
                explicitPort = a.group(2) == null ? -1 : Integer.parseInt(a.group(2));
            }
            host = host.toLowerCase(Locale.ROOT);
            boolean tls = scheme.equals("https");
            int port = explicitPort == -1 ? (tls ? 443 : 80) : explicitPort;
            String pathPart = resolved.getRawPath();
            if (pathPart == null || pathPart.isEmpty()) {
                pathPart = "/";
            }
            if (resolved.getRawQuery() != null) {
                pathPart = pathPart + "?" + resolved.getRawQuery();
            }
            String fullUrl = url(tls, host, port, pathPart);
            // 1) Form action: keşfet ve listele; OTOMATİK ZİYARET ETME (status = -1).
            if (via == Via.FORM) {
                if (!seen.contains(fullUrl) && listedForms.add(fullUrl)) {
                    onDiscovered.accept(new Discovered(fullUrl, host, level, -1, false));
                }
                return;
            }
            if (!seen.add(fullUrl)) {
                return; // aynı adres daha önce işlendi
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
            Target next = new Target(tls, host, port, pathPart, level);
            if (via == Via.REDIRECT) {
                queue.addFirst(next);
            } else {
                queue.add(next);
            }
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
