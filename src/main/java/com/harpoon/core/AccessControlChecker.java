package com.harpoon.core;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Yetki matrisi (IDOR/BOLA — Broken Object Level Authorization) testi: "Kullanıcı A" olarak
 * yakalanmış bir isteği, "Kullanıcı B" ya da "Kimliksiz" gibi başka kimliklerin header/cookie
 * değerleriyle tekrar gönderip, o kimlik de BAŞARILI bir yanıt alıyorsa (olması gerekmeyen bir
 * yetki) bunu bulgu olarak işaretler. Yetkili pentest / CTF laboratuvarı içindir.
 *
 * <p>Güvenlik ve etik çerçevesi ({@link ActiveScanner} ile AYNI disiplin, kesinlikle uyulur):
 * <ul>
 *   <li>Kapsam zorunludur: kapsam boşsa veya hedef kapsam dışındaysa test başlatılmaz.</li>
 *   <li>Otomatik olarak yalnızca GET/HEAD istekleri test edilir; durum değiştirebilecek diğer
 *       metotlar (POST, PUT, DELETE ...) hiç istek gönderilmeden, tek bir "atlandı" sonucuyla
 *       geçilir.</li>
 *   <li>İstekler sırayla gönderilir, aralarında ~250ms nezaket gecikmesi vardır; tüm akış tek
 *       iş parçacıklı bir executor'da seri yürütülür (paralel flood yoktur).</li>
 * </ul>
 */
public final class AccessControlChecker {

    /** İstekler arası nezaket gecikmesi (hedefi bombalamamak için; ActiveScanner ile tutarlı). */
    private static final long DELAY_BETWEEN_REQUESTS_MS = 250L;
    /** Taban ve identity yanıt boyutları arasındaki fark bu orandan küçükse "aynı boyut" sayılır. */
    private static final double SIZE_TOLERANCE = 0.20;

    /** Bir kimlikle gönderilen tekrar denemenin sonucu. */
    public record IdentityResult(String identityName, int status, int length, boolean suspiciousAccess, String note,
                                 byte[] request, byte[] response) {
        public IdentityResult {
            request = request == null ? null : request.clone();
            response = response == null ? null : response.clone();
        }

        public IdentityResult(String identityName, int status, int length, boolean suspiciousAccess, String note) {
            this(identityName, status, length, suspiciousAccess, note, null, null);
        }

        @Override
        public byte[] request() {
            return request == null ? null : request.clone();
        }

        @Override
        public byte[] response() {
            return response == null ? null : response.clone();
        }
    }

    /** Taban ölçüm ve her kimlik için sonuç listesi. */
    public record Report(int baselineStatus, int baselineLength, List<IdentityResult> perIdentity) {
    }

    private static final List<String> SOFT_DENIAL_MARKERS = List.of(
            "access denied", "unauthorized", "forbidden", "permission denied",
            "not authorized", "unauthenticated", "login required", "please log in",
            "sign in", "authentication required", "permission_denied", "not_authorized",
            "yetkisiz", "erişim reddedildi", "giriş yapın", "oturum aç", "yetkiniz yok"
    );
    /** Of those, the ones an ordinary page shows in its menu to anyone who is not logged in. */
    private static final Set<String> LOGIN_LINKS = Set.of("please log in", "sign in", "giriş yapın", "oturum aç");
    private static final Pattern PASSWORD_FIELD = Pattern.compile("(?i)<input\\s[^<>]{0,500}?type\\s*=\\s*[\"']?password\\b");
    private static final Pattern MARKUP = Pattern.compile("(?is)<(script|style)\\b.{0,100000}?</\\1>|<[^<>]{0,5000}>");
    private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}]+");
    /** How many words of the owner's page may be missing (a user name, "Sign out") while it still counts as the page. */
    private static final int MISSING_WORDS = 5;

    private final RequestSender upstream;
    private final Scope scope;

    public AccessControlChecker(RequestSender upstream, Scope scope) {
        this.upstream = upstream;
        this.scope = scope;
    }

    /**
     * {@code baselineEntry.request()}'i aynen tekrar gönderip taban durum/boyutu ölçer, sonra her
     * {@code identity} için aynı isteği {@code identity.headerBlock()}'taki satırlarla
     * değiştirip/ekleyip tekrar gönderir ve taban ile kıyaslar. Sonuç listesi giriş sırasıyla
     * {@code identities} ile aynı sıradadır. Ayrıntılı davranış sınıf javadoc'undaki çerçeveye
     * göredir.
     */
    public CompletableFuture<Report> check(Entry baselineEntry, List<Identity> identities) {
        // 1. Kapı: Kapsam zorunlu.
        if (scope.isEmpty() || !scope.contains(baselineEntry.host())) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "Add the target to Scope before running the access control test: " + baselineEntry.host()));
        }

        // 2. Kapı: Yalnızca GET/HEAD otomatik test edilir.
        String httpMethod = baselineEntry.method() == null ? "" : baselineEntry.method();
        if (!httpMethod.equalsIgnoreCase("GET") && !httpMethod.equalsIgnoreCase("HEAD")) {
            IdentityResult skipped = new IdentityResult("(skipped)", 0, 0, false,
                    "Only GET/HEAD requests are automatically tested; this entry is a " + baselineEntry.method()
                            + " request, which could change state, so it was skipped.");
            return CompletableFuture.completedFuture(new Report(0, 0, List.of(skipped)));
        }

        // Tüm akış tek iş parçacıklı bir executor'da seri yürütülür; iş bitince executor kapatılır.
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "harpoon-access-check");
            t.setDaemon(true);      // closing the window mid-run must not keep the JVM alive
            return t;
        });
        CompletableFuture<Report> result = CompletableFuture.supplyAsync(
                () -> checkIdentity(baselineEntry, identities), executor);
        result.whenComplete((r, e) -> executor.shutdown());
        return result;
    }

    // ---- çekirdek akış (tek iş parçacığında seri/bloklayıcı; ActiveScanner'daki desenle tutarlı) ----

    private Report checkIdentity(Entry recorded, List<Identity> identities) {
        Entry baselineEntry = ActiveScanner.withoutCacheValidators(recorded);
        // 1. Taban çizgisi: isteği olduğu gibi tekrar gönder ve ölçüleri sakla.
        Measurement base;
        try {
            base = sendAndMeasure(baselineEntry, baselineEntry.request());
        } catch (RuntimeException e) {
            throw new IllegalStateException("Baseline request failed: " + e.getMessage(), e);
        }
        int baseStatus = RawHttp.responseStatus(base.resp());
        int baseSize = base.resp().length;
        String baseBody = bodyText(base.resp());

        // 2. Her kimlik için, değiştirilmemiş özgün istek metninden yola çıkarak header'ları uygula.
        RawHttp.View view = RawHttp.toView(baselineEntry.request(), false);
        String originalText = view.text();
        Charset cs = view.bodyCharset();

        List<IdentityResult> results = new ArrayList<>();
        for (Identity identity : identities) {
            results.add(testWithIdentity(baselineEntry, originalText, cs, baseStatus, baseSize, baseBody, identity));
        }
        return new Report(baseStatus, baseSize, results);
    }

    private IdentityResult testWithIdentity(Entry baselineEntry, String originalText, Charset cs,
                                              int baseStatus, int baseSize, String baseBody, Identity identity) {
        byte[] req = null;
        try {
            String modifiedText = applyHeaders(originalText, identity.headerBlock());
            req = RawHttp.fromView(modifiedText, cs);
            byte[] asIdentity = req;
            // Without a header of its own the "identity" is the recorded user, whose session the rules may refresh.
            Measurement o = modifiedText.equals(originalText) ? sendAndMeasure(baselineEntry, req)
                    : SessionAwareSender.withoutRules(() -> sendAndMeasure(baselineEntry, asIdentity));
            int statusCode = RawHttp.responseStatus(o.resp());
            int size = o.resp().length;
            String identityBody = bodyText(o.resp());
            IdentityResult eval = evaluate(identity.name(), baseStatus, baseSize, baseBody, statusCode, size, identityBody);
            return new IdentityResult(eval.identityName(), eval.status(), eval.length(),
                    eval.suspiciousAccess(), eval.note(), req, o.resp());
        } catch (RuntimeException e) {
            // Bu identity için istek başarısız: akışı durdurma, diğer kimliklerle devam et.
            return new IdentityResult(identity.name(), 0, 0, false, "Request failed: " + e.getMessage(), req, null);
        }
    }

    /**
     * Değerlendirme:
     * <ul>
     *   <li>Identity 401/403/3xx alırsa -> beklendiği gibi reddedildi.</li>
     *   <li>Taban durum 2xx VE bu identity'nin durumu da 2xx ise:
     *       <ul>
     *         <li>Gövde açık bir "access denied / unauthorized" (soft-200 reddi) içeriyorsa ve
     *             taban gövdede bu yoksa -> reddedildi sayılır (yanlış-pozitif önlenir).</li>
     *         <li>Taban gövde doluyken bu identity tamamen boş gövde aldıysa -> belirsiz.</li>
     *         <li>Bunun dışındaki tüm 2xx yanıtlar (boyut farkı %20'den büyük olsa bile, ör. sızan
     *             kayıt ek alanlar içerdiği için tabandan daha uzunsa) -> şüpheli (olası IDOR/BOLA).</li>
     *       </ul>
     *   </li>
     *   <li>Diğer durumlarda -> belirsiz, elle incele.</li>
     * </ul>
     */
    private static IdentityResult evaluate(String name, int baseStatus, int baseSize, String baseBody,
                                               int statusCode, int size, String identityBody) {
        if (!isSuccess(baseStatus) && statusCode >= 300 && statusCode < 400) {
            return new IdentityResult(name, statusCode, size, false,
                    "Inconclusive, the baseline request itself got " + baseStatus + " (expired session?)");
        }
        if (statusCode == 401 || statusCode == 403 || (statusCode >= 300 && statusCode < 400)) {
            return new IdentityResult(name, statusCode, size, false, "Rejected as expected");
        }
        if (isSuccess(baseStatus) && isSuccess(statusCode)) {
            if (!baseBody.isBlank() && identityBody.isBlank()) {
                return new IdentityResult(name, statusCode, size, false, "Inconclusive, review manually (empty 2xx body)");
            }
            if (isSoftDenial(baseBody, identityBody)) {
                return new IdentityResult(name, statusCode, size, false, "Rejected as expected (soft denial in 2xx body)");
            }
            if (looksLikeJson(baseBody) && looksLikeHtml(identityBody)) {
                return new IdentityResult(name, statusCode, size, false,
                        "Inconclusive, review manually (HTML page returned instead of JSON baseline)");
            }
            double difference = baseSize == 0
                    ? (size == 0 ? 0.0 : 1.0)
                    : Math.abs(size - baseSize) / (double) baseSize;
            if (difference < SIZE_TOLERANCE || sharesContent(baseBody, identityBody)) {
                return new IdentityResult(name, statusCode, size, true,
                        "Possible unauthorized access (IDOR/BOLA) — this identity also received a successful response");
            }
            return new IdentityResult(name, statusCode, size, true,
                    "Possible unauthorized access (IDOR/BOLA) — this identity also received a 2xx response (body size differs from baseline)");
        }
        return new IdentityResult(name, statusCode, size, false, "Inconclusive, review manually");
    }

    private static String bodyText(byte[] responseWire) {
        if (responseWire == null || responseWire.length == 0) {
            return "";
        }
        byte[] b = RawHttp.toView(responseWire, true).bodyBytes();
        return new String(b, StandardCharsets.UTF_8).strip();
    }

    /**
     * Whether a 2xx answer refuses the request: it says so in words the owner's answer does not have, or it asks for a
     * password. A login link or form alone is no refusal when the owner's page is still there around it.
     */
    static boolean isSoftDenial(String ownerBody, String otherBody) {
        String owner = ownerBody.toLowerCase(Locale.ROOT);
        String other = otherBody.toLowerCase(Locale.ROOT);
        boolean asksToLogIn = PASSWORD_FIELD.matcher(other).find() && !PASSWORD_FIELD.matcher(owner).find();
        for (String marker : SOFT_DENIAL_MARKERS) {
            if (other.contains(marker) && !owner.contains(marker)) {
                if (!LOGIN_LINKS.contains(marker)) {
                    return true;
                }
                asksToLogIn = true;
            }
        }
        return asksToLogIn && !showsTheSamePage(owner, other);
    }

    private static boolean showsTheSamePage(String owner, String other) {
        Set<String> words = words(owner);
        int total = words.size();
        words.removeAll(words(other));
        return words.size() <= MISSING_WORDS && words.size() * 2 < total;
    }

    /** The distinct words of the visible text. */
    private static Set<String> words(String body) {
        Set<String> words = new HashSet<>();
        Matcher m = WORD.matcher(MARKUP.matcher(body).replaceAll(" "));
        while (m.find()) {
            words.add(m.group());
        }
        return words;
    }

    private static boolean looksLikeJson(String body) {
        return !body.isEmpty() && (body.charAt(0) == '{' || body.charAt(0) == '[');
    }

    private static boolean looksLikeHtml(String body) {
        String lower = body.toLowerCase(Locale.ROOT);
        return lower.startsWith("<!doctype html") || lower.startsWith("<html");
    }

    private static boolean sharesContent(String a, String b) {
        if (a.isEmpty() || b.isEmpty()) {
            return a.equals(b);
        }
        String coreA = stripDelimiters(a);
        String coreB = stripDelimiters(b);
        return (!coreA.isEmpty() && b.contains(coreA)) || (!coreB.isEmpty() && a.contains(coreB));
    }

    private static String stripDelimiters(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && "{[ \t\r\n".indexOf(s.charAt(start)) >= 0) {
            start++;
        }
        while (end > start && "}] \t\r\n".indexOf(s.charAt(end - 1)) >= 0) {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isSuccess(int statusCode) {
        return statusCode >= 200 && statusCode < 300;
    }

    // ---- header enjeksiyonu (istek metninde "Ad: Değer" satırlarını bul/değiştir, yoksa ekle) ----

    /**
     * {@code headerBlock}'taki her "Ad: Değer" satırını sırayla uygular: istek metninde AYNI
     * isimli header varsa değerini değiştirir (yinelenenleri atar), yoksa istek satırından hemen sonraki ilk satıra
     * ekler. {@code headerBlock} boşsa metin değiştirilmeden döner.
     */
    static String applyHeaders(String originalText, String headerBlock) {
        String textValue = originalText;
        if (headerBlock == null || headerBlock.isBlank()) {
            return textValue;
        }
        for (String line : headerBlock.replace("\r\n", "\n").split("\n")) {
            String s = line.strip();
            if (s.isEmpty()) {
                continue;
            }
            int colon = s.indexOf(':');
            if (colon <= 0) {
                continue; // "Ad: Değer" biçiminde değilse bu satır atlanır
            }
            String paramName = s.substring(0, colon).strip();
            String value = s.substring(colon + 1).strip();
            textValue = addOrReplaceHeader(textValue, paramName, value);
        }
        return textValue;
    }

    private static String addOrReplaceHeader(String textValue, String paramName, String value) {
        int sep = textValue.indexOf("\n\n"); // RawHttp.toView başlık ile gövdeyi "\n\n" ile ayırır
        String head = sep < 0 ? textValue : textValue.substring(0, sep);
        String afterBody = sep < 0 ? "" : textValue.substring(sep); // "\n\n" + gövdeyi korur

        String[] lines = head.split("\n", -1);
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0 && lines[i].substring(0, colon).strip().equalsIgnoreCase(paramName)) {
                // Later lines of the same name go: a second Cookie line would still carry the first user's session.
                StringBuilder replaced = new StringBuilder(String.join("\n", java.util.Arrays.copyOf(lines, i)))
                        .append('\n').append(paramName).append(": ").append(value);
                for (int k = i + 1; k < lines.length; k++) {
                    int c = lines[k].indexOf(':');
                    if (c <= 0 || !lines[k].substring(0, c).strip().equalsIgnoreCase(paramName)) {
                        replaced.append('\n').append(lines[k]);
                    }
                }
                return replaced + afterBody;
            }
        }
        // Bulunamadı: istek satırından (lines[0]) hemen sonraki ilk satıra ekle.
        StringBuilder newHead = new StringBuilder(lines[0]).append('\n').append(paramName).append(": ").append(value);
        for (int i = 1; i < lines.length; i++) {
            newHead.append('\n').append(lines[i]);
        }
        return newHead + afterBody;
    }

    // ---- yardımcılar ----

    /** Tek bir istek/yanıt ölçümü: yanıt wire baytları. */
    private record Measurement(byte[] resp) {
    }

    /**
     * İsteği göndermeden önce ~250ms bekler, sonra senkron olarak gönderip yanıtı bekler.
     * Gönderim başarısız olursa {@code join()} istisna fırlatır (çağıran yakalar).
     */
    private Measurement sendAndMeasure(Entry baselineEntry, byte[] requestWire) {
        pause(DELAY_BETWEEN_REQUESTS_MS);
        byte[] resp = upstream.send(baselineEntry.host(), baselineEntry.port(), baselineEntry.tls(), requestWire).join();
        return new Measurement(resp);
    }

    private static void pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
