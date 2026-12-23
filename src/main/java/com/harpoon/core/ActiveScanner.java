package com.harpoon.core;

import com.harpoon.core.insert.InsertionPoint;
import com.harpoon.core.insert.InsertionPoints;
import com.harpoon.core.scan.DifferentialProbe;
import com.harpoon.core.scan.ProbeResult;
import com.harpoon.core.scan.ScanControl;
import com.harpoon.core.scan.ScanSafety;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Yalnızca kullanıcının AÇIKÇA Kapsam'a (Scope) eklediği hedeflere karşı, salt okunur /
 * yan etkisiz gözlem teknikleriyle çalışan aktif tarama motoru. Yetkili pentest / CTF
 * laboratuvarı içindir.
 *
 * <p>Tespit artık <b>kanıt-öncelikli ve farksal</b>dır ({@link DifferentialProbe}): bir sinyal, yalnızca
 * mutasyonun yanıtı, aynı noktaya gönderilen zararsız bir <em>kontrol</em>'ün değiştirmediği biçimde
 * değiştirdiğinde ve bu birkaç karışık turda tekrarlandığında bildirilir. Böylece her isteği geciktiren bir
 * WAF, arka plan yükü ya da her zaman yansıyan statik bir değer yanlış pozitif üretmez. Her bulguya taban
 * çizgisi / mutasyon / kontrol alışverişleri kanıt olarak iliştirilir.
 *
 * <p>Güvenlik ve etik çerçevesi (kesinlikle uyulur):
 * <ul>
 *   <li>Kapsam zorunludur: kapsam boşsa veya hedef kapsam dışındaysa tarama başlatılmaz.</li>
 *   <li>Otomatik olarak yalnızca GET/HEAD istekleri taranır; durum değiştirebilecek diğer metotlar hiç istek
 *       gönderilmeden atlanır.</li>
 *   <li>Hiçbir yıkıcı / veri değiştirici deneme yapılmaz; yalnızca inert işaretçiler, zararsız canary alan
 *       adları (<code>*.harpoon.invalid</code>, hiçbir zaman çözümlenmez) ve farksal gözlem kullanılır.</li>
 *   <li>Kayıt başına en fazla {@value #MAX_PARAMETERS} parametre işlenir ve tüm istekler tek bir
 *       {@link ScanSafety} geçidinden geçer: host başına hız, iş bütçesi, jitter ve kayıt başına sabit bir
 *       istek tavanı ({@value #MAX_REQUESTS_PER_ENTRY}).</li>
 * </ul>
 *
 * <p><b>İstek bütçesi (belgelenmiş).</b> Taban çizgisi bir kez gönderilir ve tüm kontrollerce paylaşılır.
 * Her farksal kontrol en fazla {@value DifferentialProbe#DEFAULT_ROUNDS} karışık sıralı kontrol/mutasyon turu
 * çalıştırır, ama ilk turda sinyal yoksa orada durur: sinyalsiz (olağan) durumda kontrol başına 2 istek, sinyal
 * her turda tekrarlanıyorsa 6 istek. Parametre başına: yansıma 2–7 (yansıma varsa bir istek de işaretleme karakterleri için), hata 1–2 (iz görülürse doğrulama için 2 daha), zamanlama 6–12 (sayısal değerlerde 12–18; bkz. {@link #TIME_PAYLOADS}), dizin gezinme 10–18
 * (yalnız dosya/yol benzeri parametreler), açık yönlendirme 4–8 (yalnız URL benzeri parametreler), OOB 1 istek;
 * kayıt başına ayrıca CORS 2–6 ve Host 2–6 istek. Toplam, {@link ScanSafety} tarafından kayıt başına
 * {@value #MAX_REQUESTS_PER_ENTRY} istekte sabitlenir; tavana ulaşılırsa o kayıt için tarama durur.
 */
public final class ActiveScanner {

    /** İstekler arası nezaket gecikmesi (hedefi bombalamamak için). */
    private static final long DELAY_BETWEEN_REQUESTS_MS = 250L;
    /** OOB kontrolünde geri-çekilmeli (backoff) toplam bekleme üst sınırı — tek atışlık 1.5 sn yerine. */
    private static final long OOB_TOTAL_MS = 10_000L;
    /** Zaman tabanlı enjeksiyon için taban çizgisine göre anlamlı kabul edilen gecikme eşiği. */
    private static final long DELAY_THRESHOLD_MS = 4000L;
    /** Kayıt başına işlenecek en fazla parametre sayısı. */
    private static final int MAX_PARAMETERS = 25;
    /** Kayıt başına gönderilebilecek en fazla istek (ScanSafety tavanı); bkz. sınıf dokümantasyonu. */
    static final int MAX_REQUESTS_PER_ENTRY = 400;

    /**
     * A time-based payload for one database engine and one injection context. Each one delays the query once
     * (an uncorrelated subquery or a stacked statement), not once per row, and adds an {@code AND}, never an
     * {@code OR}, so it neither widens the result set nor multiplies the delay on a large table.
     */
    record TimePayload(String dbms, boolean quoted, String suffix) {

        /** The same statement asking for no delay at all. */
        String zeroDelaySuffix() {
            return suffix.replace("SLEEP(5)", "SLEEP(0)").replace("0:0:5", "0:0:0");
        }
    }

    /** Payloads tried by the timing check, in order; the first confirmed one ends the check for the parameter. */
    static final List<TimePayload> TIME_PAYLOADS = List.of(
            new TimePayload("MySQL", false, " AND (SELECT 1 FROM (SELECT SLEEP(5))x)-- -"),
            new TimePayload("PostgreSQL", false, " AND 1=(SELECT 1 FROM PG_SLEEP(5))-- -"),
            new TimePayload("Microsoft SQL Server", false, ";WAITFOR DELAY '0:0:5'-- -"),
            new TimePayload("MySQL", true, "' AND (SELECT 1 FROM (SELECT SLEEP(5))x)-- -"),
            new TimePayload("PostgreSQL", true, "' AND 1=(SELECT 1 FROM PG_SLEEP(5))-- -"),
            new TimePayload("Microsoft SQL Server", true, "';WAITFOR DELAY '0:0:5'-- -"));

    /** Characters appended by the error check, in order; the second is sent only if the first shows nothing. */
    static final List<String> ERROR_TRIGGERS = List.of("'", "\"");

    /**
     * Veritabanı hata tabanlı enjeksiyon göstergesi olan, her güvenlik eğitiminde geçen kamuya açık hata izleri.
     */
    private static final List<String> ERROR_SIGNATURES = List.of(
            "sql syntax", "sqlstate", "sqlite3::", "ora-01756", "unclosed quotation mark", "npgsql",
            "pg_query(): query failed", "odbc sql server driver", "warning: mysql", "sqlexception",
            "syntax error at or near", "unterminated quoted string", "quoted string not properly terminated",
            "incorrect syntax near", "microsoft ole db provider for sql server", "sqlite_error", "pdoexception",
            "ora-00933", "ora-00921", "db2 sql error", "you have an error in your sql syntax",
            "unrecognized token:", "sqlite3.operationalerror", "sqlsyntaxerrorexception", "sqlgrammarexception",
            "syntax error in sql statement", "in query expression");

    /** Parametrenin dosya/yol gibi dizin gezinmeye açık bir role işaret eden ad/değer ipuçları. */
    private static final String[] TRAVERSAL_HINTS = {
            "file", "path", "page", "doc", "include", "template", "dir", "dosya"};

    /** Dizin gezinmede sızan sistem dosyalarına işaret eden klasik içerik izleri. */
    private static final List<String> TRAVERSAL_CONTENT_MARKERS = List.of(
            "root:x:0:0:", "root:*:0:0:", "daemon:x:", "[extensions]", "[fonts]", "[boot loader]");

    /** World-readable files whose content {@link #TRAVERSAL_CONTENT_MARKERS} recognises. */
    private static final List<String> SYSTEM_FILES = List.of("etc/passwd", "windows/win.ini");

    /**
     * Values that ask for a system file: the plain way up for each file, then the ways around the usual half-hearted
     * filters: an absolute path, {@code ../} that survives being removed once, and the value's own folder in front.
     */
    static List<String> systemFileValues(String original) {
        String up = "../".repeat(8);
        List<String> values = new ArrayList<>();
        SYSTEM_FILES.forEach(file -> values.add(up + file));
        values.add("/" + SYSTEM_FILES.get(0));
        values.add("....//".repeat(8) + SYSTEM_FILES.get(0));
        int folder = original.lastIndexOf('/');
        if (folder > 0 && !original.contains("://")) {
            values.add(original.substring(0, folder + 1) + up + SYSTEM_FILES.get(0));
        }
        return values;
    }

    /** Parametrenin bir URL/hedef taşıdığına işaret eden, OOB kontrolünü tetikleyen ipuçları. */
    private static final String[] OOB_HINTS = {
            "url", "uri", "callback", "webhook", "redirect", "target", "host"};

    /** Parametrenin bir yönlendirme hedefi taşıdığına işaret eden ad ipuçları (açık yönlendirme kontrolü). */
    private static final String[] REDIRECT_HINTS = {
            "url", "uri", "redirect", "redirect_uri", "return", "returnurl", "return_to", "next", "continue",
            "dest", "destination", "target", "goto", "out", "to"};

    // Zararsız canary alan adları: .invalid TLD hiçbir zaman çözümlenmez (RFC 6761), yani inert.
    private static final String REDIRECT_CANARY_T = "t-canary.harpoon.invalid";
    private static final String REDIRECT_CANARY_C = "c-canary.harpoon.invalid";
    private static final String CORS_ORIGIN_T = "https://t-origin.harpoon.invalid";
    private static final String CORS_ORIGIN_C = "https://c-origin.harpoon.invalid";
    private static final String HOST_CANARY_T = "t-host.harpoon.invalid";
    private static final String HOST_CANARY_C = "c-host.harpoon.invalid";

    private final RequestSender upstream;
    private final Scope scope;
    private Supplier<OobBackend> oobSupplier;
    private String oobBindHost;
    private InsertionPoints.Profile profile = InsertionPoints.Profile.LEGACY;
    private long delayThresholdMs = DELAY_THRESHOLD_MS;

    public ActiveScanner(RequestSender upstream, Scope scope) {
        this.upstream = upstream;
        this.scope = scope;
    }

    public ActiveScanner withOob(Supplier<OobBackend> oobSupplier, String oobBindHost) {
        this.oobSupplier = oobSupplier;
        this.oobBindHost = oobBindHost;
        return this;
    }

    public ActiveScanner withExtendedInsertionPoints(boolean extended) {
        this.profile = extended ? InsertionPoints.Profile.ALL : InsertionPoints.Profile.LEGACY;
        return this;
    }

    /** Another threshold for the timing check, so a test does not have to wait for real five-second delays. */
    ActiveScanner withDelayThreshold(long millis) {
        this.delayThresholdMs = millis;
        return this;
    }

    public CompletableFuture<List<Issue>> scan(Entry entry) {
        if (scope.isEmpty() || !scope.contains(entry.host())) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "Add the target to Scope before running an active scan: " + entry.host()));
        }
        Issue skipped = methodGate(entry, DEFAULT_METHODS);
        if (skipped != null) {
            return CompletableFuture.completedFuture(List.of(skipped));
        }
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "harpoon-active-scan");
            t.setDaemon(true);      // closing the window mid-run must not keep the JVM alive
            return t;
        });
        ScanSafety safety = new ScanSafety(ScanControl.politeDelay(DELAY_BETWEEN_REQUESTS_MS), MAX_REQUESTS_PER_ENTRY, 0);
        CompletableFuture<List<Issue>> result = CompletableFuture.supplyAsync(
                () -> scanEntry(entry, safety, oobEnabled() ? OOB_TOTAL_MS : 0), executor);
        result.whenComplete((r, e) -> executor.shutdown());
        return result;
    }

    /**
     * Tarama kuyruğunun (ScanScheduler) giriş noktası: aynı kapılar ve aynı kontroller, ama çağıranın iş
     * parçacığında bloklayıcı çalışır ve profilin {@link ScanControl}'ünü kullanır. OOB beklemesi artık geri-çekilmeli
     * (backoff) toplam üst sınırdır (0 = OOB kontrolü yapılmaz).
     *
     * @throws IllegalStateException the target is out of scope or did not answer, so nothing was tested
     */
    public List<Issue> scanBlocking(Entry entry, ScanControl control, List<String> methods, long oobWaitMs) {
        if (scope.isEmpty() || !scope.contains(entry.host())) {
            throw new IllegalStateException("Add the target to Scope before running an active scan: " + entry.host());
        }
        Issue skipped = methodGate(entry, methods);
        if (skipped != null) {
            return List.of(skipped);
        }
        ScanSafety safety = new ScanSafety(control, MAX_REQUESTS_PER_ENTRY, 0);
        return scanEntry(entry, safety, oobEnabled() ? oobWaitMs : 0);
    }

    private boolean oobEnabled() {
        OobBackend oob = oobSupplier == null ? null : oobSupplier.get();
        return oob != null && oob.isRunning();
    }

    private static final List<String> DEFAULT_METHODS = List.of("GET", "HEAD");

    private static Issue methodGate(Entry entry, List<String> methods) {
        String httpMethod = entry.method() == null ? "" : entry.method().toUpperCase(Locale.ROOT);
        Set<String> allowed = Set.copyOf(methods);
        if (allowed.contains(httpMethod)) {
            return null;
        }
        return new Issue(Severity.INFO, "Active scan skipped",
                "Only " + String.join("/", methods) + " requests are scanned automatically; this entry was skipped "
                        + "because it is " + entry.method() + ", which could change state.",
                entry.host(), entry.path());
    }

    // ---- çekirdek akış (tek iş parçacığında seri/bloklayıcı) ----

    private List<Issue> scanEntry(Entry recorded, ScanSafety safety, long oobTotalMs) {
        List<Issue> issues = new ArrayList<>();
        Entry entry = withoutCacheValidators(recorded);

        // Kapsam kapısının denetim kaydı, taramanın başladığı History kaydını (varsa) taşır.
        DifferentialProbe.Sender sender = wire -> ScopeGuard.withEntry(entry.id(),
                () -> upstream.send(entry.host(), entry.port(), entry.tls(), wire));
        DifferentialProbe diff = new DifferentialProbe(safety).withSender(sender);

        // 1. Taban çizgisi: isteği olduğu gibi tekrar gönder ve ölç; tüm kontroller paylaşır.
        ScanSafety.Timed base;
        try {
            base = sendOnce(safety, entry, entry.request());
        } catch (CancellationException stop) {
            return issues;             // bütçe/iptal: hiçbir şey gönderemeden dur
        } catch (RuntimeException e) {
            // Nothing was tested, so this must not look like a clean result.
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            throw new IllegalStateException("The baseline request got no answer (" + (cause.getMessage() == null
                    ? cause.getClass().getSimpleName() : cause.getMessage()) + ")", e);
        }
        DifferentialProbe.Sample baseSample = DifferentialProbe.baselineSample(entry.request(), base.response(), base.millis());
        Issue.Evidence baseEv = new Issue.Evidence("baseline", entry.request(), base.response(), base.millis());
        String baseLower = safeResponseText(base.response()).toLowerCase(Locale.ROOT);
        Ctx c = new Ctx(entry, safety, diff, baseSample, baseEv, baseLower, oobTotalMs);

        // 2. Parametre listesi: sorgu + form birleşimi, ilk 25 (LEGACY profili).
        List<InsertionPoint> parameters = new ArrayList<>();
        for (InsertionPoint point : InsertionPoints.enumerate(entry.request(), InsertionPoints.Profile.LEGACY)) {
            if (!point.mutable()) {
                continue;   // CSRF/anti-forgery görünümlü parametreler varsayılan olarak değiştirilmez
            }
            parameters.add(point);
        }
        if (parameters.size() > MAX_PARAMETERS) {
            parameters = parameters.subList(0, MAX_PARAMETERS);
        }

        // 3. Her parametre için, sırayla, farksal kontrolleri uygula.
        try {
            byte[] rawRequest = entry.request();
            for (InsertionPoint p : parameters) {
                if (safety.isCancelled()) {
                    return issues;
                }
                // Always the parameter's own byte range: looking for "name=value" as text finds another parameter
                // whose name merely ends the same (xid=1 for id=%31).
                Probe probe = replacement -> RawHttp.refreshStaleContentLength(rawRequest,
                        InsertionPoints.withValue(rawRequest, p, replacement));
                applyChecks(c, issues, p.name(), p.originalValue(), probe);
            }

            // 3b. Genişletilmiş profil (varsayılan KAPALI): JSON, XML, multipart, çerez, başlık ve yol noktaları.
            if (profile == InsertionPoints.Profile.ALL) {
                byte[] originalBytes = entry.request();
                int added = 0;
                for (InsertionPoint point : InsertionPoints.enumerate(originalBytes, InsertionPoints.Profile.ALL)) {
                    if (safety.isCancelled()) {
                        return issues;
                    }
                    if (point.kind() == InsertionPoint.Kind.QUERY || point.kind() == InsertionPoint.Kind.FORM
                            || !point.mutable() || added++ >= MAX_PARAMETERS) {
                        continue;
                    }
                    Probe probe = replacement -> RawHttp.refreshStaleContentLength(originalBytes, InsertionPoints.withValue(originalBytes, point, replacement));
                    applyChecks(c, issues, point.name(), point.originalValue(), probe);
                }
            }

            // 4. Kayıt düzeyinde (parametreye bağlı olmayan) başlık-yansıması kontrolleri.
            corsCheck(c, issues);
            hostHeaderCheck(c, issues);
        } catch (CancellationException stop) {
            return issues;             // kayıt istek tavanı ya da iş bütçesi/iptali: bu kayıtta dur
        }
        return issues;
    }

    /** Taban çizgisi dışındaki tüm kontrolleri tek bir parametre/insertion point için uygular. */
    private void applyChecks(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        reflectionCheck(c, issues, paramName, probe);
        errorCheck(c, issues, paramName, original, probe);
        timingCheck(c, issues, paramName, original, probe);
        traversalCheck(c, issues, paramName, original, probe);
        redirectCheck(c, issues, paramName, original, probe);
        oobCheck(c, issues, paramName, original, probe);
    }

    // ---- (a) Yansıma: değer yanıta birebir yansıyor mu (farksal: kontrolde yok, mutasyonda var) ----

    private void reflectionCheck(Ctx c, List<Issue> issues, String paramName, Probe probe) {
        String marker = "mzk" + Long.toHexString(ThreadLocalRandom.current().nextLong() & 0xffffffffL);
        String controlValue = "mzk" + Long.toHexString(ThreadLocalRandom.current().nextLong() & 0xffffffffL);
        ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                () -> probe.with(controlValue), () -> probe.with(marker), DifferentialProbe.reflection(marker));
        if (!r.confirmed()) {
            return;
        }
        String title = "Reflected parameter: " + paramName;
        byte[] reflected = evidenceResponse(r, "mutation");
        String type = responseHeader(reflected, "Content-Type");
        if (!responseBody(reflected).toLowerCase(Locale.ROOT).contains(marker)) {
            issues.add(newIssue(Severity.LOW, title, "The parameter value was reflected in a response header, not in "
                    + "the body: " + c.entry().path(), c, r.evidence()));
            return;
        }
        if (type != null && !type.isBlank() && !rendersMarkup(type)) {
            issues.add(newIssue(Severity.LOW, title, "The parameter value was reflected in a response of type "
                    + singleLine(type, 80) + ", which a browser does not render as a page: " + c.entry().path(),
                    c, r.evidence()));
            return;
        }
        // One more request tells an exploitable reflection from an encoded one.
        byte[] req = probe.with(marker + MARKUP_PROBE);
        Severity severity = Severity.MEDIUM;
        String what = "The parameter value was reflected unchanged in the response (possible XSS indicator); "
                + "how the page treats markup characters could not be determined: ";
        List<Issue.Evidence> evidence = new ArrayList<>(r.evidence());
        CancellationException stopped = null;
        try {
            ScanSafety.Timed o = req == null ? null : sendOnce(c.safety(), c.entry(), req);
            String body = o == null ? "" : responseBody(o.response());
            if (body.contains(marker)) {
                boolean breaksOut = markupSurvives(body, marker);
                severity = breaksOut ? Severity.MEDIUM : Severity.LOW;
                what = breaksOut
                        ? "The parameter value was reflected with markup characters that work at that place in the page "
                        + "(possible XSS indicator): "
                        : "The parameter value was reflected, but the markup characters that matter at that place in the "
                        + "page came back encoded or removed: ";
                evidence.add(new Issue.Evidence("markup probe", req, o.response(), o.millis()));
            }
        } catch (CancellationException stop) {
            stopped = stop;     // the reflection itself is proven: report it, then stop
        } catch (RuntimeException e) {
            // this one request failed; the reflection itself is proven, only its context stays unknown
        }
        issues.add(newIssue(severity, title, what + c.entry().path(), c, evidence));
        if (stopped != null) {
            throw stopped;
        }
    }

    /** Inert markup characters appended to a reflected marker: both quotes and an unknown element. */
    private static final String MARKUP_PROBE = "'\"<hpn>";
    private static final Pattern URL_ATTRIBUTE = Pattern.compile("(?i)(?<![\\w-])(?:href|src|action|formaction|data)\\s*=\\s*[\"']?$");

    private static boolean rendersMarkup(String contentType) {
        String t = contentType.toLowerCase(Locale.ROOT);
        return t.contains("html") || t.contains("xml") || t.contains("svg");
    }

    /** The start of an event handler attribute, up to the marker; group 1 is the script text before it. */
    private static final Pattern HANDLER_ATTRIBUTE = Pattern.compile("(?i)\\son[a-z]{2,30}\\s*=\\s*(?:\"([^\"]*)|'([^']*))$");

    /**
     * Whether, at any place the marker came back, a character that ends the surrounding context came back with it:
     * {@code <} anywhere; inside a tag or a script string the quote that delimits the value; outside any quote (an
     * unquoted attribute, plain script code) and at the start of a URL attribute ({@code javascript:}) nothing is
     * needed. In an event handler the browser decodes entities first, so an encoded quote ends the string as well.
     */
    static boolean markupSurvives(String body, String marker) {
        for (int i = body.indexOf(marker); i >= 0; i = body.indexOf(marker, i + 1)) {
            int after = i + marker.length();
            String tail = body.substring(after, Math.min(body.length(), after + 60));
            int element = tail.indexOf("<hpn");
            if (element >= 0 && element <= 20) {
                return true;
            }
            // MARKUP_PROBE is '"<hpn>: only what stands before the element name belongs to the value
            int name = tail.indexOf("hpn");
            String value = name < 0 ? tail.substring(0, Math.min(tail.length(), 2)) : tail.substring(0, name);
            int script = scriptStart(body, i);
            if (script >= 0) {
                if (leavesScriptString(body.substring(script, i), value)) {
                    return true;
                }
                continue;
            }
            int tag = body.lastIndexOf('<', i);
            if (tag < 0 || body.lastIndexOf('>', i) > tag || !Character.isLetter(body.charAt(tag + 1))) {
                continue;       // text, a comment, or a '<' that starts no tag
            }
            String before = body.substring(tag, i);
            if (URL_ATTRIBUTE.matcher(before).find()) {
                return true;
            }
            char quote = openQuote(before);
            if (quote == 0 || value.indexOf(quote) >= 0) {
                return true;                    // an unquoted attribute ends at a space
            }
            Matcher handler = HANDLER_ATTRIBUTE.matcher(before);
            if (handler.find() && leavesScriptString(CrawlerEngine.decodeEntities(
                    handler.group(1) != null ? handler.group(1) : handler.group(2)), CrawlerEngine.decodeEntities(value))) {
                return true;
            }
        }
        return false;
    }

    /** Where the script code around {@code at} starts, or -1 when that place is not inside a script element. */
    private static int scriptStart(String body, int at) {
        for (int i = body.lastIndexOf('<', at); i >= 0; i = body.lastIndexOf('<', i - 1)) {
            if (body.regionMatches(true, i, "</script", 0, 8)) {
                return -1;
            }
            if (body.regionMatches(true, i, "<script", 0, 7)) {
                int end = body.indexOf('>', i);
                return end >= 0 && end < at ? end + 1 : -1;
            }
        }
        return -1;
    }

    /** The quote still open at the end of a piece of a tag, or 0. */
    private static char openQuote(String tag) {
        char open = 0;
        for (int i = 0; i < tag.length(); i++) {
            char c = tag.charAt(i);
            if (open == 0 ? c == '"' || c == '\'' : c == open) {
                open = open == 0 ? c : 0;
            }
        }
        return open;
    }

    /**
     * Whether {@code value}, written after the script {@code code}, is code itself: it stands outside a string and a
     * comment, or it holds the quote that ends its string without a backslash before it.
     */
    private static boolean leavesScriptString(String code, String value) {
        char open = 0;              // a quote, '/' in a line comment, '*' in a block comment
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            char next = i + 1 < code.length() ? code.charAt(i + 1) : 0;
            if (open == '*') {
                if (c == '*' && next == '/') {
                    open = 0;
                    i++;
                }
            } else if (c == '\n' && open != '`') {
                open = 0;           // neither a line comment nor a plain string goes past the line
            } else if (open == 0) {
                if (c == '"' || c == '\'' || c == '`') {
                    open = c;
                } else if (c == '/' && (next == '/' || next == '*')) {
                    open = next;
                    i++;
                }
            } else if (open != '/') {
                if (c == '\\') {
                    i++;
                } else if (c == open) {
                    open = 0;
                }
            }
        }
        if (open == 0) {
            return true;
        }
        int quote = open == '"' || open == '\'' ? value.indexOf(open) : -1;
        return quote == 0 || quote > 0 && value.charAt(quote - 1) != '\\';
    }

    private static String responseBody(byte[] response) {
        String text = safeResponseText(response);
        int split = text.indexOf("\n\n");
        return split < 0 ? "" : text.substring(split + 2);
    }

    // ---- (b) Error signature: does a database error trace appear after a quote (compared with the baseline) ----

    private void errorCheck(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        for (String trigger : ERROR_TRIGGERS) {
            byte[] req = probe.with(original + trigger);
            if (req == null) {
                return;
            }
            try {
                ScanSafety.Timed o = sendOnce(c.safety(), c.entry(), req);
                String lower = safeResponseText(o.response()).toLowerCase(Locale.ROOT);
                for (String signature : ERROR_SIGNATURES) {
                    if (lower.contains(signature) && !c.baseLower().contains(signature)) {
                        if (!errorFollowsTheQuote(c, probe, original, trigger, signature, lower)) {
                            return;
                        }
                        String what = trigger.equals("'") ? "a single quote" : "a double quote";
                        issues.add(newIssue(Severity.HIGH, "Error-based injection indicator: " + paramName,
                                "A database error trace ('" + signature + "') appeared after adding " + what
                                        + " to the parameter: " + c.entry().path(), c, mutationEvidence(c, req, o)));
                        return;
                    }
                }
            } catch (CancellationException stop) {
                throw stop;
            } catch (RuntimeException e) {
                // this trigger could not be sent; try the next one
            }
        }
    }

    /**
     * Whether the trace is really caused by the quote: it must come back when the same request is sent again (a page
     * that changes on its own may show it once), and a plain value that is merely unknown must not lead to the same
     * text (a "not found" page that links to an article about SQL syntax). For a number that value is {@code 1-0}: no
     * number to the application, yet valid inside a statement.
     */
    private boolean errorFollowsTheQuote(Ctx c, Probe probe, String original, String trigger, String signature,
                                         String errorPage) {
        boolean numeric = !original.isEmpty() && original.chars().allMatch(Character::isDigit);
        String unknown = original + (numeric ? "-0" : "x");
        try {
            byte[] again = probe.with(original + trigger);
            if (!safeResponseText(sendOnce(c.safety(), c.entry(), again).response()).toLowerCase(Locale.ROOT)
                    .contains(signature)) {
                return false;
            }
            byte[] plain = probe.with(unknown);
            String page = plain == null ? "" : safeResponseText(sendOnce(c.safety(), c.entry(), plain).response())
                    .toLowerCase(Locale.ROOT);
            // A real error may show for the plain value as well ("undefined column"), but not with the same words.
            return !page.contains(signature) || !around(page, unknown, signature)
                    .equals(around(errorPage, original + trigger, signature));
        } catch (CancellationException stop) {
            throw stop;
        } catch (RuntimeException e) {
            return true;        // not comparable: the trace itself was seen
        }
    }

    /** The words next to a signature, without the value that was sent (a page may repeat it, encoded or not). */
    private static String around(String page, String sent, String signature) {
        int at = page.indexOf(signature);
        return page.substring(Math.max(0, at - 40), Math.min(page.length(), at + signature.length() + 40))
                .replace(sent.toLowerCase(Locale.ROOT), "").replaceAll("[^\\p{L} ]", "");
    }

    // ---- (c) Timing: differential + robust statistics (WAF delays and unstable measurements are discarded) ----

    /**
     * Payloads for this value: a numeric value is tried unquoted first and then quoted; any other value only
     * quoted, because an unquoted payload after text cannot be valid SQL.
     */
    static List<TimePayload> timePayloadsFor(String original) {
        boolean numeric = original != null && !original.isEmpty() && original.chars().allMatch(Character::isDigit);
        return TIME_PAYLOADS.stream().filter(p -> p.quoted() || numeric).toList();
    }

    private void timingCheck(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        for (TimePayload payload : timePayloadsFor(original)) {
            ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                    () -> probe.with(original), () -> probe.with(original + payload.suffix()),
                    DifferentialProbe.timing(delayThresholdMs));
            if (r.confirmed()) {
                List<Issue.Evidence> evidence = new ArrayList<>(r.evidence());
                if (slowWithoutADelay(c, probe, original + payload.zeroDelaySuffix(), r, evidence)) {
                    return;     // the target delays this kind of text; the other payloads would look the same
                }
                String reason = r.reasons().isEmpty() ? "" : " (" + r.reasons().get(0) + ")";
                issues.add(newIssue(Severity.HIGH, "Time-based injection indicator: " + paramName,
                        "Response time rose consistently over baseline and control after adding a "
                                + payload.dbms() + " delay (" + (payload.quoted() ? "string" : "numeric")
                                + " context)" + reason + ": " + c.entry().path(), c, evidence));
                return;
            }
        }
    }

    /**
     * Whether the statement is as slow when it asks for a zero delay: then a WAF holds back anything that looks like
     * SQL, or every unknown value is slow, and no database slept. One slow answer may be load, so it is asked twice.
     */
    private boolean slowWithoutADelay(Ctx c, Probe probe, String value, ProbeResult r, List<Issue.Evidence> evidence) {
        byte[] req = probe.with(value);
        if (req == null) {
            return false;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                ScanSafety.Timed o = sendOnce(c.safety(), c.entry(), req);
                if (o.millis() - r.controlTiming().median() < delayThresholdMs) {
                    evidence.add(new Issue.Evidence("zero delay", req, o.response(), o.millis()));
                    return false;
                }
            } catch (CancellationException stop) {
                throw stop;
            } catch (RuntimeException e) {
                return false;       // not comparable: the confirmed rounds stand
            }
        }
        return true;
    }

    // ---- (d) Dizin gezinme: üst dizin geçişi yanıtı, kontrolün değiştirmediği biçimde değiştiriyor mu (farksal) ----

    private void traversalCheck(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        boolean relevant = containsHint(paramName, TRAVERSAL_HINTS) || containsHint(original, TRAVERSAL_HINTS)
                || original.contains("/") || original.contains(".");
        if (!relevant) {
            return;
        }
        String[] trace = new String[1];     // analizörün bulduğu sistem dosyası izi (yoksa null)
        ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                () -> probe.with(original), () -> probe.with("../../../../" + original), traversalAnalyzer(trace, true));
        // The value's own file name does not exist up there, so ask for a file that does (read only).
        for (String value : systemFileValues(original)) {
            if (r.worthReporting() && trace[0] != null) {
                break;
            }
            String[] fileTrace = new String[1];
            ProbeResult f = c.diff().run(c.entry().host(), c.baseSample(), null, () -> probe.with(original),
                    () -> probe.with(value), traversalAnalyzer(fileTrace, false));
            if (f.worthReporting()) {
                r = f;
                trace[0] = fileTrace[0];
            }
        }
        if (!r.worthReporting() || trace[0] == null && (anotherValueDoesTheSame(c, "xq/xq/xq/xq/" + original, probe, r)
                || anotherValueDoesTheSame(c, "xq/xq/xq/../" + original, probe, r))) {
            return;
        }
        if (trace[0] != null && r.confirmed()) {
            issues.add(newIssue(Severity.HIGH, "Directory traversal indicator: " + paramName,
                    "System file content marker ('" + trace[0] + "') appeared after parent-directory traversal: "
                            + c.entry().path(), c, r.evidence()));
        } else if (trace[0] != null || r.confirmed()) {
            issues.add(newIssue(Severity.MEDIUM, "Possible directory traversal indicator: " + paramName,
                    (trace[0] != null
                            ? "System file content marker ('" + trace[0] + "') appeared after parent-directory "
                            + "traversal, but not in every round: "
                            : "The 2xx response changed significantly after adding a parent-directory traversal "
                            + "sequence, while the unchanged control request stayed the same: ")
                            + c.entry().path(), c, r.evidence()));
        }
    }

    /**
     * A changed 2xx page proves nothing when a value that is merely wrong changes it the same way (a soft 404, an
     * empty result list), or one that has a {@code ../} but stays below the folder (a WAF's block page). The comparison
     * values have the length of the traversal one, so an echo does not matter.
     */
    private boolean anotherValueDoesTheSame(Ctx c, String value, Probe probe, ProbeResult traversal) {
        byte[] req = probe.with(value);
        if (req == null) {
            return false;
        }
        try {
            ScanSafety.Timed o = sendOnce(c.safety(), c.entry(), req);
            return !DifferentialProbe.differs(
                    DifferentialProbe.baselineSample(req, evidenceResponse(traversal, "mutation"), 0),
                    DifferentialProbe.baselineSample(req, o.response(), o.millis()), 0.2);
        } catch (CancellationException stop) {
            throw stop;
        } catch (RuntimeException e) {
            return true;    // not comparable, so the change is not evidence
        }
    }

    /**
     * Dizin gezinme karar kuralı. Önce sistem dosyası içerik izi (mutasyonda var; taban ve kontrolde yok), yoksa
     * yanıt biçimi farkı: mutasyon 2xx dönmeli ve tabandan belirgin biçimde ayrılmalı (durum ya da gövde boyutu
     * %50'den fazla), kontrol ise tabanla aynı kalmalı — kendiliğinden değişen dinamik sayfa bulgu üretmez.
     */
    private static DifferentialProbe.Analyzer traversalAnalyzer(String[] traceResult, boolean judgeShape) {
        return ctx -> {
            traceResult[0] = null;
            String baseLower = ctx.baseline().body().toLowerCase(Locale.ROOT);
            for (String trace : TRAVERSAL_CONTENT_MARKERS) {
                List<DifferentialProbe.Sample> hits = ctx.treatments().stream()
                        .filter(s -> s.body().toLowerCase(Locale.ROOT).contains(trace)).toList();
                if (hits.isEmpty() || baseLower.contains(trace)
                        || ctx.controls().stream().anyMatch(s -> s.body().toLowerCase(Locale.ROOT).contains(trace))) {
                    continue;
                }
                traceResult[0] = trace;
                boolean allHit = hits.size() == ctx.treatments().size();
                return DifferentialProbe.Decision.of(
                        allHit ? ProbeResult.Verdict.CONFIRMED : ProbeResult.Verdict.CANDIDATE,
                        "a system file content marker ('" + trace + "') appeared only under the traversal sequence")
                        .withProof(null, hits.get(0));
            }
            if (!judgeShape) {
                return DifferentialProbe.Decision.of(ProbeResult.Verdict.INCONCLUSIVE, "no system file content");
            }
            DifferentialProbe.Sample base = ctx.baseline();
            List<DifferentialProbe.Sample> changed = ctx.treatments().stream()
                    .filter(s -> traversalDiff(base, s)).toList();
            if (changed.isEmpty()) {
                return DifferentialProbe.Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "the traversal sequence did not turn the response into a different successful one");
            }
            if (ctx.controls().stream().anyMatch(s -> DifferentialProbe.differs(base, s, 0.5))) {
                return DifferentialProbe.Decision.of(ProbeResult.Verdict.INCONCLUSIVE,
                        "the response also changes without the traversal sequence (dynamic content)");
            }
            boolean allHit = changed.size() == ctx.treatments().size();
            return DifferentialProbe.Decision.of(
                    allHit ? ProbeResult.Verdict.CONFIRMED : ProbeResult.Verdict.CANDIDATE,
                    "the 2xx response changed significantly under the traversal sequence and not under the control")
                    .withProof(null, changed.get(0));
        };
    }

    /** Mutasyon yanıtı 2xx ve tabandan belirgin biçimde farklı mı (hata→başarı ya da gövde boyutu > %50 değişti). */
    private static boolean traversalDiff(DifferentialProbe.Sample base, DifferentialProbe.Sample s) {
        boolean isSuccess = s.status() >= 200 && s.status() < 300;
        if (!isSuccess || !DifferentialProbe.differs(base, s, 0.5)) {
            return false;
        }
        if (base.status() >= 400) {
            return true;                                    // hata → başarı
        }
        String lower = s.body().toLowerCase(Locale.ROOT);
        return base.status() >= 200 && base.status() < 300 && base.bodyLength() > 0
                && !lower.contains("not found") && !lower.contains("invalid") && !lower.contains("error");
    }

    // ---- (e) Açık yönlendirme: parametre bir canary host'a kurulunca Location aynen onu izliyor mu (farksal) ----

    private void redirectCheck(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        boolean relevant = containsHint(paramName, REDIRECT_HINTS) || looksLikeUrlOrPath(original);
        if (!relevant) {
            return;
        }
        for (String scheme : List.of("https:", "")) {    // "//host" passes a check for "starts with a slash"
            ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                    () -> probe.with(scheme + "//" + REDIRECT_CANARY_C + "/harpoon"),
                    () -> probe.with(scheme + "//" + REDIRECT_CANARY_T + "/harpoon"),
                    redirectAnalyzer(REDIRECT_CANARY_T, REDIRECT_CANARY_C));
            if (!r.worthReporting()) {
                continue;
            }
            Severity sev = r.confirmed() ? Severity.MEDIUM : Severity.LOW;
            issues.add(newIssue(sev, "Open redirect: " + paramName,
                    "The Location header followed an attacker-controlled canary host, so the redirect target is "
                            + "user-controllable: " + c.entry().path(), c, r.evidence()));
            return;
        }
    }

    // ---- (f) OOB: parametre bir OOB URL'siyle değiştirilince hedef bağlanıyor mu — geri-çekilmeli bekleme ----

    private void oobCheck(Ctx c, List<Issue> issues, String paramName, String original, Probe probe) {
        OobBackend oob = oobSupplier == null ? null : oobSupplier.get();
        if (c.oobTotalMs() <= 0 || oob == null || !oob.isRunning()) {
            return;
        }
        String lowerOriginal = original.toLowerCase(Locale.ROOT);
        boolean relevant = lowerOriginal.startsWith("http://") || lowerOriginal.startsWith("https://")
                || containsHint(paramName, OOB_HINTS);
        if (!relevant) {
            return;
        }
        String token = oob.newToken();
        byte[] req = probe.with(oob.httpUrl(oobBindHost, token));
        if (req == null) {
            return;
        }
        try {
            ScanSafety.Timed o = sendOnce(c.safety(), c.entry(), req);
            if (oobPoll(oob, token, c.safety(), c.oobTotalMs())) {
                List<OobEvent> oobEvents = oob.events(token);
                // Olaylar, onları tetikleyen mutasyon isteğinin kanıtında durur.
                issues.add(newIssue(Severity.HIGH, "Out-of-band (OOB) interaction observed: " + paramName,
                        "When the parameter was replaced with an OOB URL, the target connected back to it ("
                                + (oobEvents == null ? 0 : oobEvents.size()) + " event(s)) — possible SSRF/XXE: "
                                + c.entry().path(), c, List.of(new Issue.Evidence("mutation", req, o.response(),
                                o.millis(), oobSummary(oobEvents)))));
            }
        } catch (CancellationException stop) {
            throw stop;
        } catch (RuntimeException e) {
            // atla
        }
    }

    /** OOB özetinde olay başına satır sınırı; fazlası "… and N more" olarak sayılır. */
    private static final int OOB_SUMMARY_LINES = 20;

    /**
     * Kanıt için kısa OOB özeti: olay sayısı, sonra her olay için protokol, kaynak adres ve zaman (UTC). Olayın
     * {@code detail}'i (ör. geri çağrının istek satırı ve başlıkları) bilerek alınmaz: gizli bilgi taşıyabilir.
     * Dinleyiciden (uzak toplayıcıdan da) gelen metin veridir: kontrol karakterleri atılır, uzunluk sınırlanır.
     */
    static String oobSummary(List<OobEvent> oobEvents) {
        if (oobEvents == null || oobEvents.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder().append(oobEvents.size()).append(" OOB event(s)");
        int n = Math.min(oobEvents.size(), OOB_SUMMARY_LINES);
        for (int i = 0; i < n; i++) {
            OobEvent e = oobEvents.get(i);
            sb.append('\n').append(singleLine(e.type(), 16).toUpperCase(Locale.ROOT))
                    .append(" from ").append(singleLine(e.remoteAddress(), 100))
                    .append(" at ").append(java.time.Instant.ofEpochMilli(e.timeMillis()));
        }
        if (oobEvents.size() > n) {
            sb.append("\n… and ").append(oobEvents.size() - n).append(" more");
        }
        return sb.toString();
    }

    private static String singleLine(String s, int max) {
        String t = s == null ? "" : s.replaceAll("\\p{Cntrl}", " ").strip();
        if (t.isEmpty()) {
            return "?";
        }
        return t.length() <= max ? t : t.substring(0, max) + "…";
    }

    /** Olay gelene dek ya da toplam süre dolana dek artan aralıklarla (0.5s→2s) OOB olaylarını yoklar. */
    private boolean oobPoll(OobBackend oob, String token, ScanSafety safety, long totalMs) {
        long waited = 0;
        long step = 500;
        while (waited < totalMs && !safety.isCancelled()) {
            long s = Math.min(step, totalMs - waited);
            safety.sleep(s);
            waited += s;
            List<OobEvent> oobEvents = oob.events(token);
            if (oobEvents != null && !oobEvents.isEmpty()) {
                return true;
            }
            step = Math.min(step * 2, 2000);
        }
        List<OobEvent> oobEvents = oob.events(token);
        return oobEvents != null && !oobEvents.isEmpty();
    }

    // ---- (g) CORS origin yansıması: Origin başlığı ACAO'ya aynen yansıyor mu (farksal; credentials semantiği) ----

    private void corsCheck(Ctx c, List<Issue> issues) {
        ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                () -> requestWithHeader(c.entry().request(), "Origin", CORS_ORIGIN_C),
                () -> requestWithHeader(c.entry().request(), "Origin", CORS_ORIGIN_T),
                corsAnalyzer(CORS_ORIGIN_T, CORS_ORIGIN_C));
        if (!r.confirmed()) {
            return;
        }
        byte[] mutationResponse = evidenceResponse(r, "mutation");
        boolean credentials = "true".equalsIgnoreCase(responseHeader(mutationResponse, "Access-Control-Allow-Credentials"));
        Severity sev = credentials ? Severity.HIGH : Severity.MEDIUM;
        String detail = credentials
                ? "The server reflected an attacker-controlled Origin into Access-Control-Allow-Origin AND allows "
                + "credentials — a cross-origin request can read authenticated responses: " + c.entry().path()
                : "The server reflected an attacker-controlled Origin into Access-Control-Allow-Origin (credentials "
                + "not enabled): " + c.entry().path();
        issues.add(newIssue(sev, "CORS origin reflection", detail, c, r.evidence()));
    }

    // ---- (h) Host başlığı yansıması: Host başlığı mutlak URL'lere (Location/gövde) yansıyor mu (farksal) ----

    private void hostHeaderCheck(Ctx c, List<Issue> issues) {
        ProbeResult r = c.diff().run(c.entry().host(), c.baseSample(), null,
                () -> requestWithHeader(c.entry().request(), "Host", HOST_CANARY_C),
                () -> requestWithHeader(c.entry().request(), "Host", HOST_CANARY_T),
                hostAnalyzer(HOST_CANARY_T, HOST_CANARY_C));
        if (r.confirmed()) {
            issues.add(newIssue(Severity.MEDIUM, "Host header reflection",
                    "An attacker-controlled Host header was reflected into an absolute URL in the response "
                            + "(password-reset poisoning / cache poisoning risk): " + c.entry().path(), c, r.evidence()));
        }
    }

    // ---- analizörler (farksal karar kuralları; trafik göndermezler) ----

    private static DifferentialProbe.Analyzer redirectAnalyzer(String tHost, String cHost) {
        return echoAnalyzer(s -> locationHostEquals(s.response(), tHost), s -> locationHostEquals(s.response(), cHost),
                "the Location host followed each injected canary in every round — the redirect target is "
                        + "attacker-controlled",
                "the Location host matched the injected canary, but not for every treatment and control — worth a look",
                "the redirect target did not follow the injected host");
    }

    private static DifferentialProbe.Analyzer corsAnalyzer(String tOrigin, String cOrigin) {
        return echoAnalyzer(
                s -> tOrigin.equalsIgnoreCase(responseHeader(s.response(), "Access-Control-Allow-Origin")),
                s -> cOrigin.equalsIgnoreCase(responseHeader(s.response(), "Access-Control-Allow-Origin")),
                "Access-Control-Allow-Origin echoed each injected Origin in every round — the allow-list is a "
                        + "reflection",
                "Access-Control-Allow-Origin echoed the injected Origin, but not for every treatment and control",
                "the Origin was not reflected into Access-Control-Allow-Origin");
    }

    private static DifferentialProbe.Analyzer hostAnalyzer(String tHost, String cHost) {
        return echoAnalyzer(s -> appearsInAbsoluteUrl(s, tHost), s -> appearsInAbsoluteUrl(s, cHost),
                "the injected Host was reflected into an absolute URL for each canary in every round",
                "the injected Host was reflected into an absolute URL, but not for every treatment and control",
                "the Host header was not reflected into an absolute URL");
    }

    /**
     * "Canary yankısı" karar kuralı: CONFIRMED yalnızca her mutasyon kendi canary'sini VE her kontrol kendi
     * (farklı) canary'sini yansıttığında — yani yanıt girdiyi izliyor, sabit bir değer değil. Kısmi yankı CANDIDATE.
     * Kanıt olarak yankıyı taşıyan alışverişler seçilir.
     */
    private static DifferentialProbe.Analyzer echoAnalyzer(Predicate<DifferentialProbe.Sample> mutationEcho,
                                                           Predicate<DifferentialProbe.Sample> controlEcho,
                                                           String confirmedText, String candidate, String absent) {
        return ctx -> {
            List<DifferentialProbe.Sample> t = ctx.treatments().stream().filter(mutationEcho).toList();
            List<DifferentialProbe.Sample> k = ctx.controls().stream().filter(controlEcho).toList();
            if (t.isEmpty()) {
                return DifferentialProbe.Decision.of(ProbeResult.Verdict.INCONCLUSIVE, absent);
            }
            boolean allHit = t.size() == ctx.treatments().size() && !k.isEmpty() && k.size() == ctx.controls().size();
            return DifferentialProbe.Decision.of(
                    allHit ? ProbeResult.Verdict.CONFIRMED : ProbeResult.Verdict.CANDIDATE, allHit ? confirmedText : candidate)
                    .withProof(k.isEmpty() ? null : k.get(0), t.get(0));
        };
    }

    // ---- yardımcılar ----

    /** Bir parametre/insertion point için denenen değeri gönderilecek isteğe çeviren adım; {@code null} = atla. */
    @FunctionalInterface
    private interface Probe {
        byte[] with(String newValue);
    }

    /** Tek bir taramaya özgü, kontroller arasında paylaşılan bağlam. */
    private record Ctx(Entry entry, ScanSafety safety, DifferentialProbe diff,
                       DifferentialProbe.Sample baseSample, Issue.Evidence baseEv, String baseLower,
                       long oobTotalMs) {
    }

    private ScanSafety.Timed sendOnce(ScanSafety safety, Entry entry, byte[] req) {
        return safety.send(entry.host(), () -> ScopeGuard.withEntry(entry.id(),
                () -> upstream.send(entry.host(), entry.port(), entry.tls(), req)));
    }

    /** Bulguyu kurar ve taban çizgisi kanıtını her zaman en başa iliştirir. */
    private static Issue newIssue(Severity sev, String title, String detail, Ctx c, List<Issue.Evidence> evidenceList) {
        List<Issue.Evidence> allHit = new ArrayList<>();
        allHit.add(c.baseEv());
        if (evidenceList != null) {
            for (Issue.Evidence e : evidenceList) {
                if (!"baseline".equals(e.label())) {
                    allHit.add(e);
                }
            }
        }
        return new Issue(sev, title, detail, c.entry().host(), c.entry().path()).withEvidence(allHit);
    }

    private static List<Issue.Evidence> mutationEvidence(Ctx c, byte[] req, ScanSafety.Timed o) {
        return List.of(new Issue.Evidence("mutation", req, o.response(), o.millis()));
    }

    private static byte[] evidenceResponse(ProbeResult r, String label) {
        for (Issue.Evidence e : r.evidence()) {
            if (label.equals(e.label())) {
                return e.response();
            }
        }
        return null;
    }

    /** Özgün istek metnine bir başlığı ekler/değiştirir (mevcut aynı adlı başlıklar atılır). Netty refcount yok. */
    static byte[] requestWithHeader(byte[] request, String paramName, String value) {
        RawHttp.View v = RawHttp.toView(request, false);
        String text = v.text();
        int i = text.indexOf("\n\n");
        String head = i < 0 ? text : text.substring(0, i);
        String remaining = i < 0 ? "" : text.substring(i);
        StringBuilder replacement = new StringBuilder();
        boolean first = true;
        for (String line : head.split("\n", -1)) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(paramName)) {
                continue;               // eski başlığı at
            }
            replacement.append(first ? "" : "\n").append(line);
            first = false;
        }
        replacement.append("\n").append(paramName).append(": ").append(value);
        return RawHttp.fromView(replacement + remaining, v.bodyCharset());
    }

    private static final Pattern CACHE_VALIDATOR = Pattern.compile("(?im)^(?:if-none-match|if-modified-since)[ \\t]*:[^\\n]*\\n");

    /**
     * The same entry without If-None-Match and If-Modified-Since. A browser sends them for a page it has seen before,
     * and the target then answers 304 without a body, whatever the parameters or the user are: nothing to compare.
     */
    public static Entry withoutCacheValidators(Entry entry) {
        byte[] request = entry.request();
        if (request == null) {
            return entry;
        }
        String text = new String(request, StandardCharsets.ISO_8859_1);
        int split = text.indexOf("\r\n\r\n");
        String head = split < 0 ? text : text.substring(0, split + 2);
        String kept = CACHE_VALIDATOR.matcher(head).replaceAll("");
        if (kept.length() == head.length()) {
            return entry;
        }
        return new Entry(entry.id(), entry.timeMillis(), entry.tls(), entry.host(), entry.port(), entry.method(),
                entry.path(), entry.status(), (kept + text.substring(head.length())).getBytes(StandardCharsets.ISO_8859_1),
                entry.response(), entry.durationMillis(), entry.requestBody(), entry.responseBody(), entry.full());
    }

    private static String responseHeader(byte[] resp, String paramName) {
        if (resp == null) {
            return null;
        }
        io.netty.handler.codec.http.FullHttpResponse res = null;
        try {
            res = RawHttp.parseResponse(resp);
            return res.headers().get(paramName);
        } catch (RuntimeException e) {
            return null;
        } finally {
            if (res != null) {
                io.netty.util.ReferenceCountUtil.release(res);
            }
        }
    }

    private static boolean locationHostEquals(byte[] resp, String host) {
        String loc = responseHeader(resp, "Location");
        int status = RawHttp.responseStatus(resp);
        if (loc == null || status < 300 || status >= 400) {
            return false;       // with any other status (201 Created, say) the browser does not go there
        }
        try {
            String h = URI.create(loc.trim()).getHost();
            return host.equalsIgnoreCase(h);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean appearsInAbsoluteUrl(DifferentialProbe.Sample s, String host) {
        String loc = responseHeader(s.response(), "Location");
        if (loc != null) {
            try {
                if (host.equalsIgnoreCase(URI.create(loc.trim()).getHost())) {
                    return true;
                }
            } catch (RuntimeException ignored) {
                // gövdeye bak
            }
        }
        String body = s.body().toLowerCase(Locale.ROOT);
        String h = host.toLowerCase(Locale.ROOT);
        return body.contains("//" + h) || body.contains("://" + h);
    }

    private static boolean looksLikeUrlOrPath(String value) {
        String d = value.toLowerCase(Locale.ROOT);
        return d.startsWith("http://") || d.startsWith("https://") || d.startsWith("//") || d.startsWith("/");
    }

    private static String safeResponseText(byte[] responseWire) {
        try {
            return RawHttp.toView(responseWire, true).text();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static boolean containsHint(String textValue, String[] hints) {
        String lower = textValue.toLowerCase(Locale.ROOT);
        for (String ip : hints) {
            if (lower.contains(ip)) {
                return true;
            }
        }
        return false;
    }
}
