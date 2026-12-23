package com.harpoon.core;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * {@link Upstream#send} ile aynı imzaya sahip, drop-in bir sarmalayıcı: isteği normal gönderir,
 * yanıt bir {@link SessionRule}'u tetiklerse (ör. oturum süresi dolmuşsa) kuralın macro'sunu
 * çalıştırıp taze bir değer çıkarır, bu değeri orijinal isteğe enjekte eder ve isteği BİR KEZ daha
 * dener. Böylece Requester/Fuzzer/ActiveScanner/Crawler gibi her yerde {@code engine.upstream}
 * yerine kullanılabilir.
 *
 * <p>Macro çalıştırma bloklayıcıdır ({@code .join()}); Netty olay döngüsü iş parçacığını
 * kilitlememek için yeniden-deneme akışı ayrı bir arka plan havuzunda yürütülür.
 *
 * <p>Tek uçuş (single-flight): aynı (kural, host, port, tls) için tetiklenen yanıtlar tek bir macro çalıştırmasını
 * paylaşır. İlk tetikleyen macro'yu başlatır; o sürerken tetikleyenler onun sonucunu bekler, değer çıkarıldıktan
 * sonra {@value #FRESHNESS_MILLIS} ms içinde tetikleyenler de aynı değeri kullanır. Böylece bir yanıtta kuralı
 * tetikleyen 50 eşzamanlı istek hedefe 50 giriş macro'su göndermez. Her istek kendi isteğini yine en fazla bir kez
 * yeniden dener; başarısız bir çalıştırma saklanmaz.
 */
public final class SessionAwareSender implements RequestSender, AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(SessionAwareSender.class);

    /** Çıkarılan bir değer, çıkarıldıktan sonra bu kadar süre içinde tetiklenen yanıtlar için yeniden kullanılır. */
    public static final long FRESHNESS_MILLIS = 2_000;

    private final Upstream upstream;
    private final SessionRules rules;

    private static final ThreadLocal<Boolean> WITHOUT_RULES = new ThreadLocal<>();

    /**
     * Runs {@code send} with the session rules switched off for the requests it starts on this thread. The access
     * control tests send a request as another user and want to see it refused: a rule that answers the 401 by logging
     * the recorded user in and trying again would show that user's page as the other one's.
     */
    static <T> T withoutRules(java.util.function.Supplier<T> send) {
        WITHOUT_RULES.set(true);
        try {
            return send.get();
        } finally {
            WITHOUT_RULES.remove();
        }
    }

    /** Bir tek-uçuş grubunun kimliği; host büyük/küçük harf duyarsızdır. */
    private record RefreshKey(SessionRule rule, String host, int port, boolean tls) {
    }

    private static final long FRESHNESS_NANOS = FRESHNESS_MILLIS * 1_000_000L;
    /** Bitmiş çalıştırmalar bu kadar süre sonra haritadan atılır (yalnızca temizlik; davranışı etkilemez). */
    private static final long FORGET_NANOS = 60_000L * 1_000_000L;

    /** Sürmekte olan ya da bitmiş bir macro çalıştırması. */
    private static final class Refresh {
        final CompletableFuture<String> value = new CompletableFuture<>();
        /** Çalıştırmanın bittiği an ({@code System.nanoTime()}); {@code value} tamamlanmadan ÖNCE yazılır. */
        volatile long endedAt;

        /** {@code triggeredAt}'ta tetiklenen bir yanıt bu çalıştırmanın sonucunu (ya da hatasını) mı almalı. */
        boolean serves(long triggeredAt) {
            if (!value.isDone()) {
                return true;                                   // sürüyor: onu bekle
            }
            return value.isCompletedExceptionally()
                    ? triggeredAt - endedAt < 0                // başarısız: yalnızca o sürerken tetiklenenler için
                    : triggeredAt - endedAt < FRESHNESS_NANOS; // başarılı: kısa bir süre daha taze
        }
    }

    private final java.util.concurrent.ConcurrentHashMap<RefreshKey, Refresh> refreshes =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** Yanıt ve tetiklendiği an (havuz kuyruğunda bekleme tazelik penceresinden yemesin diye geldiği anda alınır). */
    private record Arrived(byte[] response, long at) {
    }

    /** Macro + yeniden-deneme bu havuzda koşar (olay döngüsünü bloklamamak için); daemon iş parçacıkları. */
    private final ExecutorService worker = boundedWorker();

    /** Up to {@value #MAX_WORKERS} macro runs at a time; a target that triggers a rule on every response queues. */
    static final int MAX_WORKERS = 8;

    private static ExecutorService boundedWorker() {
        java.util.concurrent.ThreadPoolExecutor pool = new java.util.concurrent.ThreadPoolExecutor(MAX_WORKERS, MAX_WORKERS,
                30, java.util.concurrent.TimeUnit.SECONDS, new java.util.concurrent.LinkedBlockingQueue<>(), r -> {
            Thread t = new Thread(r, "harpoon-session");
            t.setDaemon(true);
            return t;
        });
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    public SessionAwareSender(Upstream upstream, SessionRules rules) {
        this.upstream = upstream;
        this.rules = rules;
    }

    public boolean requiresResponse(String host) { return rules.rules().stream().anyMatch(r -> r.isEnabled() && r.matchesHost(host)); }

    public Upstream upstream() {
        return upstream;
    }

    /**
     * {@link Upstream#send} ile aynı imza. Normal gönderir; yanıt gelince host'a uyan ve tetiklenen
     * İLK etkin kuralı bulur. Bulursa macro'yu çalıştırıp çıkan değişkeni orijinal isteğe enjekte
     * eder ve isteği EN FAZLA bir kez yeniden gönderip bu ikinci yanıtı döner (ikinci yanıt yine
     * tetiklese bile tekrar denenmez). Hiçbir kural uymazsa ya da macro sırasında istisna olursa
     * orijinal yanıt olduğu gibi döner.
     */
    @Override
    public CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] requestWire) {
        if (WITHOUT_RULES.get() != null) {
            return upstream.send(host, port, tls, requestWire);
        }
        if (!requiresResponse(host)) {
            // Bu host için kural yoksa hiçbir kural tetiklenemez: başka bir host'un macro'larıyla dolu olabilecek
            // iş parçacığı havuzuna girmeden doğrudan gönder.
            return upstream.send(host, port, tls, requestWire);
        }
        // Kapsam kapısı için gönderen (Requester, Fuzzer, proxy ...) bu iş parçacığında bilinir; macro ve
        // yeniden deneme başka iş parçacığında koştuğu için burada yakalanıp orada yeniden kurulur.
        ScopeGuard.Source source = ScopeGuard.currentSource();
        // Denetim kaydı için kaynak History kaydı ve akış kimliği de aynı şekilde taşınır (bir kerelik override
        // ilk istekte tüketildiği için yeniden deneme onu görmez).
        ScopeGuard.Carried carried = ScopeGuard.carry();
        return upstream.send(host, port, tls, requestWire)
                .thenApply(response -> new Arrived(response, System.nanoTime()))
                .thenComposeAsync(arrived -> {
                    byte[] response = arrived.response();
                    try {
                        SessionRule rule = firstMatchingRule(host, response);
                        if (rule == null) {
                            return CompletableFuture.completedFuture(response);
                        }
                        return CompletableFuture.completedFuture(retryWithMacro(rule, source, carried, host, port,
                                tls, requestWire, response, arrived.at()));
                    } catch (RuntimeException e) {
                        LOGGER.error("SessionAwareSender: rule evaluation failed for host=" + LogSafe.of(host) + " (tls=" + tls + "): " + LogSafe.of(e.getMessage()), e);
                        return CompletableFuture.completedFuture(response);
                    }
                }, worker);
    }

    @Override
    public void close() {
        worker.shutdown();
        refreshes.clear();
    }

    private SessionRule firstMatchingRule(String host, byte[] response) {
        for (SessionRule r : rules.rules()) {
            if (r.isEnabled() && r.matchesHost(host) && r.triggers(response)) {
                return r;
            }
        }
        return null;
    }

    private byte[] retryWithMacro(SessionRule rule, ScopeGuard.Source source, ScopeGuard.Carried carried,
                                       String host, int port, boolean tls,
                                       byte[] requestWire, byte[] originalResponse, long triggeredAtNanos) {
        try {
            // Kural bir macro'yu ya da bir OAuth2 token profilini adıyla seçer; ikisi de aynı yoldan çalışır.
            SessionAction macro = rules.findAction(rule.macroName()).orElse(null);
            if (macro == null) {
                LOGGER.warn("SessionAwareSender: macro not found: \"{}\" (host={}:{})",
                        LogSafe.of(rule.macroName()), LogSafe.of(host), port);
                return originalResponse;
            }
            String extracted = freshValue(rule, macro, host, port, tls, triggeredAtNanos);
            if (extracted.isEmpty() && rule.extractedVariableName() != null && !rule.extractedVariableName().isEmpty()) {
                // The login did not work. Sending "session=" would only overwrite the credential the request has.
                return originalResponse;
            }
            byte[] newRequest = rule.inject(requestWire, extracted);
            // İKİNCİ ve SON deneme: bu yanıtı olduğu gibi döndür; sonsuz döngüyü önlemek için tekrar denenmez.
            return carried.run(source, () -> upstream.send(host, port, tls, newRequest)).join();
        } catch (RuntimeException e) {
            // macro/yeniden-deneme başarısız: orijinal yanıta düş, proxy'yi çökertme
            LOGGER.error("SessionAwareSender: macro \"{}\" retry failed for host={}:{} (tls={}): {}",
                    LogSafe.of(rule.macroName()), LogSafe.of(host), port, tls, LogSafe.of(e.getMessage()), e);
            return originalResponse;
        }
    }

    /**
     * Kuralın değişkeni için kullanılacak değer: aynı anahtar için bir çalıştırma sürüyorsa onun sonucu (beklenir),
     * az önce bitmiş bir çalıştırma bu tetiklenmeye hâlâ tazeyse onun değeri, değilse yeni bir macro çalıştırması.
     * Haritada yalnızca atomik işlemler yapılır; macro ağdayken hiçbir kilit tutulmaz. Başarısız bir çalıştırma
     * yalnızca o sürerken tetiklenen yanıtları düşürür (istisna; havuz kuyruğunda bekleyenler dahil) ve saklanmaz:
     * bittikten sonra tetiklenen ilk yanıt macro'yu yeniden çalıştırır.
     */
    private String freshValue(SessionRule rule, SessionAction macro, String host, int port, boolean tls, long triggeredAtNanos) {
        RefreshKey key = new RefreshKey(rule, host.toLowerCase(java.util.Locale.ROOT), port, tls);
        while (true) {
            Refresh current = refreshes.get(key);
            if (current != null && current.serves(triggeredAtNanos)) {
                try {
                    return current.value.join();
                } catch (java.util.concurrent.CompletionException e) {
                    throw e.getCause() instanceof RuntimeException r ? r : e;
                }
            }
            Refresh mine = new Refresh();
            boolean claimed = current == null ? refreshes.putIfAbsent(key, mine) == null
                    : refreshes.replace(key, current, mine);
            if (claimed) {
                return runTask(mine, rule, macro, host, port, tls);
            }
            // Başka bir istek aynı anda yeni bir çalıştırma başlattı: onunkine katıl.
        }
    }

    private String runTask(Refresh mine, SessionRule rule, SessionAction macro, String host, int port, boolean tls) {
        long now = System.nanoTime();
        // Çoktan bitmiş çalıştırmaları (ve tuttukları değerleri) bırak: harita küçük kalır.
        refreshes.values().removeIf(r -> r != mine && r.value.isDone() && now - r.endedAt >= FORGET_NANOS);
        try {
            // Macro adımları kendi kaynağıyla (MACRO) kapsam kapısından geçer.
            Map<String, String> variables = macro.run(ScopeGuard.tag(ScopeGuard.Source.MACRO, upstream), host, port, tls);
            String extracted = variables.getOrDefault(rule.extractedVariableName(), "");
            if (extracted.isEmpty() && rule.extractedVariableName() != null && !rule.extractedVariableName().isEmpty()) {
                LOGGER.warn("SessionAwareSender: macro \"{}\" extracted empty value for variable \"{}\" (host={}:{})",
                        LogSafe.of(macro.name()), LogSafe.of(rule.extractedVariableName()), LogSafe.of(host), port);
            }
            mine.endedAt = System.nanoTime();   // tamamlanmadan ÖNCE: bekleyen herkes tutarlı bir durum görür
            mine.value.complete(extracted);
            return extracted;
        } catch (RuntimeException | Error e) {
            // Her durumda tamamlanır (yoksa bekleyenler takılırdı). Hata saklanmaz: bundan sonra tetiklenen ilk
            // yanıt (serves() false) yeni bir çalıştırma başlatır.
            mine.endedAt = System.nanoTime();
            mine.value.completeExceptionally(e);
            throw e;
        }
    }
}
