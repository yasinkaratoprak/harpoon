package com.harpoon.core;

import com.harpoon.core.check.Matcher;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * Aynı isteği tekrar tekrar göndererek (ör. her seferinde yeni bir session/CSRF token döndüren
 * bir giriş uç noktası) yanıtlardan token örnekleri toplar ve {@link TokenAnalysis} ile
 * istatistiksel olarak analiz eder.
 *
 * <p>Kapsam zorunludur ve hedefi bombalamamak için istekler seri ve nezaket gecikmesiyle
 * gönderilir; {@link ActiveScanner}'daki güvenlik deseniyle tutarlıdır.
 */
public final class TokenAnalyzerEngine {

    /** İzin verilen en fazla örnek sayısı (daha büyüğü otomatik bu değere düşürülür). */
    private static final int MAX_SAMPLE_COUNT = 500;
    /** Hedefi bombalamamak için istekler arası nezaket gecikmesi. */
    private static final long DELAY_BETWEEN_SAMPLES_MS = 150L;

    private TokenAnalyzerEngine() {
    }

    /** Çalışan bir analizin iptal tutamağı ve canlı ilerleme bilgisi. */
    public static final class Handle {
        private final AtomicBoolean cancelled = new AtomicBoolean();
        private final AtomicInteger done = new AtomicInteger();
        private final int total;
        private final CompletableFuture<TokenAnalysis.Result> future;

        private Handle(int total, CompletableFuture<TokenAnalysis.Result> future) {
            this.total = total;
            this.future = future;
        }

        public CompletableFuture<TokenAnalysis.Result> future() {
            return future;
        }

        /** Kalan örnekleri göndermeden analizi durdurur; future {@link CancellationException} ile biter. */
        public void cancel() {
            cancelled.set(true);
        }

        public boolean isCancelled() {
            return cancelled.get();
        }

        /** Şimdiye kadar gönderilen istek sayısı. */
        public int sent() {
            return done.get();
        }

        public int total() {
            return total;
        }
    }

    /**
     * {@code requestWire}'ı AYNEN (değiştirmeden) en fazla {@code sampleCount} kez seri olarak
     * gönderir; her yanıtta {@code extractRegex}'in ilk eşleşmesinin 1. yakalama grubunu token
     * olarak toplar (eşleşme yoksa o örnek sessizce atlanır, tarama devam eder). Toplanan
     * tokenler {@link TokenAnalysis#analyze(List)} ile analiz edilir.
     *
     * @param scope       kapsam kontrolü için; boşsa veya {@code host} kapsam dışındaysa hiçbir
     *                    istek gönderilmeden {@link IllegalStateException} ile başarısız olur
     * @param extractRegex tam 1 yakalama grubu beklenen desen (ör. {@code Set-Cookie: session=([a-zA-Z0-9]+)})
     * @param sampleCount  istenen örnek sayısı; en fazla {@value #MAX_SAMPLE_COUNT}'e sınırlanır
     * @return en az 2 token çıkarılamazsa {@link IllegalStateException} ile tamamlanmış başarısız
     *         bir future; aksi halde analiz sonucu
     */
    public static CompletableFuture<TokenAnalysis.Result> run(
            RequestSender upstream, Scope scope, String host, int port, boolean tls,
            byte[] requestWire, Pattern extractRegex, int sampleCount) {
        return start(upstream, scope, host, port, tls, requestWire, extractRegex, sampleCount).future();
    }

    /** {@link #run} ile aynıdır ama iptal edilebilir ve ilerleme sorgulanabilir bir {@link Handle} döner. */
    public static Handle start(
            RequestSender upstream, Scope scope, String host, int port, boolean tls,
            byte[] requestWire, Pattern extractRegex, int sampleCount) {

        // Kapı: Kapsam zorunlu (ActiveScanner'daki gibi) — kontrol senkron yapılır, hiçbir istek atılmadan döner.
        if (scope.isEmpty() || !scope.contains(host)) {
            return new Handle(0, CompletableFuture.failedFuture(new IllegalStateException(
                    "Add the target to Scope before running Entropy: " + host)));
        }

        int effectiveSampleCount = Math.min(sampleCount, MAX_SAMPLE_COUNT);

        // Tüm akış tek iş parçacıklı bir executor'da seri yürütülür; iş bitince executor kapatılır.
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "harpoon-token analyzer");
            t.setDaemon(true);      // closing the window mid-run must not keep the JVM alive
            return t;
        });
        Handle[] self = new Handle[1];
        CompletableFuture<TokenAnalysis.Result> result = new CompletableFuture<>();
        self[0] = new Handle(effectiveSampleCount, result);
        CompletableFuture.supplyAsync(
                        () -> collect(self[0], upstream, host, port, tls, requestWire, extractRegex, effectiveSampleCount),
                        executor)
                .whenComplete((r, e) -> {
                    if (e != null) {
                        result.completeExceptionally(e);
                    } else {
                        result.complete(r);
                    }
                    executor.shutdown();
                });
        return self[0];
    }

    // ---- çekirdek akış (tek iş parçacığında seri/bloklayıcı; ActiveScanner'daki desenle tutarlı) ----

    private static TokenAnalysis.Result collect(Handle handle, RequestSender upstream, String host, int port, boolean tls,
            byte[] requestWire, Pattern extractRegex, int sampleCount) {
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < sampleCount; i++) {
            if (handle.isCancelled()) {
                throw new CancellationException("Token analysis cancelled");
            }
            pause(DELAY_BETWEEN_SAMPLES_MS);
            if (handle.isCancelled()) {
                throw new CancellationException("Token analysis cancelled");
            }
            handle.done.incrementAndGet();
            try {
                byte[] resp = upstream.send(host, port, tls, requestWire).join();
                String textValue = RawHttp.toView(resp, true).text();
                String token = Matcher.search(extractRegex, textValue,
                        m -> m.find() && m.groupCount() >= 1 ? m.group(1) : null);
                if (token != null) {
                    tokens.add(token);
                }
            } catch (RuntimeException e) {
                // bu örnek (ör. bağlantı hatası, ayrıştırma hatası) atlanır, toplama devam eder
            }
        }
        if (tokens.size() < 2) {
            throw new IllegalStateException(
                    "Could not extract enough tokens from the responses (at least 2 required, found " + tokens.size() + "); "
                            + "check the regex and the response.");
        }
        return TokenAnalysis.analyze(tokens);
    }

    private static void pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
