package com.harpoon.core;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Tek bir eklentinin hook hatalarının kaydı: sınırlı bir halka tampon (son {@link #RING_SIZE} hata),
 * ardışık hata sayacı ve otomatik devre dışı bırakma durumu. {@link ExtensionManager} tarafından
 * yönetilir; tüm metotlar thread-safe'tir (proxy thread'leri yazar, UI okur).
 *
 * <p>Gizlilik: kayda yalnızca hook adı, zaman, istisna sınıfı/mesajı ve yığın izi girer. İstek/yanıt
 * gövdeleri ASLA saklanmaz.
 */
public final class ExtensionHealth {

    /** Halka tamponda tutulan en fazla hata sayısı. */
    public static final int RING_SIZE = 20;

    private static final int MAX_SUMMARY_CHARS = 300;
    private static final int MAX_STACK_CHARS = 4000;

    /** Hatanın oluştuğu hook. */
    public enum Hook {
        REQUEST("onRequest"), RESPONSE("onResponse"), WEBSOCKET("onWebSocketFrame"), INIT("init");

        private final String label;

        Hook(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /**
     * Tek bir hook hatası. {@code summary} tek satırlıdır; {@code stackTrace} kırpılmış olabilir.
     * {@code durationMillis} hook'un ne kadar sürdüğü (zaman aşımında süre sınırı), {@code flowId} ilgili akışın
     * korelasyon kimliğidir (bilinmiyorsa 0).
     */
    public record Error(Instant at, Hook hook, String summary, String stackTrace, long durationMillis, long flowId) {}

    /** Anlık, değişmez görünüm. {@code recent} en yeniden en eskiye sıralıdır. */
    public record Snapshot(int totalErrors, int consecutiveFailures, String autoDisableReason, List<Error> recent) {
        public boolean autoDisabled() {
            return autoDisableReason != null;
        }

        static Snapshot empty() {
            return new Snapshot(0, 0, null, List.of());
        }
    }

    private final ArrayDeque<Error> ring = new ArrayDeque<>();
    private int totalErrors;
    private int consecutiveFailures;
    /** Failures in a row per hook: the default onResponse always works and must not hide an onRequest that never does. */
    private final Map<Hook, Integer> hookFailures = new EnumMap<>(Hook.class);
    private String autoDisableReason;

    /** A successful call: resets the overall counter and the one of this hook (the history stays). */
    synchronized void recordSuccess(Hook hook) {
        consecutiveFailures = 0;
        hookFailures.remove(hook);
    }

    /**
     * Bir hata kaydeder. Ardışık hata sayısı (toplamda ya da bu hook için) {@code threshold}'a ulaşır ve eklenti henüz
     * otomatik devre dışı bırakılmamışsa {@code true} döner; çağıran eklentiyi devre dışı bırakmalıdır.
     */
    synchronized boolean recordFailure(Hook hook, Throwable t, int threshold) {
        return recordFailure(hook, t, threshold, 0, 0);
    }

    /** Süre ve akış kimliğiyle birlikte kaydeder; dönüş değeri {@link #recordFailure(Hook, Throwable, int)} gibidir. */
    synchronized boolean recordFailure(Hook hook, Throwable t, int threshold, long durationMillis, long flowId) {
        add(hook, t, durationMillis, flowId);
        consecutiveFailures++;
        int inARow = Math.max(consecutiveFailures, hookFailures.merge(hook, 1, Integer::sum));
        if (autoDisableReason == null && inARow >= threshold) {
            autoDisableReason = "quarantined after " + inARow + " consecutive failures (last: " + hook.label() + ": "
                    + summarize(t) + ")";
            return true;
        }
        return false;
    }

    /** A call skipped only because the workers were busy: listed like a failure, but it never leads to quarantine. */
    synchronized void recordSkipped(Hook hook, Throwable t, long durationMillis, long flowId) {
        add(hook, t, durationMillis, flowId);
    }

    private void add(Hook hook, Throwable t, long durationMillis, long flowId) {
        ring.addLast(new Error(Instant.now(), hook, summarize(t), stackOf(t), durationMillis, flowId));
        while (ring.size() > RING_SIZE) {
            ring.pollFirst();
        }
        totalErrors++;
    }

    /** Yeniden etkinleştirme: ardışık sayaç ve otomatik devre dışı durumu sıfırlanır; hata geçmişi kalır. */
    synchronized void reset() {
        consecutiveFailures = 0;
        hookFailures.clear();
        autoDisableReason = null;
    }

    /** Yeniden açılışta manifest'ten: eklenti önceki oturumda karantinaya alınmıştı, nedeni görünür kalsın. */
    synchronized void restoreQuarantine(String reason) {
        autoDisableReason = reason;
    }

    synchronized Snapshot snapshot() {
        List<Error> recent = new ArrayList<>(ring);
        Collections.reverse(recent);
        int inARow = hookFailures.values().stream().mapToInt(Integer::intValue).reduce(consecutiveFailures, Math::max);
        return new Snapshot(totalErrors, inARow, autoDisableReason, List.copyOf(recent));
    }

    private static String summarize(Throwable t) {
        String msg = t.getMessage();
        String text = msg == null ? t.getClass().getName() : t.getClass().getName() + ": " + msg;
        text = text.replaceAll("\\s+", " ").trim();
        return text.length() <= MAX_SUMMARY_CHARS ? text : text.substring(0, MAX_SUMMARY_CHARS) + "…";
    }

    private static String stackOf(Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        String s = sw.toString();
        return s.length() <= MAX_STACK_CHARS ? s : s.substring(0, MAX_STACK_CHARS) + "\n…(truncated)";
    }
}
