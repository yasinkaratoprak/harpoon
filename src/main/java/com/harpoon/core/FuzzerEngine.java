package com.harpoon.core;

import java.nio.charset.Charset;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Şablondaki pozisyonlara payload kombinasyonlarını uygulayıp eş zamanlı istek gönderir. */
public final class FuzzerEngine {

    /** grepMatch/grepExtract yalnızca bir {@link GrepConfig} verildiğinde hesaplanır; aksi halde null kalır. */
    public record Result(int id, List<String> payloads, int status, int length, long durationMillis,
                          byte[] request, byte[] response, String error,
                          Boolean grepMatch, String grepExtract) {
        public Result(int id, List<String> payloads, int status, int length, long durationMillis,
                       byte[] request, byte[] response, String error) {
            this(id, payloads, status, length, durationMillis, request, response, error, null, null);
        }
    }

    /** Response regex check: either flags responses that match (MATCH) or extracts the first capture group (EXTRACT). */
    public record GrepConfig(Pattern pattern, Mode mode) {
        public enum Mode { MATCH, EXTRACT }
    }

    private FuzzerEngine() {
    }

    public static Handle run(RequestSender upstream, String host, int port, boolean tls,
                              FuzzerTemplate template, Charset charset, List<List<String>> combinations,
                              int concurrency, Consumer<Result> onResult, Runnable onDone) {
        return run(upstream, host, port, tls, template, charset, combinations, concurrency, null, onResult, onDone);
    }

    public static Handle run(RequestSender upstream, String host, int port, boolean tls,
                              FuzzerTemplate template, Charset charset, List<List<String>> combinations,
                              int concurrency, GrepConfig grep, Consumer<Result> onResult, Runnable onDone) {
        AtomicBoolean cancelled = new AtomicBoolean();
        Thread worker = new Thread(() -> {
            Semaphore gate = new Semaphore(Math.max(1, concurrency));
            AtomicInteger remaining = new AtomicInteger(combinations.size());
            if (combinations.isEmpty()) {
                onDone.run();
                return;
            }
            int id = 0;
            for (List<String> values : combinations) {
                id++;
                final int rid = id;
                gate.acquireUninterruptibly();     // before the check: Stop may come while waiting for a free slot
                if (cancelled.get()) {
                    // Kalan (henüz gönderilmemiş) tüm kombinasyonlar tek seferde düşülür; boş döngü yok.
                    int unprocessed = combinations.size() - (rid - 1);
                    if (remaining.addAndGet(-unprocessed) == 0) {
                        onDone.run();
                    }
                    break;
                }
                long start = System.currentTimeMillis();
                byte[] wire;
                try {
                    wire = RawHttp.fromView(template.build(values), charset, !template.hasFuzzedContentLength());
                } catch (RuntimeException e) {
                    gate.release();
                    onResult.accept(new Result(rid, values, 0, 0, 0, null, null, e.getMessage()));
                    if (remaining.decrementAndGet() == 0) {
                        onDone.run();
                    }
                    continue;
                }
                byte[] sentWire = wire;
                upstream.send(host, port, tls, wire).whenComplete((res, err) -> {
                    gate.release();
                    if (!cancelled.get()) {
                        if (err == null) {
                            Boolean grepMatch = null;
                            String grepExtract = null;
                            String grepError = null;
                            if (grep != null) {
                                try {
                                    String text = RawHttp.toView(res, true).text();
                                    Matcher m = grep.pattern().matcher(text);
                                    boolean found = m.find();
                                    if (grep.mode() == GrepConfig.Mode.MATCH) {
                                        grepMatch = found;
                                    } else {
                                        grepExtract = found ? (m.groupCount() >= 1 ? m.group(1) : m.group(0)) : null;
                                    }
                                } catch (RuntimeException | StackOverflowError e) {
                                    // Escaping from here would lose the result and leave the run unfinished for ever.
                                    grepError = "response regex failed: " + e.getClass().getSimpleName();
                                }
                            }
                            onResult.accept(new Result(rid, values, RawHttp.responseStatus(res), res.length,
                                    System.currentTimeMillis() - start, sentWire, res, grepError, grepMatch, grepExtract));
                        } else {
                            onResult.accept(new Result(rid, values, 0, 0,
                                    System.currentTimeMillis() - start, sentWire, null, err.getMessage()));
                        }
                    }
                    if (remaining.decrementAndGet() == 0) {
                        onDone.run();
                    }
                });
            }
        }, "fuzzer-worker");
        worker.setDaemon(true);
        worker.start();
        return new Handle(cancelled);
    }

    public record Handle(AtomicBoolean cancelled) {
        public void cancel() {
            cancelled.set(true);
        }
    }
}
