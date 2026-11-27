package com.harpoon.mutation;

import com.harpoon.core.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Sequential, bounded experiments. The supplied sender is the existing Requester upstream path, unchanged. */
public final class MutationMatrix {
    public static final int MAX_SNAPSHOT = 256 * 1024;
    public static final int MAX_MUTATIONS = 24;
    public record Target(String host, int port, boolean tls) {
        public Target { if (host == null || host.isBlank() || port < 1 || port > 65535) throw new IllegalArgumentException("Invalid target"); }
    }
    public record Options(int requestBudget, long intervalMillis, int timeoutSeconds, List<String> headers) {
        public Options {
            if (requestBudget < 1 || requestBudget > 100 || intervalMillis < 250 || intervalMillis > 10000 || timeoutSeconds < 1 || timeoutSeconds > 120)
                throw new IllegalArgumentException("Budget 1–100, interval 250–10000 ms, timeout 1–120 seconds required");
            headers = List.copyOf(headers);
            if (headers.size() > 32 || headers.stream().anyMatch(h -> !h.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")))
                throw new IllegalArgumentException("Choose up to 32 valid response header names");
        }
    }
    public record Exchange(Entry entry, ResponseFingerprint fingerprint, boolean truncated, String error) { }
    public record Result(String mutation, Exchange exchange, Exchange baseline, Exchange control) {
        public String diffBaseline() { return difference(exchange, baseline); }
        public String diffControl() { return difference(exchange, control); }
        public String controlNoise() { return difference(control, baseline); }
        private static String difference(Exchange a, Exchange b) {
            return a == null || b == null || a.fingerprint() == null || b.fingerprint() == null ? "Unavailable (request failed or control incomplete)"
                    : a.fingerprint().differenceFrom(b.fingerprint()).toString();
        }
    }
    public record Summary(int sent, int completedPairs, boolean cancelled) { }
    public static final class Handle {
        private boolean cancelled;
        private CompletableFuture<byte[]> active;
        private Thread worker;
        private final CompletableFuture<Summary> completion = new CompletableFuture<>();
        public synchronized void cancel() {
            cancelled = true;
            if (active != null) active.cancel(true);
            if (worker != null) worker.interrupt();
        }
        public CompletableFuture<Summary> completion() { return completion; }
        private synchronized void check() throws InterruptedException { if (cancelled) throw new InterruptedException(); }
    }
    private MutationMatrix() { }
    public static Handle start(RequestSender sender, ScopeGuard guard, Target target, byte[] baseline, List<Mutation> mutations,
                               Options options, Consumer<Result> result, Consumer<String> progress) {
        return start(sender, guard, target, baseline, mutations, options, result, progress, 0);
    }
    /** @param sourceEntryId the History entry the snapshot came from (0 = none); the scope guard audits it with every request */
    public static Handle start(RequestSender sender, ScopeGuard guard, Target target, byte[] baseline, List<Mutation> mutations,
                               Options options, Consumer<Result> result, Consumer<String> progress, long sourceEntryId) {
        Objects.requireNonNull(sender); Objects.requireNonNull(guard); Objects.requireNonNull(target);
        if (baseline == null || baseline.length > MAX_SNAPSHOT) throw new IllegalArgumentException("Baseline is limited to 256 KiB");
        List<Mutation> selected = List.copyOf(mutations);
        if (selected.isEmpty() || selected.size() > MAX_MUTATIONS) throw new IllegalArgumentException("Select 1–24 mutations");
        if (1 + 2 * selected.size() > options.requestBudget()) throw new IllegalArgumentException("Budget must cover baseline plus one mutation and one control per selection");
        byte[] original = baseline.clone();
        Handle handle = new Handle();
        Thread worker = Thread.ofVirtual().name("mutation-matrix").unstarted(() -> {
            int sent = 0, pairs = 0;
            try {
                // Validate every selected transformation before sending anything.
                List<byte[]> wires = new ArrayList<>();
                for (Mutation mutation : selected) {
                    byte[] wire = mutation.apply(original);
                    if (wire.length > MAX_SNAPSHOT) throw new IllegalArgumentException("Mutated request exceeds 256 KiB");
                    wires.add(wire);
                }
                Run run = new Run(sender, guard, target, options, handle, progress, sourceEntryId);
                try {
                    Exchange base = run.send(original, "Baseline");
                    result.accept(new Result("Baseline", base, base, base));
                    if (base.fingerprint() == null) throw new IllegalStateException("Baseline request failed; no mutations sent");
                    for (int i = 0; i < selected.size(); i++) {
                        handle.check();
                        Exchange changed = run.send(wires.get(i), "Mutation " + (i + 1) + "/" + selected.size());
                        Exchange control;
                        try { control = run.send(original, "Paired control " + (i + 1) + "/" + selected.size()); }
                        catch (InterruptedException ex) {
                            result.accept(new Result(selected.get(i).label(), changed, base, null)); throw ex;
                        } catch (Exception ex) {
                            result.accept(new Result(selected.get(i).label(), changed, base, null)); throw ex;
                        }
                        result.accept(new Result(selected.get(i).label(), changed, base, control)); pairs++;
                    }
                } finally { sent = run.sent; }
                handle.completion.complete(new Summary(sent, pairs, false));
            } catch (InterruptedException | CancellationException ex) {
                handle.completion.complete(new Summary(sent, pairs, true));
            } catch (Exception ex) { handle.completion.completeExceptionally(ex); }
        });
        synchronized (handle) { handle.worker = worker; }
        worker.start(); return handle;
    }
    private static final class Run {
        private final RequestSender sender;
        private final ScopeGuard guard;
        private final Target target;
        private final Options options;
        private final Handle handle;
        private final Consumer<String> progress;
        private final long sourceEntryId;
        private long previousStart;
        private int sent;
        Run(RequestSender sender, ScopeGuard guard, Target target, Options options, Handle handle, Consumer<String> progress, long sourceEntryId) {
            this.sender = sender; this.guard = guard; this.target = target; this.options = options; this.handle = handle; this.progress = progress;
            this.sourceEntryId = sourceEntryId;
        }
        Exchange send(byte[] request, String phase) throws Exception {
            handle.check();
            long wait = previousStart == 0 ? 0 : options.intervalMillis() * 1_000_000L - (System.nanoTime() - previousStart);
            if (wait > 0) TimeUnit.NANOSECONDS.sleep(wait);
            handle.check();
            if (sent >= options.requestBudget()) throw new IllegalStateException("Request budget exhausted");
            if (!guard.peek(ScopeGuard.Source.REQUESTER, target.host(), target.port()).allowed())
                throw new ScopeGuard.BlockedException(ScopeGuard.withEntry(sourceEntryId,
                        () -> guard.check(ScopeGuard.Source.REQUESTER, target.host(), target.port(), null)));
            progress.accept(phase + " — send " + (sent + 1) + "/" + options.requestBudget());
            long start = System.nanoTime(); previousStart = start;
            CompletableFuture<byte[]> future;
            synchronized (handle) {
                handle.check(); sent++;
                future = ScopeGuard.withEntry(sourceEntryId, () -> ScopeGuard.withSource(ScopeGuard.Source.REQUESTER,
                        () -> sender.send(target.host(), target.port(), target.tls(), request.clone())));
                handle.active = future;
            }
            byte[] response = null; ResponseFingerprint fingerprint = null; String error = "";
            try {
                response = future.get(options.timeoutSeconds(), TimeUnit.SECONDS);
                fingerprint = ResponseFingerprint.of(response, options.headers(), System.nanoTime() - start);
            } catch (TimeoutException ex) { future.cancel(true); error = "Request timed out"; }
            catch (ExecutionException ex) {
                if (ex.getCause() instanceof ScopeGuard.BlockedException blocked) throw blocked;
                error = "Request failed (" + ex.getCause().getClass().getSimpleName() + ")";
            } catch (InterruptedException ex) { future.cancel(true); throw ex; }
            finally { synchronized (handle) { handle.active = null; } }
            String[] line = RawHttp.firstLine(request).split(" ", 3);
            byte[] snapshot = response == null ? null : Arrays.copyOf(response, Math.min(response.length, MAX_SNAPSHOT));
            Entry entry = new Entry(0, System.currentTimeMillis(), target.tls(), target.host(), target.port(), line[0], line[1],
                    fingerprint == null ? 0 : fingerprint.status(), request, snapshot, (System.nanoTime() - start) / 1_000_000);
            return new Exchange(entry, fingerprint, response != null && response.length > MAX_SNAPSHOT, error);
        }
    }
}
