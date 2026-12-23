package com.harpoon.core;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

/**
 * Identity matrix for authorization testing: one request is replayed under several named identities and every
 * ordered pair is compared (did identity B get what identity A got?). It generalises
 * {@link AccessControlChecker}, which stays as it is, to any number of identities, login macros, normalised
 * comparison and, behind an explicit gate, state-changing methods.
 *
 * <p>Safety, same discipline as the other active tools: the target must be in scope, requests are sent one by
 * one with a pause between them, and a POST/PUT/PATCH/DELETE (anything except GET/HEAD/OPTIONS) is only sent
 * when {@link Options#confirmStateChanging()} is set; {@link Options#dryRun()} (the default) builds every
 * request and sends nothing, so the exact bytes can be reviewed first.
 *
 * <p>Login switching reuses {@link Macro} and {@link SessionRules}: an identity can name a macro; the macro is
 * run for that identity and its extracted variables fill {@code {{var}}} in the identity's header lines.
 */
public final class IdentityMatrix {

    public enum Outcome { ALLOWED, DENIED, SOFT_DENIED, DIFFERENT_DATA, INCONCLUSIVE }

    /**
     * @param headerLines  "Name: value" lines that replace or add headers ({@code {{var}}} comes from the macro)
     * @param anonymous    strip credentials (Authorization, Cookie, ...) instead of adding any
     * @param macroName    login macro to run first for this identity, or empty
     * @param expectDenied the tester expects this identity to be refused (an ALLOWED result is then a finding)
     */
    public record IdentitySpec(String name, String headerLines, boolean anonymous, String macroName,
                               boolean expectDenied) {
        public IdentitySpec {
            name = name == null ? "" : name.strip();
            headerLines = headerLines == null ? "" : headerLines;
            macroName = macroName == null ? "" : macroName.strip();
        }

        /** The built-in identity without credentials. */
        public static IdentitySpec builtInAnonymous() {
            return new IdentitySpec("Anonymous", "", true, "", true);
        }
    }

    /** @param confirmStateChanging the per-run "I understand this sends state-changing requests" confirmation */
    public record Options(boolean confirmStateChanging, boolean dryRun, long delayMillis, Normalizer normalizer) {
        /** Dry run, no confirmation, 250 ms pacing, default normalisation. */
        public static Options defaults() {
            return new Options(false, true, 250L, Normalizer.defaults());
        }

        /** Same options for a real run (not a dry run) with the given confirmation. */
        public Options withRun(boolean confirm) {
            return new Options(confirm, false, delayMillis, normalizer);
        }

        public Options withDelay(long millis) {
            return new Options(confirmStateChanging, dryRun, millis, normalizer);
        }
    }

    /** One identity's request and answer; the raw bytes are the evidence. */
    public record Exchange(String identity, byte[] request, byte[] response, int status, String normalizedBody,
                           String error) {
        public Exchange {
            request = request == null ? null : request.clone();
            response = response == null ? null : response.clone();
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

    /** How {@code other} fared compared with {@code reference} (the cell reference x other of the matrix). */
    public record Cell(String reference, String other, Outcome outcome, String note) {
    }

    /** @param dryRun true when nothing was sent; the exchanges then only carry the prepared requests */
    public record Result(boolean dryRun, String method, List<Exchange> exchanges, List<Cell> cells) {
        public Exchange exchange(String identity) {
            return exchanges.stream().filter(e -> e.identity().equals(identity)).findFirst().orElse(null);
        }

        public Outcome outcome(String reference, String other) {
            return cells.stream().filter(c -> c.reference().equals(reference) && c.other().equals(other))
                    .map(Cell::outcome).findFirst().orElse(null);
        }
    }

    // ---- normalisation ----

    /** Removes volatile content (timestamps, tokens, request ids ...) so two answers can be compared fairly. */
    public static final class Normalizer {
        private final List<Pattern> patterns;
        private final List<String> volatileHeaders;

        public Normalizer(List<String> regexes, List<String> volatileHeaders) {
            List<Pattern> compiled = new ArrayList<>();
            for (String r : regexes) {
                compiled.add(Pattern.compile(r, Pattern.CASE_INSENSITIVE));   // bad regex: IllegalArgumentException
            }
            this.patterns = List.copyOf(compiled);
            this.volatileHeaders = volatileHeaders.stream().map(h -> h.toLowerCase(Locale.ROOT)).toList();
        }

        public static Normalizer defaults() {
            return new Normalizer(List.of(
                    // ISO-8601 timestamps
                    "\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?",
                    // HTTP dates
                    "(?:mon|tue|wed|thu|fri|sat|sun), \\d{1,2} [a-z]{3} \\d{4} \\d{2}:\\d{2}:\\d{2} gmt",
                    // UUIDs
                    "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    // CSRF / nonce style values in JSON, forms and hidden inputs
                    "(?:csrf|xsrf|nonce|authenticity)[_-]?(?:token)?[\"']?\\s*[:=]\\s*[\"']?[A-Za-z0-9._~+/=-]{6,}",
                    "name=[\"']?(?:csrf|_csrf|authenticity_token)[\"']?\\s+value=[\"'][^\"']+[\"']",
                    // request / trace / correlation ids
                    "(?:request|trace|correlation|span)[_-]?id[\"']?\\s*[:=]\\s*[\"']?[A-Za-z0-9._-]{6,}",
                    // epoch seconds / milliseconds
                    "\\b1[0-9]{9}(?:[0-9]{3})?\\b"),
                    List.of("date", "set-cookie", "etag", "last-modified", "x-request-id", "x-trace-id",
                            "content-length", "age", "expires", "server-timing"));
        }

        /** Header block (minus volatile headers) plus body, with every volatile pattern replaced by a marker. */
        public String normalize(byte[] responseWire) {
            if (responseWire == null) {
                return "";
            }
            RawHttp.View view = RawHttp.toView(responseWire, true);
            String body = new String(view.bodyBytes(), StandardCharsets.UTF_8).strip();
            for (Pattern p : patterns) {
                body = p.matcher(body).replaceAll("<~>");
            }
            return body.replaceAll("\\s+", " ").strip();
        }

        /** Names (lower case) of response headers ignored by comparisons. */
        public List<String> volatileHeaders() {
            return volatileHeaders;
        }
    }

    // ---- engine ----

    private static final List<String> SOFT_DENIAL = List.of(
            "access denied", "unauthorized", "forbidden", "permission denied", "not authorized",
            "unauthenticated", "login required", "please log in", "sign in", "authentication required",
            "permission_denied", "not_authorized", "yetkisiz", "erişim reddedildi", "giriş yapın", "yetkiniz yok");
    private static final List<String> CREDENTIAL_HEADERS = List.of(
            "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token");

    private final RequestSender sender;
    private final Scope scope;
    private final SessionRules rules;

    /** @param rules source of the named login macros; may be {@code null} when no identity uses one */
    public IdentityMatrix(RequestSender sender, Scope scope, SessionRules rules) {
        this.sender = sender;
        this.scope = scope;
        this.rules = rules;
    }

    public static boolean isStateChanging(String method) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return !(m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS"));
    }

    /**
     * Runs {@code baseline} under every identity; the first identity is the reference (typically the owner of
     * the data) and each cell compares one identity's answer with another's.
     *
     * <p>The returned future fails with {@link IllegalStateException} when the gates refuse the run: fewer than
     * two identities, target out of scope, or a state-changing method without confirmation. A dry run needs the
     * scope check but no confirmation, and sends nothing.
     */
    public CompletableFuture<Result> run(Entry baseline, List<IdentitySpec> identities, Options options) {
        if (identities == null || identities.size() < 2) {
            return CompletableFuture.failedFuture(new IllegalStateException("Add at least two identities."));
        }
        if (scope.isEmpty() || !scope.contains(baseline.host())) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "Add the target to Scope before running the identity matrix: " + baseline.host()));
        }
        String method = baseline.method() == null ? "" : baseline.method();
        if (!options.dryRun() && isStateChanging(method) && !options.confirmStateChanging()) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    method + " can change state on the target. Preview it with a dry run, then confirm "
                            + "\"I understand this sends state-changing requests\" to send it."));
        }
        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "harpoon-identity-matrix");
            t.setDaemon(true);
            return t;
        });
        CompletableFuture<Result> f = CompletableFuture.supplyAsync(
                () -> execute(baseline, identities, options), executor);
        f.whenComplete((r, e) -> executor.shutdown());
        return f;
    }

    private Result execute(Entry recorded, List<IdentitySpec> identities, Options options) {
        Entry baseline = ActiveScanner.withoutCacheValidators(recorded);
        RawHttp.View view = RawHttp.toView(baseline.request(), false);
        String original = view.text();
        Charset charset = view.bodyCharset();
        List<Exchange> exchanges = new ArrayList<>();
        boolean first = true;
        for (IdentitySpec id : identities) {
            byte[] request = null;
            try {
                Map<String, String> vars = Map.of();
                if (!id.macroName().isEmpty() && !options.dryRun()) {
                    Macro macro = rules == null ? null : rules.findMacro(id.macroName()).orElse(null);
                    if (macro == null) {
                        throw new IllegalStateException("macro \"" + id.macroName() + "\" not found");
                    }
                    vars = macro.run(sender, baseline.host(), baseline.port(), baseline.tls());
                }
                String text = original;
                if (id.anonymous()) {
                    text = stripCredentials(text);
                }
                String lines = Macro.fill(id.headerLines(), vars);
                request = RawHttp.fromView(AccessControlChecker.applyHeaders(text, lines), charset);
                if (options.dryRun()) {
                    exchanges.add(new Exchange(id.name(), request, null, 0, "", null));
                    continue;
                }
                if (!first) {
                    pause(options.delayMillis());
                }
                first = false;
                byte[] response = sender.send(baseline.host(), baseline.port(), baseline.tls(), request).join();
                exchanges.add(new Exchange(id.name(), request, response, RawHttp.responseStatus(response),
                        options.normalizer().normalize(response), null));
            } catch (RuntimeException e) {
                exchanges.add(new Exchange(id.name(), request, null, 0, "", String.valueOf(e.getMessage())));
            }
        }
        List<Cell> cells = new ArrayList<>();
        if (!options.dryRun()) {
            for (Exchange a : exchanges) {
                for (Exchange b : exchanges) {
                    if (a != b) {
                        cells.add(classify(a, b));
                    }
                }
            }
        }
        return new Result(options.dryRun(), baseline.method(), List.copyOf(exchanges), List.copyOf(cells));
    }

    // ---- classification ----

    /** How {@code other} fared against {@code reference}. Pure; the unit tests drive it directly. */
    public static Cell classify(Exchange reference, Exchange other) {
        String r = reference.identity();
        String o = other.identity();
        if (other.error() != null || other.response() == null) {
            return new Cell(r, o, Outcome.INCONCLUSIVE, "request failed: " + other.error());
        }
        int s = other.status();
        if (s == 401 || s == 403 || (s >= 300 && s < 400)) {
            return new Cell(r, o, Outcome.DENIED, "refused with " + s);
        }
        if (reference.error() != null || reference.response() == null || !ok(reference.status())) {
            return new Cell(r, o, Outcome.INCONCLUSIVE, "the reference identity did not get a 2xx answer");
        }
        if (!ok(s)) {
            return new Cell(r, o, Outcome.INCONCLUSIVE, "status " + s + ", review manually");
        }
        String rb = reference.normalizedBody();
        String ob = other.normalizedBody();
        if (softDenial(ob) && !softDenial(rb)) {
            return new Cell(r, o, Outcome.SOFT_DENIED, "2xx status but the body says access is denied");
        }
        if (!rb.isEmpty() && ob.isEmpty()) {
            return new Cell(r, o, Outcome.INCONCLUSIVE, "empty 2xx body, review manually");
        }
        if (rb.startsWith("{") || rb.startsWith("[")) {
            if (ob.toLowerCase(Locale.ROOT).startsWith("<!doctype html") || ob.toLowerCase(Locale.ROOT).startsWith("<html")) {
                return new Cell(r, o, Outcome.INCONCLUSIVE, "an HTML page came back instead of JSON");
            }
        }
        if (rb.equals(ob)) {
            return new Cell(r, o, Outcome.ALLOWED, "same data as the reference after normalisation");
        }
        return new Cell(r, o, Outcome.DIFFERENT_DATA, "2xx with different data (own data, or a partial leak)");
    }

    private static boolean ok(int status) {
        return status >= 200 && status < 300;
    }

    private static boolean softDenial(String body) {
        String lower = body.toLowerCase(Locale.ROOT);
        for (String m : SOFT_DENIAL) {
            if (lower.contains(m)) {
                return true;
            }
        }
        return false;
    }

    // ---- findings ----

    /**
     * The cells worth a finding: the first identity is the reference; another identity that got ALLOWED while it
     * was expected to be denied, or DIFFERENT_DATA (possible cross-identity leak) from the reference.
     */
    public static List<Cell> findingCells(Result result, List<IdentitySpec> identities) {
        List<Cell> out = new ArrayList<>();
        if (result.dryRun() || identities.isEmpty()) {
            return out;
        }
        String reference = identities.get(0).name();
        Map<String, IdentitySpec> byName = new LinkedHashMap<>();
        identities.forEach(i -> byName.put(i.name(), i));
        for (Cell c : result.cells()) {
            if (!c.reference().equals(reference)) {
                continue;
            }
            IdentitySpec spec = byName.get(c.other());
            boolean expectedDenied = spec != null && spec.expectDenied();
            if ((c.outcome() == Outcome.ALLOWED && expectedDenied) || c.outcome() == Outcome.DIFFERENT_DATA) {
                out.add(c);
            }
        }
        return out;
    }

    /** A finding for a cell; it names identities and the outcome, never header values. */
    public static Issue toIssue(Cell cell, Entry baseline) {
        boolean allowed = cell.outcome() == Outcome.ALLOWED;
        return new Issue(allowed ? Severity.HIGH : Severity.MEDIUM,
                "Identity matrix: " + cell.other() + " " + (allowed ? "was ALLOWED" : "got DIFFERENT_DATA")
                        + " compared with " + cell.reference(),
                cell.note() + ". Request: " + baseline.method() + " " + baseline.path()
                        + ". Verify manually before reporting; the raw exchanges are kept in the Identity Matrix tab.",
                baseline.host(), baseline.path());
    }

    // ---- request editing ----

    /** Removes credential headers (Authorization, Cookie, ...) from request text; the body is untouched. */
    static String stripCredentials(String text) {
        int sep = text.indexOf("\n\n");
        String head = sep < 0 ? text : text.substring(0, sep);
        String rest = sep < 0 ? "" : text.substring(sep);
        String[] lines = head.split("\n", -1);
        StringBuilder out = new StringBuilder(lines[0]);
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            String name = colon > 0 ? lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT) : "";
            if (!CREDENTIAL_HEADERS.contains(name)) {
                out.append('\n').append(lines[i]);
            }
        }
        return out + rest;
    }

    private static void pause(long ms) {
        if (ms <= 0) {
            return;
        }
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
