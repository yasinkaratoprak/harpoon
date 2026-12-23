package com.harpoon.mutation;

import com.harpoon.core.*;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.Test;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class MutationMatrixTest {
    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    private static String text(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }
    private static String baseline() { return "GET /a/b?q=x HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Test: one\r\nContent-Length: 4\r\n\r\nbody"; }
    private static Mutation mutation(Mutation.Preset p) { return new Mutation(p.label(), p, "X-Test", "mutated", "HEAD"); }
    private static ScopeGuard guard() { return ScopeGuard.inMemory(new Scope(), AuditLog.inMemory()); }
    private static MutationMatrix.Options options(int n) { return new MutationMatrix.Options(n, 250, 5, List.of("content-type", "x-variant")); }
    private static byte[] response(String body) { return bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body); }
    private static MutationMatrix.Target target() { return new MutationMatrix.Target("127.0.0.1", 80, false); }

    @SuppressWarnings("try") // Closes server intentionally before accept.join(1000)
    @Test void everyPresetTraversesTheUnmodifiedUpstreamWithExactExpectedBytesAndPairedControls() throws Exception {
        List<String> captured = new CopyOnWriteArrayList<>();
        try (var server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            Thread accept = Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) try (var socket = server.accept()) {
                    socket.setSoTimeout(5000);
                    var in = socket.getInputStream(); var head = new java.io.ByteArrayOutputStream();
                    int c;
                    while ((c = in.read()) >= 0) {
                        head.write(c);
                        if (head.size() >= 4 && text(head.toByteArray()).endsWith("\r\n\r\n")) break;
                    }
                    String headers = text(head.toByteArray());
                    var length = java.util.regex.Pattern.compile("(?im)^Content-Length: (\\d+)").matcher(headers);
                    int count = length.find() ? Integer.parseInt(length.group(1)) : 0;
                    String request = headers + text(in.readNBytes(count)); captured.add(request);
                    long occurrences = headers.lines().filter(l -> l.toLowerCase(Locale.ROOT).startsWith("x-test:")).count();
                    String variant = headers.contains("X-Test: mutated") ? "header" : occurrences == 0 ? "removed" : occurrences > 1 ? "duplicate"
                            : !headers.startsWith("GET /a/b?q=x ") ? "target" : "baseline";
                    boolean isHead = headers.startsWith("HEAD ");
                    byte[] body = isHead ? new byte[0] : bytes(variant);
                    String reply = "HTTP/1.1 " + (variant.equals("header") ? "201 Created" : "200 OK") + "\r\nContent-Type: text/plain\r\nX-Variant: "
                            + variant + "\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n";
                    socket.getOutputStream().write(bytes(reply)); socket.getOutputStream().write(body);
                } catch (Exception ex) { if (!server.isClosed()) throw new RuntimeException(ex); }
            });
            var group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
            try {
                Upstream sender = new Upstream(group, 5); ScopeGuard guard = guard(); sender.setScopeGuard(guard);
                List<Mutation> selected = Arrays.stream(Mutation.Preset.values()).map(MutationMatrixTest::mutation).toList();
                List<MutationMatrix.Result> results = new CopyOnWriteArrayList<>();
                var run = MutationMatrix.start(sender, guard, new MutationMatrix.Target("127.0.0.1", server.getLocalPort(), false),
                        bytes(baseline()), selected, options(1 + 2 * selected.size()), results::add, s -> { });
                var summary = run.completion().get(20, TimeUnit.SECONDS);
                assertEquals(27, summary.sent()); assertEquals(13, summary.completedPairs()); assertFalse(summary.cancelled());
                assertEquals(27, captured.size()); assertEquals(14, results.size()); assertEquals(baseline(), captured.getFirst());
                Map<Mutation.Preset, String> expected = new EnumMap<>(Mutation.Preset.class);
                expected.put(Mutation.Preset.HEADER_ADD, baseline().replace("\r\n\r\n", "\r\nX-Test: mutated\r\n\r\n"));
                expected.put(Mutation.Preset.HEADER_REMOVE, baseline().replace("X-Test: one\r\n", ""));
                expected.put(Mutation.Preset.HEADER_DUPLICATE, baseline().replace("\r\n\r\n", "\r\nX-Test: one\r\n\r\n"));
                expected.put(Mutation.Preset.HEADER_CASE, baseline().replace("X-Test:", "x-tEsT:"));
                expected.put(Mutation.Preset.PERCENT, baseline().replace("/a/b?q=x", "/%61/%62?%71=%78"));
                expected.put(Mutation.Preset.DOUBLE_PERCENT, baseline().replace("/a/b?q=x", "/%2561/%2562?%2571=%2578"));
                expected.put(Mutation.Preset.UNICODE, baseline().replace("/a/b?q=x", "/%u0061/%u0062?%u0071=%u0078"));
                expected.put(Mutation.Preset.SLASH_DOUBLE, baseline().replace("/a/b", "/a//b"));
                expected.put(Mutation.Preset.SLASH_ENCODED, baseline().replace("/a/b", "/a%2Fb"));
                expected.put(Mutation.Preset.SLASH_BACKSLASH, baseline().replace("/a/b", "/a\\b"));
                expected.put(Mutation.Preset.DOT_SEGMENT, baseline().replace("/a/b", "/./a/b"));
                expected.put(Mutation.Preset.TRAVERSAL_NORMALIZATION, baseline().replace("/a/b", "/harpoon-control/../a/b"));
                expected.put(Mutation.Preset.VERB, baseline().replace("GET ", "HEAD "));
                for (int i = 0; i < selected.size(); i++) {
                    var preset = selected.get(i).preset();
                    assertEquals(expected.get(preset), captured.get(1 + i * 2), preset.name());
                    assertEquals(baseline(), captured.get(2 + i * 2), preset.name() + " control");
                    var row = results.get(i + 1);
                    assertTrue(row.control().fingerprint().differenceFrom(row.baseline().fingerprint()).sameContent());
                    assertTrue(row.exchange().fingerprint().durationNanos() > 0);
                }
                var base = results.getFirst().exchange().fingerprint();
                assertEquals(200, base.status()); assertEquals(8, base.bodyLength());
                assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes("baseline"))), base.bodySha256());
                assertEquals(201, results.get(1).exchange().fingerprint().status());
                assertTrue(results.get(1).diffBaseline().contains("status"));
                assertEquals(0, results.getLast().exchange().fingerprint().bodyLength());
            } finally { group.shutdownGracefully(0, 1, TimeUnit.SECONDS).sync(); }
            server.close(); accept.join(1000);
        }
    }
    @Test void controlNoiseAndRateBoundAreMeasuredWithoutCallingThemVulnerabilities() throws Exception {
        List<Long> starts = new CopyOnWriteArrayList<>(); AtomicInteger i = new AtomicInteger();
        RequestSender sender = (h,p,t,w) -> { starts.add(System.nanoTime()); return CompletableFuture.completedFuture(response(List.of("base", "mutation", "noise").get(i.getAndIncrement()))); };
        List<MutationMatrix.Result> rows = new CopyOnWriteArrayList<>();
        var run = MutationMatrix.start(sender, guard(), target(), bytes(baseline()), List.of(mutation(Mutation.Preset.HEADER_ADD)), options(3), rows::add, s -> { });
        assertEquals(3, run.completion().get(3, TimeUnit.SECONDS).sent());
        assertTrue(rows.getLast().controlNoise().contains("body SHA-256"));
        assertTrue(rows.getLast().diffControl().contains("body SHA-256"));
        for (int n = 1; n < starts.size(); n++) assertTrue(starts.get(n) - starts.get(n-1) >= TimeUnit.MILLISECONDS.toNanos(240));
    }
    @Test void scopeAndBudgetAndPresetValidationPreventTraffic() throws Exception {
        AtomicInteger calls = new AtomicInteger(); RequestSender sender = (h,p,t,w) -> { calls.incrementAndGet(); return CompletableFuture.completedFuture(response("x")); };
        assertThrows(IllegalArgumentException.class, () -> MutationMatrix.start(sender, guard(), target(), bytes(baseline()), List.of(mutation(Mutation.Preset.HEADER_ADD)), options(2), r -> { }, s -> { }));
        var guard = guard(); guard.setMode(ScopeGuard.Mode.BLOCK);
        var blocked = MutationMatrix.start(sender, guard, target(), bytes(baseline()), List.of(mutation(Mutation.Preset.HEADER_ADD)), options(3), r -> { }, s -> { });
        var ex = assertThrows(ExecutionException.class, () -> blocked.completion().get(2, TimeUnit.SECONDS));
        assertInstanceOf(ScopeGuard.BlockedException.class, ex.getCause()); assertEquals(0, calls.get());
        var invalid = new Mutation("Case missing", Mutation.Preset.HEADER_CASE, "Absent", "", "HEAD");
        var invalidRun = MutationMatrix.start(sender, guard(), target(), bytes(baseline()), List.of(invalid), options(3), r -> { }, s -> { });
        assertThrows(ExecutionException.class, () -> invalidRun.completion().get(2, TimeUnit.SECONDS)); assertEquals(0, calls.get());
        assertThrows(IllegalArgumentException.class, () -> new Mutation("bad", Mutation.Preset.HEADER_ADD, "Content-Length", "0", "HEAD"));
        assertThrows(IllegalArgumentException.class, () -> new Mutation("bad", Mutation.Preset.HEADER_ADD, "X", "one\r\nInjected: yes", "HEAD"));
    }
    @Test void changingScopeMidRunStopsBeforeControlAndKeepsTheMutationEvidence() throws Exception {
        var guard = guard(); AtomicInteger calls = new AtomicInteger();
        List<MutationMatrix.Result> rows = new CopyOnWriteArrayList<>();
        RequestSender sender = (h,p,t,w) -> {
            if (calls.incrementAndGet() == 2) guard.setMode(ScopeGuard.Mode.BLOCK);
            return CompletableFuture.completedFuture(response("body"));
        };
        var run = MutationMatrix.start(sender, guard, target(), bytes(baseline()), List.of(mutation(Mutation.Preset.HEADER_ADD)), options(3), rows::add, s -> { });
        var ex = assertThrows(ExecutionException.class, () -> run.completion().get(3, TimeUnit.SECONDS));
        assertInstanceOf(ScopeGuard.BlockedException.class, ex.getCause()); assertEquals(2, calls.get());
        assertEquals(2, rows.size()); assertNull(rows.getLast().control());
        assertTrue(rows.getLast().diffControl().contains("Unavailable")); assertNotNull(rows.getLast().exchange().fingerprint());
    }
    @Test void cancelCancelsThePendingSendAndNeverStartsAnother() throws Exception {
        var pending = new CompletableFuture<byte[]>(); var started = new CountDownLatch(1); AtomicInteger calls = new AtomicInteger();
        RequestSender sender = (h,p,t,w) -> { calls.incrementAndGet(); started.countDown(); return pending; };
        var run = MutationMatrix.start(sender, guard(), target(), bytes(baseline()), List.of(mutation(Mutation.Preset.HEADER_ADD)), options(3), r -> { }, s -> { });
        assertTrue(started.await(1, TimeUnit.SECONDS)); run.cancel();
        assertTrue(run.completion().get(2, TimeUnit.SECONDS).cancelled()); assertTrue(pending.isCancelled()); assertEquals(1, calls.get());
    }
    @Test void timingIsSeparateFromContentAndDuplicateHeaderValuesAreRetained() {
        byte[] response = bytes("HTTP/1.1 202 Accepted\r\nX-Marker: one\r\nx-marker: two\r\n\r\n\u0000\u00ff");
        var a = ResponseFingerprint.of(response, List.of("X-Marker"), 7);
        var b = ResponseFingerprint.of(response, List.of("x-marker"), 10);
        assertEquals(List.of("one", "two"), a.headers().get("x-marker")); assertEquals(2, a.bodyLength());
        assertTrue(b.differenceFrom(a).sameContent()); assertEquals(3, b.differenceFrom(a).durationDeltaNanos());
        assertThrows(UnsupportedOperationException.class, () -> a.headers().get("x-marker").add("bad"));
    }
    @Test void csvGuardsFormulasAndMasksCredentialsWhileKeepingFingerprints() {
        var fp = ResponseFingerprint.of(bytes("HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret-cookie\r\nLocation: https://u:pass@e.test/?token=private\r\n\r\nhello"), List.of("set-cookie", "location"), 42);
        Entry entry = new Entry(0, 0, false, "example", 80, "GET", "/", 200, bytes(baseline()), null, 0);
        var exchange = new MutationMatrix.Exchange(entry, fp, false, "");
        var row = new MutationMatrix.Result("=HYPERLINK(\"https://example\")", exchange, exchange, exchange);
        String csv = MatrixCsv.export(List.of(row));
        assertTrue(csv.contains("\"'=HYPERLINK(")); assertFalse(csv.contains("secret-cookie")); assertFalse(csv.contains("private"));
        assertFalse(csv.contains("u:pass")); assertTrue(csv.contains(fp.bodySha256())); assertFalse(csv.contains("GET /"));
    }
    @Test void csvKeepsHeadersThatFollowAMaskedQueryValue() {
        var fp = ResponseFingerprint.of(bytes("HTTP/1.1 302 Found\r\nLocation: https://e.test/login?next=/admin\r\nVary: Origin\r\n\r\n"), List.of("location", "vary"), 1);
        Entry entry = new Entry(0, 0, false, "example", 80, "GET", "/", 302, bytes(baseline()), null, 0);
        var exchange = new MutationMatrix.Exchange(entry, fp, false, "");
        String csv = MatrixCsv.export(List.of(new MutationMatrix.Result("m", exchange, exchange, exchange)));
        assertTrue(csv.contains("\"\"location\"\":[\"\"https://e.test/login?next=[REDACTED]\"\"],\"\"vary\"\":[\"\"Origin\"\"]}"), csv);
    }
    @Test void mutationsLeaveDeliberatelyStaleLengthsAndBinaryBodiesAlone() {
        String original = baseline().replace("Content-Length: 4", "Content-Length: 999").replace("body", "\u0000\u00ff");
        for (var preset : Mutation.Preset.values()) {
            String changed = text(mutation(preset).apply(bytes(original)));
            assertTrue(changed.contains("Content-Length: 999"), preset.name()); assertTrue(changed.endsWith("\r\n\r\n\u0000\u00ff"), preset.name());
        }
    }
}
