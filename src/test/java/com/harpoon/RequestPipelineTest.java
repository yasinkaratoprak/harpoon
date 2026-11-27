package com.harpoon;

import com.harpoon.core.ExtensionContext;
import com.harpoon.core.ExtensionManager;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequestPipeline;
import com.harpoon.core.RequestPipeline.Options;
import com.harpoon.core.RequestPipeline.Source;
import com.harpoon.core.RequestSender;
import com.harpoon.core.RewriteRules;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequestPipelineTest {

    private static final ExtensionContext.Flow REQ_FLOW =
            new ExtensionContext.Flow(ExtensionContext.Direction.REQUEST, "a", 80, false, "/", 1);
    private static final ExtensionContext.Flow RES_FLOW =
            new ExtensionContext.Flow(ExtensionContext.Direction.RESPONSE, "a", 80, false, "/", 1);

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    /** Captures what is sent and answers with a fixed response. */
    private static final class Capture implements RequestSender {
        final List<byte[]> sent = Collections.synchronizedList(new ArrayList<>());
        final byte[] answer;

        Capture(String answer) {
            this.answer = PipelineGoldenCorpus.b(answer);
        }

        @Override
        public CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] request) {
            sent.add(request);
            return CompletableFuture.completedFuture(answer);
        }
    }

    // ---- golden: the proxy path is byte-identical to before the refactor ----

    @Test
    void theProxyPathProducesExactlyTheBytesRecordedBeforeTheRefactor() throws Exception {
        List<String> golden = Files.readAllLines(Path.of("src/test/resources/golden/proxy-pipeline.golden"));
        RewriteRules rules = PipelineGoldenCorpus.rules();
        try (ExtensionManager ext = PipelineGoldenCorpus.extensions()) {
            RequestPipeline pipeline = new RequestPipeline(rules, ext, null, null);
            Options proxy = Options.defaults(Source.PROXY);
            int line = 0;
            for (byte[] raw : PipelineGoldenCorpus.requests()) {
                byte[] out = pipeline.prepareRequest(proxy, REQ_FLOW, new RequestPipeline.Destination("a", 80, false), raw)
                        .join().wire();
                assertEquals(golden.get(line++), "REQ " + HexFormat.of().formatHex(out), "request " + line + ": " + s(out));
            }
            for (byte[] res : PipelineGoldenCorpus.responses()) {
                byte[] out = pipeline.prepareResponse(proxy, RES_FLOW, res).join();
                assertEquals(golden.get(line++), "RES " + HexFormat.of().formatHex(out), "response " + line + ": " + s(out));
            }
            assertEquals(golden.size(), line);
        }
    }

    // ---- manual tools: today's behaviour by default, opt-in stages ----

    @Test
    void manualToolDefaultsSendTheRequestExactlyAsTypedThroughTheSessionSender() {
        for (Source s : new Source[] {Source.REQUESTER, Source.FUZZER, Source.TOKEN_ANALYZER}) {
            Options o = Options.defaults(s);
            assertFalse(o.applyRewrite());
            assertFalse(o.applyExtensions());
            assertTrue(o.applySession());
            assertFalse(o.refreshContentLength());
        }
        Options proxy = Options.defaults(Source.PROXY);
        assertTrue(proxy.applyRewrite() && proxy.applyExtensions() && proxy.applySession() && proxy.refreshContentLength());

        Capture session = new Capture("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<b>");
        Capture plain = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        try (ExtensionManager ext = PipelineGoldenCorpus.extensions()) {
            RequestPipeline pipeline = new RequestPipeline(PipelineGoldenCorpus.rules(), ext, session, plain);
            byte[] typed = PipelineGoldenCorpus.b("POST /odd HTTP/1.1\r\nHost: a\r\nX-Ext: on\r\nUser-Agent: me\r\n"
                    + "Content-Length: 99999\r\n\r\nsecret=abc");
            RequestPipeline.Exchange ex = pipeline.send(Source.REQUESTER, Options.defaults(Source.REQUESTER), "a", 80, false, typed, 0).join();
            assertArrayEquals(typed, session.sent.get(0), "Content-Length: 99999, rules and extensions all left alone");
            assertEquals("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<b>", s(ex.response()), "no response rewrite either");
            assertEquals(List.of("session rules"), ex.applied());
            assertTrue(plain.sent.isEmpty());

            pipeline.send(Source.REQUESTER, Options.defaults(Source.REQUESTER).withSession(false), "a", 80, false, typed, 0).join();
            assertArrayEquals(typed, plain.sent.get(0), "session off uses the plain upstream");
        }
    }

    @Test
    void turningStagesOnAppliesThemAndSaysSo() {
        Capture session = new Capture("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 6\r\n\r\next-me");
        try (ExtensionManager ext = PipelineGoldenCorpus.extensions()) {
            RequestPipeline pipeline = new RequestPipeline(PipelineGoldenCorpus.rules(), ext, session, session);
            byte[] typed = PipelineGoldenCorpus.b("GET / HTTP/1.1\r\nHost: a\r\nX-Ext: on\r\nUser-Agent: me\r\n\r\n");

            RequestPipeline.Exchange rewriteOnly = pipeline.send(Source.REQUESTER,
                    Options.defaults(Source.REQUESTER).withRewrite(true), "a", 80, false, typed, 0).join();
            assertTrue(s(session.sent.get(0)).contains("User-Agent: HarpoonGolden"));
            assertFalse(s(session.sent.get(0)).contains("X-Golden"), "extensions stay off");
            assertTrue(s(rewriteOnly.response()).contains("Server: golden"), "response rules apply too");
            assertEquals(List.of("Rewrite Rules (changed)", "session rules"), rewriteOnly.applied());

            RequestPipeline.Exchange both = pipeline.send(Source.REQUESTER,
                    Options.defaults(Source.REQUESTER).withRewrite(true).withExtensions(true), "a", 80, false, typed, 0).join();
            assertTrue(s(session.sent.get(1)).contains("X-Golden: 1"));
            assertTrue(s(both.response()).endsWith("ext-me+ext"));
            assertEquals("Applied: Rewrite Rules (changed), extensions (changed), session rules", both.summary());

            RequestPipeline.Exchange extOnly = pipeline.send(Source.REQUESTER,
                    Options.defaults(Source.REQUESTER).withExtensions(true), "a", 80, false,
                    PipelineGoldenCorpus.b("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), 0).join();
            assertEquals(List.of("extensions (no change)", "session rules"), extOnly.applied());
        }
    }

    @Test
    void contentLengthRefreshIsOptInForManualTools() {
        Capture c = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        RewriteRules rules = PipelineGoldenCorpus.rules();
        RequestPipeline pipeline = new RequestPipeline(rules, new ExtensionManager(), c, c);
        byte[] typed = PipelineGoldenCorpus.b("POST /l HTTP/1.1\r\nHost: a\r\nContent-Length: 13\r\n\r\nsecret=abc123");
        pipeline.send(Source.REQUESTER, Options.defaults(Source.REQUESTER).withRewrite(true), "a", 80, false, typed, 0).join();
        assertTrue(s(c.sent.get(0)).contains("Content-Length: 13\r\n"), "rewritten body, length left as typed");
        RequestPipeline.Exchange fixed = pipeline.send(Source.REQUESTER,
                Options.defaults(Source.REQUESTER).withRewrite(true).withRefreshContentLength(true), "a", 80, false, typed, 0).join();
        assertTrue(s(c.sent.get(1)).contains("Content-Length: 26\r\n"), s(c.sent.get(1)));
        assertTrue(fixed.applied().contains("Content-Length refreshed"));
    }

    @Test
    void theFuzzerSenderViewRunsEveryRequestThroughThePipeline() {
        Capture c = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        RequestPipeline pipeline = new RequestPipeline(PipelineGoldenCorpus.rules(), new ExtensionManager(), c, c);
        RequestSender s = pipeline.asSender(Source.FUZZER, Options.defaults(Source.FUZZER).withRewrite(true));
        for (int i = 0; i < 3; i++) {
            s.send("a", 80, false, PipelineGoldenCorpus.b("GET /" + i + " HTTP/1.1\r\nUser-Agent: x\r\n\r\n")).join();
        }
        assertEquals(3, c.sent.size());
        assertTrue(c.sent.stream().allMatch(r -> s(r).contains("User-Agent: HarpoonGolden")));
    }

    @Test
    void theDestinationOverrideHookDefaultsToTheChosenTarget() {
        RequestPipeline pipeline = new RequestPipeline(new RewriteRules(), new ExtensionManager(), null, null);
        RequestPipeline.Destination d = new RequestPipeline.Destination("a", 443, true);
        assertEquals(d, pipeline.prepareRequest(Options.defaults(Source.PROXY), REQ_FLOW, d,
                PipelineGoldenCorpus.b("GET / HTTP/1.1\r\nHost: other\r\n\r\n")).join().destination(),
                "rewriting Host does not re-route");
        pipeline.setDestinationOverride((chosen, wire) -> new RequestPipeline.Destination("mapped", 8080, false));
        assertEquals("mapped", pipeline.prepareRequest(Options.defaults(Source.PROXY), REQ_FLOW, d,
                PipelineGoldenCorpus.b("GET / HTTP/1.1\r\n\r\n")).join().destination().host());
    }

    @Test
    void fuzzerPipelineTogglesAreSavedWithTheAttackAndDefaultOffForOldFiles(@TempDir Path dir) throws Exception {
        FuzzerAttackDefinition base = new FuzzerAttackDefinition("GET /§a§ HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8),
                StandardCharsets.UTF_8, "h", 80, false, null, List.of(), List.of(), 5, true, "", "Match");
        Path file = dir.resolve("a.attack");
        base.withPipeline(true, true).save(file);
        FuzzerAttackDefinition back = FuzzerAttackDefinition.load(file);
        assertTrue(back.applyRewrite());
        assertTrue(back.applyExtensions());
        assertEquals(base.withPipeline(true, true), back);
        // a file written before the toggles existed
        String old = Files.readString(file).replaceAll("(?m)^applyRewrite=.*\\R", "").replaceAll("(?m)^applyExtensions=.*\\R", "");
        Files.writeString(file, old);
        FuzzerAttackDefinition legacy = FuzzerAttackDefinition.load(file);
        assertFalse(legacy.applyRewrite());
        assertFalse(legacy.applyExtensions());
        assertTrue(RawHttp.firstLine(legacy.requestBytes()).startsWith("GET"));
    }

    // ---- fixes from the request-pipeline-unification verification pass ----

    /** Records the hook calls it sees; sleeps on requests to /slow. */
    private static final class Recorder implements com.harpoon.core.HarpoonExtensionV2 {
        final List<String> calls = Collections.synchronizedList(new ArrayList<>());

        @Override
        public String name() {
            return "recorder";
        }

        @Override
        public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
            calls.add("req " + ctx.flow().correlationId());
            if (s(wire).contains("/slow")) {
                try {
                    Thread.sleep(5_000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return wire;
        }

        @Override
        public byte[] onResponse(byte[] wire, ExtensionContext ctx) {
            calls.add("res " + ctx.flow().correlationId());
            return wire;
        }
    }

    @Test
    void aRequestTheScopeGuardWillBlockSkipsRulesAndExtensions() {
        com.harpoon.core.Scope scope = new com.harpoon.core.Scope();
        scope.addTransient("in.example");
        com.harpoon.core.ScopeGuard guard = com.harpoon.core.ScopeGuard.inMemory(scope, null);
        guard.setMode(com.harpoon.core.ScopeGuard.Mode.BLOCK);
        Capture c = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        Recorder rec = new Recorder();
        try (ExtensionManager ext = new ExtensionManager()) {
            ext.register(rec);
            RequestPipeline pipeline = new RequestPipeline(PipelineGoldenCorpus.rules(), ext, c, c);
            pipeline.setScopeGuard(guard);
            Options all = Options.defaults(Source.REQUESTER).withRewrite(true).withExtensions(true);
            byte[] typed = PipelineGoldenCorpus.b("GET / HTTP/1.1\r\nUser-Agent: me\r\n\r\n");

            RequestPipeline.Exchange out = pipeline.send(Source.REQUESTER, all, "out.example", 80, false, typed, 0).join();
            assertTrue(rec.calls.isEmpty(), "no extension handled the out-of-scope request: " + rec.calls);
            assertArrayEquals(typed, c.sent.get(0), "and no rule rewrote it (the real sender refuses it afterwards)");
            assertEquals(List.of("session rules"), out.applied());

            pipeline.send(Source.REQUESTER, all, "in.example", 80, false, typed, 0).join();
            assertEquals(2, rec.calls.size(), "in scope: every stage runs");
            assertTrue(s(c.sent.get(1)).contains("User-Agent: HarpoonGolden"));

            // a one-shot override the user just gave: the request will go out, so the stages run
            rec.calls.clear();
            com.harpoon.core.ScopeGuard.withOverride("retest", () ->
                    pipeline.send(Source.REQUESTER, all, "out.example", 80, false, typed, 0)).join();
            assertEquals(2, rec.calls.size());
        }
    }

    @Test
    void manualToolRequestsGetAFlowIdSharedByRequestAndResponse() {
        Capture c = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        Recorder rec = new Recorder();
        try (ExtensionManager ext = new ExtensionManager()) {
            ext.register(rec);
            RequestPipeline pipeline = new RequestPipeline(new RewriteRules(), ext, c, c);
            RequestSender fuzzer = pipeline.asSender(Source.FUZZER, Options.defaults(Source.FUZZER).withExtensions(true));
            byte[] req = PipelineGoldenCorpus.b("GET / HTTP/1.1\r\n\r\n");
            pipeline.send(Source.REQUESTER, Options.defaults(Source.REQUESTER).withExtensions(true), "a", 80, false, req, 0).join();
            fuzzer.send("a", 80, false, req).join();
            assertEquals(4, rec.calls.size(), rec.calls.toString());
            String first = rec.calls.get(0).substring(4);
            String second = rec.calls.get(2).substring(4);
            assertEquals("res " + first, rec.calls.get(1), "the response carries its request's id");
            assertEquals("res " + second, rec.calls.get(3));
            assertFalse(first.equals("0") || second.equals("0") || first.equals(second), rec.calls.toString());
        }
    }

    @Test
    void theAppliedLineIsHonestAboutSkippedHooksAndAMissingSessionSender() {
        Capture c = new Capture("HTTP/1.1 200 OK\r\n\r\n");
        try (ExtensionManager ext = new ExtensionManager(100)) {
            ext.register(new Recorder());
            RequestPipeline noSession = new RequestPipeline(new RewriteRules(), ext, null, c);
            RequestPipeline.Exchange slow = noSession.send(Source.REQUESTER, Options.defaults(Source.REQUESTER).withExtensions(true),
                    "a", 80, false, PipelineGoldenCorpus.b("GET /slow HTTP/1.1\r\n\r\n"), 0).join();
            assertEquals(List.of("extensions (no change, 1 hook failed or timed out)"), slow.applied(),
                    "the timed-out hook is named, and no session rules are claimed without a session sender");
            RequestPipeline.Exchange fine = noSession.send(Source.REQUESTER, Options.defaults(Source.REQUESTER).withExtensions(true),
                    "a", 80, false, PipelineGoldenCorpus.b("GET / HTTP/1.1\r\n\r\n"), 0).join();
            assertEquals(List.of("extensions (no change)"), fine.applied());
        }
    }
}
