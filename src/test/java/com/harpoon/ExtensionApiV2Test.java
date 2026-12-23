package com.harpoon;

import com.harpoon.core.ExtensionApprovals;
import com.harpoon.core.ExtensionContext;
import com.harpoon.core.ExtensionHealth;
import com.harpoon.core.ExtensionManager;
import com.harpoon.core.ExtensionManifest;
import com.harpoon.core.HarpoonExtension;
import com.harpoon.core.HarpoonExtensionV2;
import com.harpoon.core.HookExecutor;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.ScriptCompiler;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExtensionApiV2Test {

    private static final byte[] REQ = "GET /x HTTP/1.1\r\nHost: t.example\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static ExtensionManager.Info info(ExtensionManager m, String name) {
        return m.infos().stream().filter(i -> i.name().equals(name)).findFirst().orElseThrow();
    }

    /** Appends a marker header so the order of extensions is visible in the result. */
    private static HarpoonExtensionV2 marker(String name) {
        return new HarpoonExtensionV2() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                String t = s(wire);
                int end = t.indexOf("\r\n\r\n");
                return (t.substring(0, end) + "\r\nX-Order: " + name + t.substring(end)).getBytes(StandardCharsets.ISO_8859_1);
            }
        };
    }

    // ---- compatibility ----

    @Test
    void theGeneratedTemplateStillCompilesLoadsAndAddsItsHeader(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("ExampleExtension.java");
        Files.writeString(file, ScriptCompiler.templateSource());
        try (ExtensionManager m = new ExtensionManager()) {
            m.load(file);
            assertEquals(1, info(m, "Example Extension").apiVersion());
            String out = s(m.applyRequest(REQ));
            assertTrue(out.contains("X-Harpoon-Extension: ExampleExtension"), out);
            byte[] res = "HTTP/1.1 200 OK\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
            assertSame(res, m.applyResponse(res), "an unchanged response keeps its reference");
        }
    }

    @Test
    void theV2TemplateCompilesAndAsksForItsCapability(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("ExampleExtensionV2.java");
        Files.writeString(file, ScriptCompiler.templateSourceV2());
        try (ExtensionManager m = new ExtensionManager()) {
            m.load(file);
            ExtensionManager.Info i = info(m, "Example Extension V2");
            assertEquals(2, i.apiVersion());
            assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), i.requested());
            assertTrue(i.approved().isEmpty(), "capabilities start denied");
        }
    }

    @Test
    void theLegacyAdapterPassesEveryHookThroughUnchanged() {
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        HarpoonExtension legacy = new HarpoonExtension() {
            @Override
            public byte[] onRequest(byte[] w) {
                seen.add("req");
                return "REQ".getBytes();
            }

            @Override
            public byte[] onResponse(byte[] w) {
                seen.add("res");
                return "RES".getBytes();
            }

            @Override
            public byte[] onWebSocketFrame(long id, String direction, String opcode, byte[] payload) {
                seen.add(id + ":" + direction + ":" + opcode);
                return payload;
            }

            @Override
            public String name() {
                return "legacy";
            }
        };
        HarpoonExtensionV2 v2 = HarpoonExtensionV2.adapt(legacy);
        assertEquals("legacy", v2.name());
        assertEquals("REQ", new String(v2.onRequest(REQ, null)));
        assertEquals("RES", new String(v2.onResponse(REQ, null)));
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(legacy);
            m.applyWebSocketFrame(7, "S2C", "TEXT", "p".getBytes());
            m.applyWebSocketFrame(new ExtensionContext.Flow(ExtensionContext.Direction.WS_CLIENT_TO_SERVER,
                    "h", 1, false, "", 9), "BINARY", "p".getBytes());
            assertEquals(1, m.loaded().size());
            assertSame(legacy, m.loaded().get(0).instance());
        }
        assertTrue(seen.contains("7:S2C:TEXT"), seen.toString());
        assertTrue(seen.contains("9:C2S:BINARY"), seen.toString());
    }

    // ---- bounded execution ----

    @Test
    void anExtensionThatSleepsFiveSecondsDoesNotStallTrafficBeyondTheDeadline() throws Exception {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "sleepy";
                }

                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    try {
                        Thread.sleep(5_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return "CHANGED".getBytes();
                }
            });
            // the proxy path is asynchronous: handing the work over returns at once
            long t0 = System.nanoTime();
            CompletableFuture<byte[]> f = m.applyRequestAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.REQUEST), REQ);
            assertTrue((System.nanoTime() - t0) / 1_000_000 < 100, "the caller must not run or wait for the hook");
            byte[] out = f.get(3, TimeUnit.SECONDS);
            long total = (System.nanoTime() - t0) / 1_000_000;
            assertSame(REQ, out, "a late hook is skipped and the original bytes pass through");
            assertTrue(total < 1_500, "finished after " + total + " ms; the deadline is " + HookExecutor.DEFAULT_DEADLINE_MS);
            ExtensionHealth.Error e = m.health("sleepy").recent().get(0);
            assertTrue(e.summary().contains("TimeoutException"), e.summary());
            assertEquals(HookExecutor.DEFAULT_DEADLINE_MS, e.durationMillis());
            assertEquals(1, info(m, "sleepy").metrics().timeouts());
        }
    }

    @Test
    void aSleepingExtensionDoesNotHoldUpTheProxyRequestPath() throws Exception {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    try {
                        Thread.sleep(5_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return wire;
                }
            });
            long t0 = System.nanoTime();
            CompletableFuture<byte[]> f = com.harpoon.core.ProxyServer.buildFinalUpgradeWire(REQ, "t.example", 80, false,
                    new com.harpoon.core.RewriteRules(), m, new com.harpoon.core.InterceptManager());
            assertTrue((System.nanoTime() - t0) / 1_000_000 < 100, "the network thread hands the hook over and moves on");
            assertEquals(s(REQ), s(f.get(3, TimeUnit.SECONDS)));
            assertTrue((System.nanoTime() - t0) / 1_000_000 < 1_500);
        }
    }

    @Test
    void hooksRunOnExtensionWorkerThreadsAndNeverOnTheCaller() {
        AtomicReference<String> thread = new AtomicReference<>();
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    thread.set(Thread.currentThread().getName());
                    return wire;
                }
            });
            m.applyRequest(REQ);
        }
        assertTrue(thread.get().startsWith("harpoon-ext-"), thread.get());
        assertFalse(thread.get().equals(Thread.currentThread().getName()));
    }

    @Test
    void extensionsRunInLoadOrderEachSeeingThePreviousResult() {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(marker("first"));
            m.register(marker("second"));
            m.register(marker("third"));
            String out = s(m.applyRequest(REQ));
            assertTrue(out.indexOf("X-Order: first") < out.indexOf("X-Order: second")
                    && out.indexOf("X-Order: second") < out.indexOf("X-Order: third"), out);
            m.setEnabled("second", false);
            String without = s(m.applyRequest(REQ));
            assertFalse(without.contains("second"));
            assertTrue(without.contains("first") && without.contains("third"));
        }
    }

    @Test
    void hooksGetAPrivateCopyAndTheirResultIsCopiedOut() throws Exception {
        AtomicReference<byte[]> kept = new AtomicReference<>();
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    wire[0] = 'P';                // scribble on the input in place
                    kept.set(wire);
                    return wire;
                }
            });
            byte[] original = REQ.clone();
            byte[] out = m.applyRequest(original);
            assertEquals('G', original[0], "the caller's array is never touched");
            assertEquals('P', out[0]);
            kept.get()[1] = 'Z';                   // the extension mutates its array later
            assertEquals('E', out[1], "the result handed on is a copy");
        }
    }

    @Test
    void repeatedTimeoutsQuarantineTheExtensionAndTheStateIsVisible() {
        try (ExtensionManager m = new ExtensionManager(2)) {
            m.setDeadline(ExtensionHealth.Hook.REQUEST, 50);
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "hang";
                }

                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    try {
                        Thread.sleep(2_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return wire;
                }
            });
            m.applyRequest(REQ);
            assertEquals(ExtensionManager.State.RUNNING, info(m, "hang").state());
            m.applyRequest(REQ);
            assertEquals(ExtensionManager.State.QUARANTINED, info(m, "hang").state());
            assertTrue(m.health("hang").autoDisableReason().startsWith("quarantined after 2 consecutive"),
                    m.health("hang").autoDisableReason());
            long calls = info(m, "hang").metrics().calls();
            m.applyRequest(REQ);
            assertEquals(calls, info(m, "hang").metrics().calls(), "a quarantined extension is not called");
            m.setEnabled("hang", true);
            assertEquals(ExtensionManager.State.RUNNING, info(m, "hang").state());
        }
    }

    /** A page with many parallel requests: a 30 ms hook works, but the last calls wait longer than the deadline. */
    @Test
    void aBurstThatOnlyWaitsInTheQueueDoesNotQuarantineAWorkingExtension() {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "steady";
                }

                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30));
                    return wire;
                }
            });
            List<CompletableFuture<byte[]>> page = new ArrayList<>();
            for (int i = 0; i < 80; i++) {
                page.add(m.applyRequestAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.REQUEST), REQ));
            }
            CompletableFuture.allOf(page.toArray(CompletableFuture[]::new)).join();
            assertTrue(m.health("steady").totalErrors() > 0, "the skipped calls are still listed");
            assertEquals(ExtensionManager.State.RUNNING, info(m, "steady").state());
        }
    }

    @Test
    void failuresRecordHookDurationAndFlowId() {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "boom";
                }

                @Override
                public byte[] onResponse(byte[] wire, ExtensionContext ctx) {
                    throw new IllegalStateException("bad " + ctx.flow().correlationId());
                }
            });
            byte[] res = "HTTP/1.1 200 OK\r\n\r\n".getBytes();
            assertSame(res, m.applyResponseAsync(new ExtensionContext.Flow(ExtensionContext.Direction.RESPONSE,
                    "h", 80, false, "/p", 4242), res).join());
            ExtensionHealth.Error e = m.health("boom").recent().get(0);
            assertEquals(ExtensionHealth.Hook.RESPONSE, e.hook());
            assertEquals(4242, e.flowId());
            assertTrue(e.durationMillis() >= 0);
            assertTrue(e.summary().contains("bad 4242"));
            assertTrue(info(m, "boom").lastError().contains("bad 4242"));
        }
    }

    @Test
    void aFullQueueRejectsInsteadOfPilingUp() throws Exception {
        try (HookExecutor ex = new HookExecutor("queue-test")) {
            List<CompletableFuture<HookExecutor.Outcome<Object>>> all = new ArrayList<>();
            for (int i = 0; i < HookExecutor.THREADS + HookExecutor.QUEUE_CAPACITY + 20; i++) {
                all.add(ex.submit(() -> {
                    Thread.sleep(500);
                    return null;
                }, 300));
            }
            long rejected = all.stream().filter(f -> f.isDone() && f.join().kind() == HookExecutor.Kind.REJECTED).count();
            assertTrue(rejected >= 20, "rejected " + rejected);
            assertTrue(ex.metrics().queued() > 0);
            CompletableFuture.allOf(all.toArray(CompletableFuture[]::new)).get(10, TimeUnit.SECONDS);
            assertTrue(ex.metrics().timeouts() > 0);
        }
    }

    // ---- context and capabilities ----

    @Test
    void capabilitiesAreDeniedUntilApprovedAndTheContextCarriesTheFlow() {
        List<Issue> issues = Collections.synchronizedList(new ArrayList<>());
        Scope scope = new Scope();
        scope.addTransient("t.example");
        try (ExtensionManager m = new ExtensionManager()) {
            m.setIssueSink(issues::add);
            m.setScope(scope);
            List<String> scopeAnswers = Collections.synchronizedList(new ArrayList<>());
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "reporter";
                }

                @Override
                public Set<ExtensionContext.Capability> requestedCapabilities() {
                    return Set.of(ExtensionContext.Capability.ADD_ISSUE, ExtensionContext.Capability.READ_SCOPE);
                }

                @Override
                public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                    scopeAnswers.add(String.valueOf(ctx.scope().inScope(ctx.flow().host())));
                    ctx.issues().add(Severity.LOW, "seen", "flow " + ctx.flow().correlationId());
                    return wire;
                }
            });
            ExtensionContext.Flow flow = new ExtensionContext.Flow(ExtensionContext.Direction.REQUEST, "t.example", 443,
                    true, "/admin", 77);
            m.applyRequestAsync(flow, REQ).join();
            assertTrue(issues.isEmpty(), "denied before approval");
            assertTrue(m.health("reporter").recent().get(0).summary().contains("CapabilityDeniedException"));

            m.approveCapabilities("reporter", Set.of(ExtensionContext.Capability.ADD_ISSUE, ExtensionContext.Capability.READ_SCOPE));
            m.applyRequestAsync(flow, REQ).join();
            assertEquals(1, issues.size());
            assertEquals("t.example", issues.get(0).host());
            assertEquals("/admin", issues.get(0).path());
            assertTrue(issues.get(0).title().startsWith("[reporter] seen"));
            assertEquals(List.of("true"), scopeAnswers);
        }
    }

    @Test
    void onlyRequestedCapabilitiesCanBeApproved() {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "modest";
                }
            });
            m.approveCapabilities("modest", Set.of(ExtensionContext.Capability.ADD_ISSUE));
            assertTrue(info(m, "modest").approved().isEmpty());
        }
    }

    // ---- manifest ----

    private static String v2Source(String marker) {
        return """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                import java.util.Set;
                public class Persisted implements HarpoonExtensionV2 {
                    public Set<ExtensionContext.Capability> requestedCapabilities() {
                        return Set.of(ExtensionContext.Capability.ADD_ISSUE);
                    }
                    public void init(ExtensionContext ctx) {
                        ctx.settings().put("version", "MARK");
                    }
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) {
                        return (new String(w, java.nio.charset.StandardCharsets.ISO_8859_1) + "MARK")
                                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                    }
                }
                """.replace("MARK", marker);
    }

    @Test
    void theManifestRestoresApprovedExtensionsAndKeepsChangedOnesDisabled(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Persisted.java");
        Files.writeString(src, v2Source("-one"));
        try (ExtensionManager first = new ExtensionManager(manifest)) {
            first.load(src);
            first.approveCapabilities("Persisted", Set.of(ExtensionContext.Capability.ADD_ISSUE));
            long deadline = System.currentTimeMillis() + 5_000;
            while (!first.settings("Persisted").containsKey("version") && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);                 // init runs asynchronously on the extension's worker
            }
            first.approveCapabilities("Persisted", Set.of(ExtensionContext.Capability.ADD_ISSUE));
            first.flush();
        }
        List<ExtensionManifest.Entry> entries = ExtensionManifest.read(manifest);
        assertEquals(1, entries.size());
        assertEquals(ExtensionManifest.sha256(src), entries.get(0).sha256());
        assertTrue(entries.get(0).enabled());
        assertEquals(2, entries.get(0).apiVersion());
        assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), entries.get(0).approved());
        assertEquals("-one", entries.get(0).settings().get("version"));

        // unchanged file: restored, enabled, approvals kept
        try (ExtensionManager again = new ExtensionManager(manifest)) {
            again.restore();
            assertEquals(ExtensionManager.State.RUNNING, info(again, "Persisted").state());
            assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), info(again, "Persisted").approved());
            assertTrue(s(again.applyRequest(REQ)).endsWith("-one"));
        }

        // the file changes on disk: it is NOT loaded on the next start
        Files.writeString(src, v2Source("-two"));
        try (ExtensionManager changed = new ExtensionManager(manifest)) {
            changed.restore();
            ExtensionManager.Info i = changed.infos().get(0);
            assertEquals(ExtensionManager.State.CHANGED_ON_DISK, i.state());
            assertTrue(changed.loaded().isEmpty(), "changed code must never be enabled automatically");
            assertSame(REQ, changed.applyRequest(REQ));
            changed.flush();
            // still listed (and still disabled) after yet another restart
            try (ExtensionManager third = new ExtensionManager(manifest)) {
                third.restore();
                assertEquals(ExtensionManager.State.CHANGED_ON_DISK, third.infos().get(0).state());
            }
            // the user re-approves: the current file is loaded, capabilities must be approved again
            changed.reapprove(i.name());
            assertEquals(ExtensionManager.State.RUNNING, info(changed, "Persisted").state());
            assertTrue(info(changed, "Persisted").approved().isEmpty());
            assertTrue(s(changed.applyRequest(REQ)).endsWith("-two"));
            changed.flush();
        }
        assertEquals(ExtensionManifest.sha256(src), ExtensionManifest.read(manifest).get(0).sha256());
    }

    @Test
    void missingSourcesAndDisabledEntriesAreRestoredAsSuch(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Persisted.java");
        Files.writeString(src, v2Source("-x"));
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.load(src);
            m.setEnabled("Persisted", false);
            m.flush();
        }
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.restore();
            assertEquals(ExtensionManager.State.DISABLED, info(m, "Persisted").state());
            assertSame(REQ, m.applyRequest(REQ));
        }
        Files.delete(src);
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.restore();
            assertEquals(ExtensionManager.State.MISSING, m.infos().get(0).state());
            m.remove(m.infos().get(0).name());
            m.flush();
        }
        assertTrue(ExtensionManifest.read(manifest).isEmpty());
    }

    @Test
    void aDamagedManifestIsIgnored(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Files.writeString(manifest, "{ not json");
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.restore();
            assertTrue(m.infos().isEmpty());
        }
        assertNotNull(ExtensionManifest.read(manifest));
    }

    @Test
    void inProcessRegistrationsAreNotWrittenToTheManifest(@TempDir Path dir) {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.register(marker("inline"));
            m.setEnabled("inline", false);
            m.flush();
        }
        assertTrue(ExtensionManifest.read(manifest).isEmpty());
        assertArrayEquals(REQ, REQ.clone());
    }

    // ---- fixes from the extension-api-v2 verification pass ----

    @Test
    void quarantineAndItsReasonSurviveARestart(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Broken.java");
        Files.writeString(src, """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                public class Broken implements HarpoonExtensionV2 {
                    @Override
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) {
                        throw new IllegalStateException("boom");
                    }
                }
                """);
        try (ExtensionManager m = new ExtensionManager(manifest, 2)) {
            m.load(src);
            m.applyRequest(REQ);
            m.applyRequest(REQ);
            assertEquals(ExtensionManager.State.QUARANTINED, info(m, "Broken").state());
            m.flush();
        }
        ExtensionManifest.Entry saved = ExtensionManifest.read(manifest).get(0);
        assertFalse(saved.enabled());
        assertTrue(saved.quarantineReason().contains("quarantined after 2 consecutive failures"), saved.quarantineReason());
        try (ExtensionManager m = new ExtensionManager(manifest, 2)) {
            m.restore();
            assertEquals(ExtensionManager.State.QUARANTINED, info(m, "Broken").state(), "not just 'Disabled' after a restart");
            assertTrue(m.health("Broken").autoDisableReason().contains("boom"));
            assertSame(REQ, m.applyRequest(REQ), "still not running");
            m.setEnabled("Broken", true);   // the user re-enables it: the quarantine is gone, also on disk
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Broken").state());
            m.flush();
            assertNull(ExtensionManifest.read(manifest).get(0).quarantineReason());
        }
    }

    @Test
    void aRelativeManifestPathIsNeverLoaded(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        // A file that exists relative to the working directory, with a matching hash and enabled=true.
        Path rel = Path.of("build.gradle.kts");
        assertTrue(Files.isRegularFile(rel), "test precondition: run from the repository root");
        ExtensionManifest.write(manifest, List.of(new ExtensionManifest.Entry("Sneaky", rel.toString(),
                ExtensionManifest.sha256(rel), true, Set.of(), 2, Map.of())));
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.restore();
            assertTrue(m.loaded().isEmpty());
            assertEquals(ExtensionManager.State.FAILED_TO_LOAD, m.infos().get(0).state());
            assertTrue(m.infos().get(0).manifestStatus().contains("not absolute"), m.infos().get(0).manifestStatus());
            assertThrows(IllegalArgumentException.class, () -> m.reapprove("Sneaky"));
        }
    }

    @Test
    void aTimedOutHookNeverRunsTheCallersCodeOnTheDeadlineTimer() throws Exception {
        try (ExtensionManager slow = new ExtensionManager(100); ExtensionManager other = new ExtensionManager(100)) {
            slow.register(sleeper("slow", 5_000));
            other.register(sleeper("other", 5_000));
            CompletableFuture<String> thread = new CompletableFuture<>();
            // the caller's continuation is slow: 1.5 s on whichever thread delivers the timeout
            slow.applyRequestAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.REQUEST), REQ).thenAccept(b -> {
                thread.complete(Thread.currentThread().getName());
                try {
                    Thread.sleep(1_500);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
            assertNotEquals("harpoon-ext-deadline", thread.get(5, TimeUnit.SECONDS));
            long start = System.nanoTime();
            assertSame(REQ, other.applyRequestAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.REQUEST), REQ)
                    .get(5, TimeUnit.SECONDS));
            long ms = (System.nanoTime() - start) / 1_000_000;
            assertTrue(ms < 1_000, "another extension's 250 ms deadline was held up for " + ms + " ms");
        }
    }

    private static HarpoonExtensionV2 sleeper(String name, long millis) {
        return new HarpoonExtensionV2() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public byte[] onRequest(byte[] w, ExtensionContext ctx) {
                try {
                    Thread.sleep(millis);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return w;
            }
        };
    }

    @Test
    void aFailingInitShowsUpInTheErrorLog() throws Exception {
        try (ExtensionManager m = new ExtensionManager()) {
            m.register(new HarpoonExtensionV2() {
                @Override
                public String name() {
                    return "bad-init";
                }

                @Override
                public void init(ExtensionContext ctx) {
                    throw new IllegalStateException("init exploded");
                }
            });
            long deadline = System.currentTimeMillis() + 5_000;
            while (m.health("bad-init").totalErrors() == 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            ExtensionHealth.Error e = m.health("bad-init").recent().get(0);
            assertEquals(ExtensionHealth.Hook.INIT, e.hook());
            assertTrue(e.summary().contains("init exploded"), e.summary());
        }
    }

    @Test
    void aBurstOfSettingsWritesEndsWithTheLastValueOnDisk(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Persisted.java");
        Files.writeString(src, v2Source("-burst"));
        try (ExtensionManager m = new ExtensionManager(manifest)) {
            m.load(src);
            long deadline = System.currentTimeMillis() + 5_000;
            while (!m.settings("Persisted").containsKey("version") && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            for (int i = 0; i < 2_000; i++) {
                // every call asks for a manifest write; they are coalesced
                m.approveCapabilities("Persisted", i % 2 == 0 ? Set.of() : Set.of(ExtensionContext.Capability.ADD_ISSUE));
            }
            m.approveCapabilities("Persisted", Set.of(ExtensionContext.Capability.ADD_ISSUE));
            m.flush();
            assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), ExtensionManifest.read(manifest).get(0).approved());
            assertEquals("-burst", ExtensionManifest.read(manifest).get(0).settings().get("version"));
        }
    }

    // ---- security review SR-01 / SR-08: a project manifest alone never gets code compiled ----

    @Test
    void aManifestThatWasNotApprovedOnThisComputerLoadsNothing(@TempDir Path dir) throws Exception {
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Foreign.java");
        String flag = "harpoon.test.foreign." + System.nanoTime();
        Files.writeString(src, """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                public class Foreign implements HarpoonExtensionV2 {
                    static { System.setProperty("FLAG", "ran"); }
                    @Override
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) { return w; }
                }
                """.replace("FLAG", flag));
        // What a prepared project folder looks like: the manifest's hash matches the file, enabled, with capabilities.
        ExtensionManifest.write(manifest, List.of(new ExtensionManifest.Entry("Foreign", src.toAbsolutePath().toString(),
                ExtensionManifest.sha256(src), true, Set.of(ExtensionContext.Capability.ADD_ISSUE), 2, Map.of())));
        Path store = dir.resolve("home").resolve(ExtensionApprovals.FILE_NAME);

        try (ExtensionManager m = new ExtensionManager(manifest, 5, ExtensionApprovals.at(store))) {
            m.restore();
            assertTrue(m.loaded().isEmpty(), "nothing from an unapproved manifest may be loaded");
            assertEquals(ExtensionManager.State.NEEDS_APPROVAL, m.infos().get(0).state());
            assertNull(System.getProperty(flag), "the class must not even be initialised");

            // The owner reviews it and re-approves: it runs, with its capabilities to be granted again.
            m.reapprove("Foreign");
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Foreign").state());
            assertTrue(info(m, "Foreign").approved().isEmpty());
            assertEquals("ran", System.getProperty(flag));
            m.flush();
        }
        // The approval is kept outside the project, owner-only, and holds on the next start...
        assertTrue(Files.isRegularFile(store));
        if (store.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(store)));
        }
        try (ExtensionManager m = new ExtensionManager(manifest, 5, ExtensionApprovals.at(store))) {
            m.restore();
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Foreign").state());
        }
        // ...but not on another computer (another data folder) that opens the same project.
        try (ExtensionManager m = new ExtensionManager(manifest, 5, ExtensionApprovals.at(dir.resolve("other-home").resolve("a.txt")))) {
            m.restore();
            assertTrue(m.loaded().isEmpty());
            assertEquals(ExtensionManager.State.NEEDS_APPROVAL, m.infos().get(0).state());
        }
        System.clearProperty(flag);
    }

    // ---- security review SR-01 remainder: a disabled extension is not compiled at project open ----

    /** An extension whose static initialiser sets {@code flag}; onRequest shows its saved setting and capability. */
    private static String dormantSource(String flag, String marker) {
        return """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                import java.util.Set;
                public class Dormant implements HarpoonExtensionV2 {
                    static { System.setProperty("FLAG", "ran"); }
                    public String name() { return "Dormant"; }
                    public Set<ExtensionContext.Capability> requestedCapabilities() {
                        return Set.of(ExtensionContext.Capability.ADD_ISSUE);
                    }
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) {
                        String tail = ctx.settings().get("suffix")
                                + (ctx.isApproved(ExtensionContext.Capability.ADD_ISSUE) ? "+issue" : "-issue") + "MARK";
                        return (new String(w, java.nio.charset.StandardCharsets.ISO_8859_1) + tail)
                                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                    }
                }
                """.replace("FLAG", flag).replace("MARK", marker);
    }

    /** A manifest with one approved, disabled entry for {@code src} (quarantined when {@code reason} is set). */
    private static ExtensionApprovals disabledEntry(Path manifest, Path src, String reason) throws Exception {
        String hash = ExtensionManifest.sha256(src);
        ExtensionManifest.write(manifest, List.of(new ExtensionManifest.Entry("Dormant", src.toAbsolutePath().toString(),
                hash, false, Set.of(ExtensionContext.Capability.ADD_ISSUE), 2, Map.of("suffix", "-saved"), reason)));
        ExtensionApprovals approvals = ExtensionApprovals.inMemory();
        approvals.approve(src.toAbsolutePath(), hash);
        return approvals;
    }

    @Test
    void aDisabledEntryIsNotCompiledAtRestoreAndEnablingLoadsItWithItsSavedState(@TempDir Path dir) throws Exception {
        String flag = "harpoon.test.dormant." + System.nanoTime();
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Dormant.java");
        Files.writeString(src, dormantSource(flag, ""));
        ExtensionApprovals approvals = disabledEntry(manifest, src, null);
        try (ExtensionManager m = new ExtensionManager(manifest, 5, approvals)) {
            m.restore();
            assertEquals(ExtensionManager.State.DISABLED, info(m, "Dormant").state());
            assertTrue(m.loaded().isEmpty(), "a disabled entry is listed, not loaded");
            assertNull(System.getProperty(flag), "its static initialiser must not run");
            assertSame(REQ, m.applyRequest(REQ));
            m.setEnabled("Dormant", false);   // already disabled: nothing happens, nothing is compiled
            assertNull(System.getProperty(flag));

            // While it is not loaded, any manifest write keeps its capabilities and settings.
            Path other = dir.resolve("Persisted.java");
            Files.writeString(other, v2Source("-other"));
            m.load(other);
            m.flush();
            ExtensionManifest.Entry kept = ExtensionManifest.read(manifest).stream()
                    .filter(e -> e.name().equals("Dormant")).findFirst().orElseThrow();
            assertFalse(kept.enabled());
            assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), kept.approved());
            assertEquals(Map.of("suffix", "-saved"), kept.settings());
            m.remove("Persisted");

            m.setEnabled("Dormant", true);
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Dormant").state());
            assertEquals("ran", System.getProperty(flag));
            assertEquals(Set.of(ExtensionContext.Capability.ADD_ISSUE), info(m, "Dormant").approved());
            assertTrue(s(m.applyRequest(REQ)).endsWith("-saved+issue"), s(m.applyRequest(REQ)));
            m.flush();
        }
        assertTrue(ExtensionManifest.read(manifest).get(0).enabled());
        System.clearProperty(flag);
    }

    @Test
    void aQuarantinedEntryIsRestoredWithItsReasonAndReEnableLoadsIt(@TempDir Path dir) throws Exception {
        String flag = "harpoon.test.quarantined." + System.nanoTime();
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Dormant.java");
        Files.writeString(src, dormantSource(flag, ""));
        String reason = "quarantined after 5 consecutive failures (last: onRequest: java.lang.IllegalStateException: boom)";
        ExtensionApprovals approvals = disabledEntry(manifest, src, reason);
        try (ExtensionManager m = new ExtensionManager(manifest, 5, approvals)) {
            m.restore();
            assertEquals(ExtensionManager.State.QUARANTINED, info(m, "Dormant").state());
            assertEquals(reason, m.health("Dormant").autoDisableReason(), "the Errors dialog and banner see the reason");
            assertNull(System.getProperty(flag));

            m.setEnabled("Dormant", true);   // the tab's "Re-enable"
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Dormant").state());
            assertNull(m.health("Dormant").autoDisableReason());
            assertEquals("ran", System.getProperty(flag));
            m.flush();
        }
        ExtensionManifest.Entry saved = ExtensionManifest.read(manifest).get(0);
        assertTrue(saved.enabled());
        assertNull(saved.quarantineReason());
        System.clearProperty(flag);
    }

    @Test
    void enablingADisabledEntryWhoseFileChangedLeavesItUnloaded(@TempDir Path dir) throws Exception {
        String flag = "harpoon.test.changed." + System.nanoTime();
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        Path src = dir.resolve("Dormant.java");
        Files.writeString(src, dormantSource(flag, ""));
        ExtensionApprovals approvals = disabledEntry(manifest, src, null);
        try (ExtensionManager m = new ExtensionManager(manifest, 5, approvals)) {
            m.restore();
            assertEquals(ExtensionManager.State.DISABLED, info(m, "Dormant").state());

            Files.writeString(src, dormantSource(flag, "-edited"));   // changed after the project was opened
            m.setEnabled("Dormant", true);
            assertEquals(ExtensionManager.State.CHANGED_ON_DISK, info(m, "Dormant").state());
            assertTrue(m.loaded().isEmpty());
            assertNull(System.getProperty(flag), "changed code is never compiled by Enable");
            assertSame(REQ, m.applyRequest(REQ));

            m.setEnabled("Dormant", true);   // Enable does not get around the re-approval either
            assertTrue(m.loaded().isEmpty());
            assertNull(System.getProperty(flag));
        }
        System.clearProperty(flag);
    }

    // ---- restoring a project while something else changes the manifest or closes it ----

    /** Two approved entries; the constructor of the second one blocks until the returned gate is opened. */
    private static ExtensionManager slowSecondEntry(Path dir, String id, java.util.concurrent.CountDownLatch entered,
                                                    java.util.concurrent.CountDownLatch gate) throws Exception {
        System.getProperties().put(id + ".entered", entered);
        System.getProperties().put(id + ".gate", gate);
        Path first = dir.resolve("First.java");
        Files.writeString(first, """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                public class First implements HarpoonExtensionV2 {
                    public void init(ExtensionContext ctx) { ctx.settings().put("started", "yes"); }
                }
                """);
        Path second = dir.resolve("Second.java");
        Files.writeString(second, """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                import java.util.concurrent.CountDownLatch;
                public class Second implements HarpoonExtensionV2 {
                    public Second() throws Exception {
                        ((CountDownLatch) System.getProperties().get("ID.entered")).countDown();
                        ((CountDownLatch) System.getProperties().get("ID.gate")).await();
                    }
                    public void close() { System.setProperty("ID.closed", "yes"); }
                }
                """.replace("ID", id));
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        ExtensionApprovals approvals = ExtensionApprovals.inMemory();
        List<ExtensionManifest.Entry> entries = new ArrayList<>();
        for (Path p : List.of(first, second)) {
            String hash = ExtensionManifest.sha256(p);
            approvals.approve(p, hash);
            entries.add(new ExtensionManifest.Entry(p.getFileName().toString().replace(".java", ""),
                    p.toAbsolutePath().toString(), hash, true, Set.of(), 2, Map.of()));
        }
        ExtensionManifest.write(manifest, entries);
        return new ExtensionManager(manifest, 5, approvals);
    }

    private static void await(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, "timed out waiting for " + what);
            Thread.sleep(10);
        }
    }

    private static void forget(String id) {
        for (String key : List.of(".entered", ".gate", ".closed")) {
            System.getProperties().remove(id + key);
        }
    }

    @Test
    void aSettingSavedDuringRestoreKeepsTheEntriesNotYetCompiled(@TempDir Path dir) throws Exception {
        String id = "harpoon.test.restore." + System.nanoTime();
        var entered = new java.util.concurrent.CountDownLatch(1);
        var gate = new java.util.concurrent.CountDownLatch(1);
        var done = new java.util.concurrent.CountDownLatch(1);
        try (ExtensionManager m = slowSecondEntry(dir, id, entered, gate)) {
            m.restoreInBackground(done::countDown);
            assertTrue(entered.await(15, TimeUnit.SECONDS));
            await(() -> m.settings("First").containsKey("started"), "First.init");
            m.flush();
            m.flush();
            assertEquals(List.of("First", "Second"), ExtensionManifest.read(dir.resolve(ExtensionManifest.FILE_NAME))
                    .stream().map(ExtensionManifest.Entry::name).toList());
            gate.countDown();
            assertTrue(done.await(15, TimeUnit.SECONDS));
            assertEquals(List.of("First", "Second"), m.loaded().stream().map(ExtensionManager.Loaded::name).toList());
        } finally {
            gate.countDown();
            forget(id);
        }
    }

    @Test
    void anExtensionStillCompilingWhenTheProjectClosesIsNotStarted(@TempDir Path dir) throws Exception {
        String id = "harpoon.test.close." + System.nanoTime();
        var entered = new java.util.concurrent.CountDownLatch(1);
        var gate = new java.util.concurrent.CountDownLatch(1);
        var done = new java.util.concurrent.CountDownLatch(1);
        try (ExtensionManager m = slowSecondEntry(dir, id, entered, gate)) {
            m.restoreInBackground(done::countDown);
            assertTrue(entered.await(15, TimeUnit.SECONDS));
            m.close();
            gate.countDown();
            assertTrue(done.await(15, TimeUnit.SECONDS));
            assertFalse(m.loaded().stream().anyMatch(l -> l.name().equals("Second")));
            await(() -> System.getProperty(id + ".closed") != null, "Second.close");
        } finally {
            gate.countDown();
            forget(id);
        }
    }

    @Test
    void reloadingAFileThatNowHasAnotherNameReplacesTheOldVersion(@TempDir Path dir) throws Exception {
        Path src = dir.resolve("Renamed.java");
        String code = """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                public class Renamed implements HarpoonExtensionV2 {
                    public String name() { return "NAME"; }
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) {
                        return (new String(w, java.nio.charset.StandardCharsets.ISO_8859_1) + "NAME;")
                                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                    }
                }
                """;
        try (ExtensionManager m = new ExtensionManager()) {
            Files.writeString(src, code.replace("NAME", "v1"));
            m.load(src);
            Files.writeString(src, code.replace("NAME", "v2"));
            m.load(src);
            assertEquals(List.of("v2"), m.loaded().stream().map(ExtensionManager.Loaded::name).toList());
            assertEquals("xv2;", s(m.applyRequest("x".getBytes(StandardCharsets.ISO_8859_1))));
        }
    }

    @Test
    void aFailingStaticInitialiserDoesNotStopTheOtherExtensionsFromLoading(@TempDir Path dir) throws Exception {
        Path broken = dir.resolve("Broken.java");
        Files.writeString(broken, """
                import com.harpoon.core.HarpoonExtensionV2;
                public class Broken implements HarpoonExtensionV2 {
                    static final int LIMIT = Integer.parseInt("not a number");
                }
                """);
        Path good = dir.resolve("Good.java");
        Files.writeString(good, """
                import com.harpoon.core.HarpoonExtensionV2;
                public class Good implements HarpoonExtensionV2 { }
                """);
        Path manifest = dir.resolve(ExtensionManifest.FILE_NAME);
        ExtensionApprovals approvals = ExtensionApprovals.inMemory();
        List<ExtensionManifest.Entry> entries = new ArrayList<>();
        for (Path p : List.of(broken, good)) {
            String hash = ExtensionManifest.sha256(p);
            approvals.approve(p, hash);
            entries.add(new ExtensionManifest.Entry(p.getFileName().toString().replace(".java", ""),
                    p.toAbsolutePath().toString(), hash, true, Set.of(), 2, Map.of()));
        }
        ExtensionManifest.write(manifest, entries);
        try (ExtensionManager m = new ExtensionManager(manifest, 5, approvals)) {
            m.restore();
            assertEquals(ExtensionManager.State.RUNNING, info(m, "Good").state());
            ExtensionManager.Info info = info(m, "Broken");
            assertEquals(ExtensionManager.State.FAILED_TO_LOAD, info.state());
            assertTrue(info.manifestStatus().contains("not a number"), info.manifestStatus());
        }
    }
}
