package com.harpoon;

import com.harpoon.core.InterceptManager;
import com.harpoon.core.InterceptManager.Held;
import com.harpoon.core.InterceptManager.Rule;
import com.harpoon.core.InterceptManager.RuleDirection;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Which thread the proxy continues on after an intercept decision, and that nothing stays held for ever: decisions
 * made on a "UI" thread or by the timeout timer never run the proxy continuation on that thread, heavy rules do not
 * ride on the timer thread, shutdown and a closed client release what is held.
 */
class InterceptThreadingTest {

    private static final String TIMER_THREAD = "harpoon-intercept";

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static final byte[] GET = b("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n");
    private static final byte[] POST = b("POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nuser=secret");
    private static final byte[] RES = b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");

    /** Runs {@code action} on a thread that stands in for the JavaFX thread and waits (bounded) for it to return. */
    private static Thread onUiThread(Runnable action) throws Exception {
        Thread ui = new Thread(action, "fake-fx-thread");
        ui.setDaemon(true);
        ui.start();
        ui.join(3000);
        assertFalse(ui.isAlive(), "the UI thread must not be kept busy by the proxy continuation");
        return ui;
    }

    // ---- defect 2: forward/drop/release from the UI thread ----

    @Test
    void forwardFromTheUiThreadIsRecordedAtOnceButTheProxyContinuesElsewhere() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        List<Held> held = new CopyOnWriteArrayList<>();
        List<Held> resolved = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        im.setResolvedListener(resolved::add);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Thread> continuedOn = new AtomicReference<>();
        // Stands in for the proxy's continuation (History record, response parse): slow, and it reports its thread.
        CompletableFuture<byte[]> out = im.submit("example.com", 80, false, GET).thenApply(w -> {
            continuedOn.set(Thread.currentThread());
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return w;
        });
        Held h = held.get(0);
        byte[] edited = b("GET /edited HTTP/1.1\r\nHost: example.com\r\n\r\n");
        AtomicBoolean decidedOnReturn = new AtomicBoolean();
        AtomicInteger pendingOnReturn = new AtomicInteger(-1);
        Thread ui = onUiThread(() -> {
            h.forward(edited);
            decidedOnReturn.set(h.isDecided());
            pendingOnReturn.set(im.pending().size());
        });
        assertTrue(decidedOnReturn.get(), "isDecided() is true as soon as forward() returns (no double offer)");
        assertEquals(0, pendingOnReturn.get(), "the item left the queue on the deciding thread");
        assertEquals(List.of(h), resolved, "the resolved listener was told on the deciding thread");
        release.countDown();
        assertSame(edited, out.get(5, TimeUnit.SECONDS));
        assertNotSame(ui, continuedOn.get(), "the proxy continuation must not run on the UI thread");
        assertTrue(continuedOn.get().isVirtual(), "it runs on the manager's own hand-off thread: " + continuedOn.get());

        h.drop(); // a second decision is ignored
        assertSame(edited, out.join());
        assertEquals(1, resolved.size());
    }

    @Test
    void dropAndReleaseAllFromTheUiThreadAlsoContinueElsewhereAndKeepQueueOrder() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        AtomicReference<Thread> dropOn = new AtomicReference<>();
        CompletableFuture<byte[]> dropped = im.submit("example.com", 80, false, GET).thenApply(w -> {
            dropOn.set(Thread.currentThread());
            return w;
        });
        Thread ui = onUiThread(() -> held.get(0).drop());
        assertNull(dropped.get(5, TimeUnit.SECONDS));
        assertNotSame(ui, dropOn.get());

        List<String> order = new CopyOnWriteArrayList<>();
        List<Thread> threads = new CopyOnWriteArrayList<>();
        List<CompletableFuture<?>> all = new ArrayList<>();
        for (String host : List.of("a.example", "b.example", "c.example", "d.example")) {
            all.add(im.submit(host, 80, false, GET).thenAccept(w -> {
                order.add(host);
                threads.add(Thread.currentThread());
            }));
        }
        all.add(im.submitResponse("e.example", 80, false, GET, RES, true).thenAccept(w -> {
            order.add("e.example");
            threads.add(Thread.currentThread());
        }));
        AtomicInteger pendingOnReturn = new AtomicInteger(-1);
        Thread ui2 = onUiThread(() -> {
            im.releaseAll();
            pendingOnReturn.set(im.pending().size());
        });
        assertEquals(0, pendingOnReturn.get(), "releaseAll() empties the queue before it returns");
        CompletableFuture.allOf(all.toArray(CompletableFuture[]::new)).get(5, TimeUnit.SECONDS);
        assertEquals(List.of("a.example", "b.example", "c.example", "d.example", "e.example"), order,
                "released oldest first");
        assertFalse(threads.contains(ui2), "none of the continuations ran on the UI thread");
    }

    @Test
    void aListenerThatDecidesWhileSubmittingContinuesInlineLikeBefore() {
        InterceptManager im = new InterceptManager(); // default listener: forward at once (headless)
        im.setEnabled(true);
        CompletableFuture<byte[]> out = im.submit("example.com", 80, false, GET);
        assertTrue(out.isDone(), "no hand-off when the decision is made during submit: the caller continues at once");
        assertSame(GET, out.join());

        im.setRules(List.of(new Rule(true, RuleDirection.RESPONSE, "status:200"))); // a light rule
        CompletableFuture<byte[]> res = im.submitResponse("example.com", 80, false, GET, RES, false);
        assertTrue(res.isDone(), "light rule + deciding listener: still synchronous");
        assertSame(RES, res.join());
    }

    // ---- defect 1: timer thread and heavy rules ----

    @Test
    void aTimeoutDoesNotRunTheProxyContinuationOnTheTimerThread() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setTimeoutSeconds(1);
        im.setListener(h -> { });
        AtomicReference<Thread> first = new AtomicReference<>();
        CountDownLatch release = new CountDownLatch(1);
        // The first continuation is slow; on the timer thread it would delay the second message's timeout.
        CompletableFuture<byte[]> slow = im.submit("a.example", 80, false, GET).thenApply(w -> {
            first.set(Thread.currentThread());
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return w;
        });
        CompletableFuture<byte[]> second = im.submit("b.example", 80, false, POST);
        assertSame(POST, second.get(4, TimeUnit.SECONDS), "the second timeout fires although the first continuation is busy");
        release.countDown();
        assertSame(GET, slow.get(5, TimeUnit.SECONDS));
        assertNotEquals(TIMER_THREAD, first.get().getName());
    }

    @Test
    void aHeavyMatchNeverHoldsOnTheCallingThreadEvenWhenTheRuleFinishesFirst() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setHoldAllRequests(false);
        im.setRules(List.of(new Rule(true, RuleDirection.REQUEST, "req.body:secret")));
        Thread caller = Thread.currentThread();
        AtomicReference<Thread> onCaller = new AtomicReference<>();
        im.setListener(h -> {
            if (Thread.currentThread() == caller) {
                onCaller.set(caller);
            }
            h.forward(h.wire);
        });
        // The rule is cheap, so it often finishes before submit() returns: the old code then ran the hold on the
        // caller (the proxy's event loop) instead of a delivery thread.
        for (int i = 0; i < 300 && onCaller.get() == null; i++) {
            assertSame(POST, im.submit("example.com", 80, false, POST).get(5, TimeUnit.SECONDS));
        }
        assertNull(onCaller.get(), "the intercept listener ran on the calling thread");
    }

    @Test
    void heavyRulesAreEvaluatedOffTheTimerThreadAndABusyContinuationDoesNotDelayTimeouts() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setHoldAllRequests(false);
        im.setRules(List.of(new Rule(true, RuleDirection.REQUEST, "req.body:secret"))); // heavy: reads the body
        im.setTimeoutSeconds(1);
        Thread caller = Thread.currentThread();
        AtomicReference<Thread> heldOn = new AtomicReference<>();
        CountDownLatch inListener = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        im.setListener(h -> {
            if (h.direction != InterceptManager.Direction.REQUEST) {
                return;
            }
            // The continuation after a heavy match (it used to run on the timer thread) is kept busy here.
            heldOn.set(Thread.currentThread());
            inListener.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        CompletableFuture<byte[]> heavy = im.submit("example.com", 80, false, POST);
        assertTrue(inListener.await(5, TimeUnit.SECONDS), "the heavy rule matched and the request was held");
        assertNotSame(caller, heldOn.get(), "a heavy rule is not evaluated on the calling thread");
        assertNotEquals(TIMER_THREAD, heldOn.get().getName(), "nor does its continuation run on the timer thread");

        long t0 = System.nanoTime();
        CompletableFuture<byte[]> timed = im.submitResponse("example.com", 80, false, GET, RES, true);
        assertSame(RES, timed.get(4, TimeUnit.SECONDS), "the 1 s timeout still fires while the heavy continuation is busy");
        assertTrue((System.nanoTime() - t0) / 1_000_000 >= 900, "and not early");

        release.countDown();
        assertSame(POST, heavy.get(5, TimeUnit.SECONDS), "the held heavy match is forwarded by its own timeout");

        im.setTimeoutSeconds(0);
        assertSame(GET, im.submit("example.com", 80, false, GET).get(5, TimeUnit.SECONDS), "a heavy rule that does not match passes through");
    }

    // ---- defect 3: shutdown ----

    @Test
    void heavyEvaluationsSurviveShutdownAndNothingHangsOrThrowsAfterwards() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setHoldAllRequests(false);
        im.setTimeoutSeconds(5);
        // Slow on purpose (runs into the regex step budget) and it matches nothing.
        im.setRules(List.of(new Rule(true, RuleDirection.BOTH, "body:re:\"(a+)+$\""),
                new Rule(true, RuleDirection.BOTH, "body:secret")));
        im.setListener(h -> { }); // a matching message would wait for the user
        byte[] slowReq = b("POST /s HTTP/1.1\r\nHost: example.com\r\nContent-Length: 41\r\n\r\n" + "a".repeat(40) + "!");
        List<CompletableFuture<byte[]>> reqs = new ArrayList<>();
        List<CompletableFuture<byte[]>> ress = new ArrayList<>();
        for (int i = 0; i < 150; i++) {
            reqs.add(im.submit("example.com", 80, false, slowReq));
            reqs.add(im.submit("example.com", 80, false, POST)); // matches body:secret, if it is evaluated in time
            ress.add(im.submitResponse("example.com", 80, false, slowReq, RES, false));
        }
        im.shutdown();
        for (int i = 0; i < reqs.size(); i++) {
            byte[] expected = i % 2 == 0 ? slowReq : POST;
            assertSame(expected, reqs.get(i).get(5, TimeUnit.SECONDS), "request " + i + " passes unchanged, it never hangs");
        }
        for (CompletableFuture<byte[]> r : ress) {
            assertSame(RES, r.get(5, TimeUnit.SECONDS));
        }
        assertTrue(im.pending().isEmpty());

        // After shutdown: nothing is evaluated, held or scheduled, and nothing throws to the proxy.
        CompletableFuture<byte[]> late = assertDoesNotThrow(() -> im.submit("example.com", 80, false, POST));
        assertTrue(late.isDone());
        assertSame(POST, late.join());
        assertTrue(im.submitResponse("example.com", 80, false, GET, RES, true).isDone());
        assertDoesNotThrow(im::releaseAll);
        assertDoesNotThrow(im::shutdown);
    }

    @Test
    void setTimeoutAfterShutdownIsANoOp() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        List<Held> held = new CopyOnWriteArrayList<>();
        im.setListener(held::add);
        CompletableFuture<byte[]> a = im.submit("example.com", 80, false, GET);
        Held h = held.get(0);
        im.shutdown();
        assertSame(GET, a.get(1, TimeUnit.SECONDS));
        assertDoesNotThrow(() -> im.setTimeout(h, 5));
        assertEquals(0, h.deadlineMillis());
        assertDoesNotThrow(() -> h.forward(h.wire));
    }

    @Test
    void messagesSubmittedWhileShuttingDownAreAllReleased() throws Exception {
        for (int round = 0; round < 20; round++) {
            InterceptManager im = new InterceptManager();
            im.setEnabled(true);
            im.setTimeoutSeconds(30); // exercises the timer path against shutdown as well
            im.setListener(h -> { });
            int threads = 6;
            CountDownLatch start = new CountDownLatch(1);
            List<CompletableFuture<byte[]>> all = new CopyOnWriteArrayList<>();
            List<Throwable> errors = new CopyOnWriteArrayList<>();
            List<Thread> workers = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                Thread w = new Thread(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < 300; i++) {
                            all.add(im.submit("example.com", 80, false, GET));
                            all.add(im.submitResponse("example.com", 80, false, GET, RES, true));
                        }
                    } catch (Throwable e) {
                        errors.add(e);
                    }
                });
                w.setDaemon(true);
                w.start();
                workers.add(w);
            }
            start.countDown();
            Thread.sleep(round % 4);
            im.shutdown();
            for (Thread w : workers) {
                w.join(5000);
                assertFalse(w.isAlive());
            }
            assertTrue(errors.isEmpty(), "submitting during shutdown must not throw: " + errors);
            assertEquals(threads * 600, all.size());
            for (CompletableFuture<byte[]> f : all) {
                assertTrue(f.get(5, TimeUnit.SECONDS) != null, "released unchanged, not dropped and not stuck");
            }
            assertTrue(im.pending().isEmpty(), "nothing stays in the queue after shutdown");
        }
    }

    // ---- defect 4: client gone, timeout clamp ----

    /** A client connection that the test closes by hand. */
    private static final class FakeClient implements InterceptManager.ClientLink {
        final List<Runnable> actions = new CopyOnWriteArrayList<>();
        final AtomicInteger unlinked = new AtomicInteger();

        @Override
        public Runnable onClose(Runnable action) {
            actions.add(action);
            return unlinked::incrementAndGet;
        }

        void close() {
            actions.forEach(Runnable::run);
        }
    }

    @Test
    void aHeldRequestIsDroppedAndLeavesTheQueueWhenItsClientCloses() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        List<Held> resolved = new CopyOnWriteArrayList<>();
        im.setListener(h -> { });
        im.setResolvedListener(resolved::add);
        FakeClient client = new FakeClient();
        AtomicReference<Thread> continuedOn = new AtomicReference<>();
        CompletableFuture<InterceptManager.RequestDecision> req = im.submitRequest("example.com", 80, false, GET, client)
                .thenApply(d -> {
                    continuedOn.set(Thread.currentThread());
                    return d;
                });
        assertEquals(1, im.pending().size());
        assertEquals(1, client.actions.size(), "the manager watches the client while the request is held");
        Held h = im.pending().get(0);

        Thread loop = onUiThread(client::close); // stands in for the Netty event loop
        assertTrue(im.pending().isEmpty(), "the item left the queue");
        assertEquals(List.of(h), resolved, "the UI is told, so the row disappears");
        assertNull(req.get(5, TimeUnit.SECONDS), "dropped: the proxy never sends it to the target");
        assertNotSame(loop, continuedOn.get(), "the continuation does not run on the event loop");
        assertTrue(client.unlinked.get() >= 1, "the close listener is removed again");
    }

    @Test
    void aHeldResponseIsDroppedWhenItsClientClosesAndADecidedOneUnlinks() throws Exception {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setListener(h -> { });
        FakeClient gone = new FakeClient();
        CompletableFuture<byte[]> res = im.submitResponse("example.com", 80, false, GET, RES, true, gone);
        assertEquals(1, im.pending().size());
        gone.close();
        assertNull(res.get(5, TimeUnit.SECONDS));
        assertTrue(im.pending().isEmpty());

        FakeClient stays = new FakeClient();
        CompletableFuture<byte[]> kept = im.submitResponse("example.com", 80, false, GET, RES, true, stays);
        im.pending().get(0).forward(RES);
        assertSame(RES, kept.get(5, TimeUnit.SECONDS));
        assertEquals(1, stays.unlinked.get(), "a decided message no longer listens for the client closing");
        stays.close(); // a late close changes nothing
        assertSame(RES, kept.join());

        // Not held: the client is not watched at all.
        im.setEnabled(false);
        FakeClient unused = new FakeClient();
        assertSame(GET, im.submitRequest("example.com", 80, false, GET, unused).join().wire());
        assertTrue(unused.actions.isEmpty());

        // A client that is already closed when the message arrives: dropped at once, never offered to the UI.
        im.setEnabled(true);
        List<Held> offered = new CopyOnWriteArrayList<>();
        im.setListener(offered::add);
        InterceptManager.ClientLink closed = action -> {
            action.run();
            return null;
        };
        assertNull(im.submitRequest("example.com", 80, false, GET, closed).get(5, TimeUnit.SECONDS));
        assertTrue(offered.isEmpty() && im.pending().isEmpty());
    }

    @Test
    void loadClampsTheTimeoutLikeTheSetter(@TempDir Path tmp) throws Exception {
        Path file = tmp.resolve(InterceptManager.FILE_NAME);
        Files.writeString(file, "{\"holdAllRequests\":true,\"timeoutSeconds\":999999999999,\"rules\":[]}");
        InterceptManager big = new InterceptManager();
        big.load(file);
        assertEquals(86_400, big.timeoutSeconds(), "at most one day, as in setTimeoutSeconds");

        Files.writeString(file, "{\"timeoutSeconds\":-5}");
        InterceptManager negative = new InterceptManager();
        negative.load(file);
        assertEquals(0, negative.timeoutSeconds());

        Files.writeString(file, "{\"timeoutSeconds\":30}");
        InterceptManager ok = new InterceptManager();
        ok.load(file);
        assertEquals(30, ok.timeoutSeconds());

        InterceptManager set = new InterceptManager();
        set.setTimeoutSeconds(999_999_999_999L);
        assertEquals(86_400, set.timeoutSeconds());
    }

    @Test
    void messagesStillBeingEvaluatedWhenInterceptIsSwitchedOffAreNotHeld() throws Exception {
        InterceptManager im = new InterceptManager();
        try {
            im.setHoldAllRequests(false);
            im.setListener(h -> { }); // a held message would wait for the user
            // The first rule is slow on purpose (it runs into the regex step budget), the second one matches.
            im.setRules(List.of(new Rule(true, RuleDirection.REQUEST, "body:re:\"(a+)+$\""),
                    new Rule(true, RuleDirection.REQUEST, "body:secret")));
            im.setEnabled(true);
            byte[] slow = b("POST / HTTP/1.1\r\nHost: h\r\n\r\nsecret" + "a".repeat(40) + "!");
            List<CompletableFuture<byte[]>> all = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                all.add(im.submit("example.com", 80, false, slow));
            }
            im.setEnabled(false);
            im.releaseAll();
            for (CompletableFuture<byte[]> f : all) {
                assertSame(slow, f.get(30, TimeUnit.SECONDS), "sent unchanged");
            }
            assertEquals(0, im.pending().size());
        } finally {
            im.shutdown();
        }
    }
}
