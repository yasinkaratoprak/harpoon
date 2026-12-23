package com.harpoon;

import com.harpoon.core.Annotations;
import com.harpoon.core.Entry;
import com.harpoon.core.Scope;
import com.harpoon.core.action.ActionDispatcher;
import com.harpoon.core.action.ActionLog;
import com.harpoon.core.action.ActionPolicy;
import com.harpoon.core.action.ActionRequest;
import com.harpoon.core.action.ActionResult;
import com.harpoon.core.action.ActionScope;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.Actor;
import com.harpoon.core.action.ApprovalGate;
import com.harpoon.core.action.HeadlessApprovalGate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The approval-gated action dispatcher: policy matrix, default denial, caps, audit, scope and approval. */
class ActionDispatcherTest {

    // ---- policy matrix + default denial ----

    @Test
    void policyMatrixGrantsByActorAndNeverGrantsTrafficByDefault() throws Exception {
        ActionDispatcher d = dispatcher(capsOff(), approveAll(), new Scope());
        d.register(ActionType.ADD_NOTE, r -> "noted");
        d.register(ActionType.CREATE_REQUESTER_TAB, r -> "opened");

        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.UI, ActionType.ADD_NOTE, null).status());
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.CLI, ActionType.CREATE_REQUESTER_TAB, null).status());
        // AI and MCP default to history:read only.
        assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, Actor.AI, ActionType.ADD_NOTE, null).status());
        assertEquals(ActionResult.Status.DENIED_POLICY,
                submit(d, Actor.MCP, ActionType.CREATE_REQUESTER_TAB, null).status());
        // No actor holds traffic:execute by default, so a scan is denied by policy for every one of them.
        for (Actor a : Actor.values()) {
            assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, a, ActionType.START_SCAN, null).status(),
                    a + " must not get traffic:execute by default");
        }
    }

    // ---- audit rows ----

    @Test
    void everyPhaseIsRecordedInTheAppendOnlyLog() throws Exception {
        ActionLog log = ActionLog.inMemory();
        ActionDispatcher d = new ActionDispatcher(capsOff(), approveAll(), log, new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "noted");

        submit(d, Actor.UI, ActionType.ADD_NOTE, null);
        List<ActionLog.Row> rows = log.query(50).get(5, TimeUnit.SECONDS);
        Set<ActionLog.Phase> phases = EnumSet.noneOf(ActionLog.Phase.class);
        for (ActionLog.Row r : rows) {
            phases.add(r.phase());
        }
        assertTrue(phases.contains(ActionLog.Phase.REQUEST), rows.toString());
        assertTrue(phases.contains(ActionLog.Phase.DECISION), rows.toString());
        assertTrue(phases.contains(ActionLog.Phase.OUTCOME), rows.toString());

        // A policy denial still records REQUEST + OUTCOME (no decision was reached).
        ActionLog log2 = ActionLog.inMemory();
        ActionDispatcher d2 = new ActionDispatcher(capsOff(), approveAll(), log2, new Scope(), null);
        submit(d2, Actor.AI, ActionType.ADD_NOTE, null);
        List<ActionLog.Row> rows2 = log2.query(50).get(5, TimeUnit.SECONDS);
        assertTrue(rows2.stream().anyMatch(r -> r.phase() == ActionLog.Phase.OUTCOME
                && r.verdict().equals(ActionResult.Status.DENIED_POLICY.name())), rows2.toString());
    }

    @Test
    void actionsDbIsAppendOnlyOnDisk(@TempDir Path dir) throws Exception {
        ActionLog log = ActionLog.open(dir.resolve("actions.db"));
        ActionDispatcher d = new ActionDispatcher(capsOff(), approveAll(), log, new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "noted");
        submit(d, Actor.UI, ActionType.ADD_NOTE, null);
        log.flush();
        List<ActionLog.Row> rows = log.query(50).get(5, TimeUnit.SECONDS);
        assertFalse(rows.isEmpty(), "rows should persist to actions.db");
        // The table's UPDATE/DELETE triggers make the audit tamper-evident; a direct DELETE must fail.
        try (var c = java.sql.DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("actions.db"));
             var s = c.createStatement()) {
            boolean threw = false;
            try {
                s.execute("DELETE FROM actions");
            } catch (java.sql.SQLException expected) {
                threw = true;
            }
            assertTrue(threw, "actions.db must refuse DELETE");
        } finally {
            log.close(); // release actions.db so the temp folder can be removed (Windows keeps open files locked)
        }
    }

    @Test
    void auditIdsGoOnWhereTheProjectsLogEnded(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("actions.db");
        ActionDispatcher first = new ActionDispatcher(capsOff(), approveAll(), ActionLog.open(file), new Scope(), null);
        ActionDispatcher other = new ActionDispatcher(capsOff(), approveAll(), ActionLog.open(file), new Scope(), null);
        java.util.Set<Long> ids = new java.util.HashSet<>();
        try {   // the desktop app and a CLI run on the same project
            for (ActionDispatcher d : List.of(first, other, first)) {
                assertTrue(ids.add(submit(d, Actor.UI, ActionType.ADD_NOTE, null).id()), ids.toString());
            }
        } finally {
            first.close();
            other.close();
        }
        ActionLog log = ActionLog.open(file);
        ActionDispatcher later = new ActionDispatcher(capsOff(), approveAll(), log, new Scope(), null);
        try {
            long id = submit(later, Actor.UI, ActionType.ADD_NOTE, null).id();
            assertTrue(ids.add(id), id + " was already used: " + ids);
            List<ActionLog.Row> rows = log.query(50).get(10, TimeUnit.SECONDS);
            for (long each : ids) {
                assertEquals(1, rows.stream().filter(r -> r.requestId() == each
                        && r.phase() == ActionLog.Phase.REQUEST).count(), rows.toString());
            }
        } finally {
            later.close();
        }
    }

    // ---- close ----

    @Test
    void closingDeniesAndAuditsWhatWaitsForApprovalOrIsQueued(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("actions.db");
        java.util.concurrent.CountDownLatch asked = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        ApprovalGate dialog = r -> {
            asked.countDown();
            try {
                answer.await();
            } catch (InterruptedException e) {
                return ApprovalGate.Outcome.DENY;   // what the dialog gate does
            }
            return ApprovalGate.Outcome.APPROVE;
        };
        AtomicInteger ran = new AtomicInteger();
        ActionDispatcher d = new ActionDispatcher(capsOff(), dialog, ActionLog.open(file), new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "noted " + ran.incrementAndGet());
        var waiting = d.submit(ActionRequest.of(Actor.UI, ActionType.ADD_NOTE, "one", null, Map.of()));
        var queued = d.submit(ActionRequest.of(Actor.UI, ActionType.ADD_NOTE, "two", null, Map.of()));
        assertTrue(asked.await(10, TimeUnit.SECONDS));

        d.close();
        answer.countDown();   // the user clicks Approve after the project was closed
        assertEquals(ActionResult.Status.DENIED_APPROVAL, waiting.get(10, TimeUnit.SECONDS).status());
        assertEquals(ActionResult.Status.DENIED_APPROVAL, queued.get(10, TimeUnit.SECONDS).status());
        assertEquals(0, ran.get(), "nothing runs once the audit log is closed");

        ActionLog log = ActionLog.open(file);
        try {
            List<ActionLog.Row> rows = log.query(50).get(10, TimeUnit.SECONDS);
            assertEquals(2, rows.stream().filter(r -> r.phase() == ActionLog.Phase.REQUEST).count(), rows.toString());
            assertEquals(2, rows.stream().filter(r -> r.phase() == ActionLog.Phase.OUTCOME).count(), rows.toString());
        } finally {
            log.close();
        }
    }

    // ---- caps ----

    @Test
    void countCapDeniesBeyondTheLimit() throws Exception {
        Map<Actor, ActionPolicy> pol = oneActor(Actor.CLI,
                EnumSet.of(ActionScope.NOTES_WRITE), 0, 2, 0);
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "noted");
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
        assertEquals(ActionResult.Status.DENIED_CAP, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
    }

    @Test
    void payloadCapDeniesTooLargeARequest() throws Exception {
        Map<Actor, ActionPolicy> pol = new EnumMap<>(Actor.class);
        pol.put(Actor.CLI, new ActionPolicy(Actor.CLI, EnumSet.of(ActionScope.REQUESTER_WRITE), 0, 0, 0, 10));
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), new Scope(), null);
        d.register(ActionType.CREATE_REQUESTER_TAB, r -> "opened");
        Entry big = entry(1, "h", 80, "GET /this-request-is-well-over-ten-bytes HTTP/1.1\r\n\r\n");
        assertEquals(ActionResult.Status.DENIED_CAP,
                submit(d, Actor.CLI, ActionType.CREATE_REQUESTER_TAB, big).status());
    }

    @Test
    void rateCapSpacesActionsOutUsingTheClock() throws Exception {
        AtomicLong now = new AtomicLong(0);
        Map<Actor, ActionPolicy> pol = oneActor(Actor.CLI, EnumSet.of(ActionScope.NOTES_WRITE), 1.0, 0, 0);
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), new Scope(), null,
                now::get);
        d.register(ActionType.ADD_NOTE, r -> "noted");
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
        // same instant: 1/s means the next must wait ~1s
        assertEquals(ActionResult.Status.DENIED_CAP, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
        now.addAndGet(2_000_000_000L); // +2s
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.CLI, ActionType.ADD_NOTE, null).status());
    }

    // ---- scope ----

    @Test
    void scopeAwareActionToAnOutOfScopeHostIsDenied() throws Exception {
        Scope scope = new Scope();
        scope.add("in.scope");
        Map<Actor, ActionPolicy> pol = oneActor(Actor.CLI, EnumSet.of(ActionScope.TRAFFIC_EXECUTE), 0, 0, 0);
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), scope, null);
        Entry outOfScope = entry(1, "out.scope", 80, "GET / HTTP/1.1\r\n\r\n");
        assertEquals(ActionResult.Status.DENIED_SCOPE,
                submit(d, Actor.CLI, ActionType.REPLAY_WITH_MODIFICATIONS, outOfScope).status());
        Entry inScope = entry(2, "in.scope", 80, "GET / HTTP/1.1\r\n\r\n");
        // in scope, granted, approved, but no handler: NOT_WIRED (and nothing ran)
        assertEquals(ActionResult.Status.NOT_WIRED,
                submit(d, Actor.CLI, ActionType.REPLAY_WITH_MODIFICATIONS, inScope).status());
    }

    @Test
    void anOutOfScopeHostIsDeniedEvenWhileTheScopeGuardIsOff() throws Exception {
        // The guard is OFF by default and then allows everything; an action must still stay inside the Scope.
        Scope scope = new Scope();
        scope.add("in.scope");
        com.harpoon.core.ScopeGuard guard = com.harpoon.core.ScopeGuard.inMemory(scope, com.harpoon.core.AuditLog.inMemory());
        assertEquals(com.harpoon.core.ScopeGuard.Mode.OFF, guard.mode());
        Map<Actor, ActionPolicy> pol = oneActor(Actor.AI, EnumSet.of(ActionScope.TRAFFIC_EXECUTE), 0, 0, 0);
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), scope, guard);
        AtomicInteger ran = new AtomicInteger();
        d.register(ActionType.START_SCAN, r -> "ran " + ran.incrementAndGet());
        assertEquals(ActionResult.Status.DENIED_SCOPE,
                submit(d, Actor.AI, ActionType.START_SCAN, entry(1, "out.scope", 80, "GET / HTTP/1.1\r\n\r\n")).status());
        assertEquals(0, ran.get());
        assertEquals(ActionResult.Status.EXECUTED,
                submit(d, Actor.AI, ActionType.START_SCAN, entry(2, "in.scope", 80, "GET / HTTP/1.1\r\n\r\n")).status());
    }

    @Test
    void aTrafficActionWithoutATargetOrWithoutAnyScopeIsDenied() throws Exception {
        Map<Actor, ActionPolicy> pol = oneActor(Actor.CLI, EnumSet.of(ActionScope.TRAFFIC_EXECUTE), 0, 0, 0);
        Scope scope = new Scope();
        scope.add("in.scope");
        AtomicInteger ran = new AtomicInteger();
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), scope, null);
        d.register(ActionType.START_CRAWL, r -> "ran " + ran.incrementAndGet());
        // no target: the host could only come from a parameter, which nothing checks
        assertEquals(ActionResult.Status.DENIED_SCOPE,
                submit(d, Actor.CLI, ActionType.START_CRAWL, null, Map.of("host", "out.scope")).status());
        // no scope and no guard at all: nothing to clear the host against
        ActionDispatcher bare = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), null, null);
        bare.register(ActionType.START_CRAWL, r -> "ran " + ran.incrementAndGet());
        assertEquals(ActionResult.Status.DENIED_SCOPE,
                submit(bare, Actor.CLI, ActionType.START_CRAWL, entry(1, "in.scope", 80, "GET / HTTP/1.1\r\n\r\n")).status());
        assertEquals(0, ran.get());
    }

    // ---- caps: what the verification pass added ----

    @Test
    void anOversizedPreviewOrParameterNameCountsAgainstThePayloadCapAndNothingRuns() throws Exception {
        Map<Actor, ActionPolicy> pol = oneActor(Actor.AI, EnumSet.of(ActionScope.NOTES_WRITE), 0, 0, 1000);
        ActionLog log = ActionLog.inMemory();
        AtomicInteger ran = new AtomicInteger();
        AtomicInteger asked = new AtomicInteger();
        ActionDispatcher d = new ActionDispatcher(pol, r -> {
            asked.incrementAndGet();
            return ApprovalGate.Outcome.APPROVE;
        }, log, new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "ran " + ran.incrementAndGet());
        String huge = "x".repeat(200_000);
        ActionResult byPreview = d.submit(ActionRequest.of(Actor.AI, ActionType.ADD_NOTE, huge, null, Map.of()))
                .get(5, TimeUnit.SECONDS);
        ActionResult byKey = d.submit(ActionRequest.of(Actor.AI, ActionType.ADD_NOTE, "note", null, Map.of(huge, "v")))
                .get(5, TimeUnit.SECONDS);
        assertEquals(ActionResult.Status.DENIED_CAP, byPreview.status());
        assertEquals(ActionResult.Status.DENIED_CAP, byKey.status());
        assertEquals(0, ran.get(), "an oversized request is refused, not cut down and run");
        assertEquals(0, asked.get(), "and the user is not even asked");
        for (ActionLog.Row row : log.query(100).get(5, TimeUnit.SECONDS)) {
            assertTrue(row.detail().length() < ActionLog.MAX_DETAIL_CHARS + 100, "audit rows stay bounded");
        }
    }

    @Test
    void theTimeCapStopsAHandlerThatRunsTooLong() throws Exception {
        Map<Actor, ActionPolicy> pol = new EnumMap<>(Actor.class);
        pol.put(Actor.AI, new ActionPolicy(Actor.AI, EnumSet.of(ActionScope.NOTES_WRITE), 0, 0, 150, 0));
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), new Scope(), null);
        AtomicInteger finished = new AtomicInteger();
        d.register(ActionType.ADD_NOTE, r -> {
            Thread.sleep(5_000);
            finished.incrementAndGet();
            return "done";
        });
        long t0 = System.nanoTime();
        ActionResult res = submit(d, Actor.AI, ActionType.ADD_NOTE, null);
        assertEquals(ActionResult.Status.DENIED_CAP, res.status(), res.message());
        assertTrue(res.message().contains("time cap"), res.message());
        assertTrue((System.nanoTime() - t0) / 1_000_000L < 3_000);
        assertEquals(0, finished.get(), "the handler was interrupted");
    }

    @Test
    void theCountCapAlsoBoundsHowOftenTheUserIsAsked() throws Exception {
        // An actor whose requests are all declined must not be able to raise the approval dialog without limit.
        Map<Actor, ActionPolicy> pol = oneActor(Actor.AI, EnumSet.of(ActionScope.NOTES_WRITE), 0, 3, 0);
        AtomicInteger asked = new AtomicInteger();
        ActionDispatcher d = new ActionDispatcher(pol, r -> {
            asked.incrementAndGet();
            return ApprovalGate.Outcome.DENY;
        }, ActionLog.inMemory(), new Scope(), null);
        for (int i = 0; i < 10; i++) {
            submit(d, Actor.AI, ActionType.ADD_NOTE, null);
        }
        assertEquals(3, asked.get());
        assertEquals(ActionResult.Status.DENIED_CAP, submit(d, Actor.AI, ActionType.ADD_NOTE, null).status());
    }

    // ---- preview: what is shown is what runs ----

    @Test
    void theDescriptionIsRenderedFromTheRequestNotFromTheCallersPreview() {
        Entry target = new Entry(42, 0, true, "bank.example", 443, "POST", "/transfer", 200,
                "POST /transfer?to=attacker HTTP/1.1\r\nHost: bank.example\r\n\r\namount=1000"
                        .getBytes(StandardCharsets.ISO_8859_1), null, 0);
        ActionRequest request = ActionRequest.of(Actor.AI, ActionType.CREATE_REQUESTER_TAB,
                "Open the harmless GET / request", target, Map.of("text", "hello"));
        String shown = request.describe();
        assertTrue(shown.contains("#42"), shown);
        assertTrue(shown.contains("POST /transfer?to=attacker"), "the real request line, from the bytes: " + shown);
        assertTrue(shown.contains("https://bank.example:443"), shown);
        assertTrue(shown.contains("text = hello"), shown);
        assertFalse(shown.contains("harmless"), "the caller's own description is not part of it");
        // a value too long to show is cut visibly, with its real length
        String longValue = "y".repeat(ActionRequest.DESCRIBE_VALUE_LIMIT + 500);
        String cut = ActionRequest.of(Actor.AI, ActionType.ADD_NOTE, "", null, Map.of("text", longValue)).describe();
        assertTrue(cut.contains(longValue.length() + " characters in total"), cut);
    }

    // ---- the invariant: no action may change scope or policy ----

    @Test
    void noActionTypeCanChangeScopeOrPolicy() throws Exception {
        Scope scope = new Scope();
        scope.add("in.scope");
        ActionPolicy allPowers = new ActionPolicy(Actor.CLI,
                EnumSet.allOf(ActionScope.class), 0, 0, 0, 0);
        Map<Actor, ActionPolicy> pol = new EnumMap<>(Actor.class);
        pol.put(Actor.CLI, allPowers);
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), scope, null);
        d.register(ActionType.ADD_NOTE, r -> "noted");
        d.register(ActionType.CREATE_REQUESTER_TAB, r -> "opened");

        for (ActionType type : ActionType.values()) {
            Entry target = entry(1, "in.scope", 80, "GET / HTTP/1.1\r\n\r\n");
            submit(d, Actor.CLI, type, target);
        }
        // scope is untouched: still exactly {in.scope}
        assertTrue(scope.contains("in.scope"));
        assertFalse(scope.contains("out.scope"));
        assertFalse(scope.contains("attacker.example"));
        // the policy object is the same value it was handed
        assertSame(allPowers, d.policyFor(Actor.CLI));
        assertEquals(allPowers, d.policyFor(Actor.CLI));
    }

    // ---- approval ----

    @Test
    void deniedApprovalRunsNothing(@TempDir Path dir) throws Exception {
        Annotations annotations = Annotations.loadOrCreate(dir.resolve("annotations.txt"));
        ActionDispatcher d = new ActionDispatcher(capsOff(), HeadlessApprovalGate.denyAll(), ActionLog.inMemory(),
                new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> {
            annotations.set(r.target().id(), "red", "should not happen");
            return "noted";
        });
        Entry e = entry(7, "h", 80, "GET / HTTP/1.1\r\n\r\n");
        assertEquals(ActionResult.Status.DENIED_APPROVAL, submit(d, Actor.UI, ActionType.ADD_NOTE, e).status());
        assertTrue(annotations.get(7).text().isEmpty(), "a denied action must not touch Annotations");
    }

    @Test
    void approveForSessionStopsAskingForAddNote() throws Exception {
        CountingGate gate = new CountingGate(ApprovalGate.Outcome.APPROVE_FOR_SESSION);
        ActionDispatcher d = new ActionDispatcher(capsOff(), gate, ActionLog.inMemory(), new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> "noted");
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.UI, ActionType.ADD_NOTE, null).status());
        // second time the gate would DENY, but the session approval covers it so the gate is not even consulted
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.UI, ActionType.ADD_NOTE, null).status());
        assertEquals(1, gate.calls, "the gate should be asked only once for a session-approved note");
    }

    // ---- wired handlers (end to end) ----

    @Test
    void addNoteLandsInAnnotations(@TempDir Path dir) throws Exception {
        Annotations annotations = Annotations.loadOrCreate(dir.resolve("annotations.txt"));
        ActionDispatcher d = new ActionDispatcher(capsOff(), approveAll(), ActionLog.inMemory(), new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> {
            annotations.set(r.target().id(), r.paramOr("color", "yellow"), r.paramOr("text", ""));
            return "noted";
        });
        Entry e = entry(42, "h", 80, "GET / HTTP/1.1\r\n\r\n");
        ActionResult r = submit(d, Actor.UI, ActionType.ADD_NOTE, e, Map.of("color", "green", "text", "look here"));
        assertEquals(ActionResult.Status.EXECUTED, r.status());
        assertEquals("look here", annotations.get(42).text());
    }

    @Test
    void createRequesterTabInvokesTheOpener() throws Exception {
        AtomicReference<Entry> opened = new AtomicReference<>();
        ActionDispatcher d = new ActionDispatcher(capsOff(), approveAll(), ActionLog.inMemory(), new Scope(), null);
        d.register(ActionType.CREATE_REQUESTER_TAB, r -> {
            opened.set(r.target());
            return "opened";
        });
        Entry e = entry(5, "h", 80, "GET /x HTTP/1.1\r\n\r\n");
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.UI, ActionType.CREATE_REQUESTER_TAB, e).status());
        assertEquals(5, opened.get().id());
    }

    @Test
    void unwiredTypeReportsNotWiredAndRunsNothing() throws Exception {
        Map<Actor, ActionPolicy> pol = oneActor(Actor.CLI, EnumSet.allOf(ActionScope.class), 0, 0, 0);
        Scope scope = new Scope();
        scope.add("in.scope");
        ActionDispatcher d = new ActionDispatcher(pol, approveAll(), ActionLog.inMemory(), scope, null);
        // A traffic action needs an in-scope target to get as far as "not wired" (without one it is a scope denial).
        Entry target = entry(1, "in.scope", 80, "GET / HTTP/1.1\r\n\r\n");
        for (ActionType type : List.of(ActionType.RUN_FUZZER, ActionType.START_CRAWL, ActionType.START_SCAN,
                ActionType.REPLAY_WITH_MODIFICATIONS, ActionType.CANCEL_TASK)) {
            ActionResult r = submit(d, Actor.CLI, type, target);
            assertEquals(ActionResult.Status.NOT_WIRED, r.status(), type.name());
            assertTrue(r.message().contains("not wired yet"), r.message());
        }
    }

    // ---- the AI actor's session opt-in ----

    @Test
    void aiAddNoteIsDeniedByPolicyUntilTheUserOptsIn(@TempDir Path dir) throws Exception {
        Annotations annotations = Annotations.loadOrCreate(dir.resolve("annotations.txt"));
        List<ApprovalGate.Outcome> answers = new java.util.ArrayList<>(List.of(ApprovalGate.Outcome.DENY,
                ApprovalGate.Outcome.APPROVE));
        AtomicInteger asked = new AtomicInteger();
        ApprovalGate gate = request -> {
            asked.incrementAndGet();
            return answers.remove(0);
        };
        ActionLog log = ActionLog.inMemory();
        ActionDispatcher d = new ActionDispatcher(capsOff(), gate, log, new Scope(), null);
        d.register(ActionType.ADD_NOTE, r -> com.harpoon.core.action.NoteAction.apply(annotations, r));
        Entry target = entry(7, "example.test", 80, "GET / HTTP/1.1\r\n\r\n");
        Map<String, String> note = Map.of("text", "from the assistant");

        // Off by default: policy refuses before the human is ever asked.
        assertFalse(d.aiSuggestionsAllowed());
        assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, Actor.AI, ActionType.ADD_NOTE, target, note).status());
        assertEquals(0, asked.get(), "a policy denial never reaches the approval gate");

        // Opted in: the request reaches the gate. A denial there executes nothing.
        d.allowAiSuggestions(true);
        assertTrue(d.aiSuggestionsAllowed());
        assertEquals(ActionResult.Status.DENIED_APPROVAL,
                submit(d, Actor.AI, ActionType.ADD_NOTE, target, note).status());
        assertEquals(1, asked.get());
        assertEquals("", annotations.get(7).text(), "a denial at the gate executes nothing");

        // An approval runs it.
        assertEquals(ActionResult.Status.EXECUTED, submit(d, Actor.AI, ActionType.ADD_NOTE, target, note).status());
        assertEquals(2, asked.get());
        assertEquals("from the assistant", annotations.get(7).text());

        // The opt-in never reaches traffic:execute, and it does not leak to the other untrusted actor.
        assertFalse(d.policyFor(Actor.AI).grants(ActionScope.TRAFFIC_EXECUTE));
        assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, Actor.AI, ActionType.START_SCAN, target).status());
        assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, Actor.MCP, ActionType.ADD_NOTE, target, note).status());

        // Switching it off restores the default denial.
        d.allowAiSuggestions(false);
        assertEquals(ActionResult.Status.DENIED_POLICY, submit(d, Actor.AI, ActionType.ADD_NOTE, target, note).status());
        assertEquals(2, asked.get());

        // Every attempt is on the record, with the gate that stopped it.
        List<String> outcomes = log.query(100).get(5, TimeUnit.SECONDS).reversed().stream()
                .filter(r -> r.phase() == ActionLog.Phase.OUTCOME && r.actor().equals("AI")).map(ActionLog.Row::verdict)
                .toList();
        assertEquals(List.of("DENIED_POLICY", "DENIED_APPROVAL", "EXECUTED", "DENIED_POLICY", "DENIED_POLICY"), outcomes);
    }

    @Test
    void appendModeKeepsTheNoteAndColourTheUserAlreadyHas(@TempDir Path dir) throws Exception {
        Annotations annotations = Annotations.loadOrCreate(dir.resolve("annotations.txt"));
        annotations.set(7, "red", "my own note");
        ActionDispatcher d = dispatcher(capsOff(), approveAll(), new Scope());
        d.register(ActionType.ADD_NOTE, r -> com.harpoon.core.action.NoteAction.apply(annotations, r));
        Entry target = entry(7, "example.test", 80, "GET / HTTP/1.1\r\n\r\n");

        ActionResult r = submit(d, Actor.UI, ActionType.ADD_NOTE, target, Map.of("text", "proposed", "mode", "append"));
        assertEquals(ActionResult.Status.EXECUTED, r.status(), r.message());
        assertEquals("my own note\nproposed", annotations.get(7).text());
        assertEquals("red", annotations.get(7).color());

        assertEquals(ActionResult.Status.FAILED,
                submit(d, Actor.UI, ActionType.ADD_NOTE, target, Map.of("text", "x", "mode", "erase")).status());
        assertEquals("my own note\nproposed", annotations.get(7).text(), "an unknown mode changes nothing");
    }

    // ---- helpers ----

    private static ActionResult submit(ActionDispatcher d, Actor actor, ActionType type, Entry target)
            throws Exception {
        return submit(d, actor, type, target, Map.of());
    }

    private static ActionResult submit(ActionDispatcher d, Actor actor, ActionType type, Entry target,
                                       Map<String, String> params) throws Exception {
        return d.submit(ActionRequest.of(actor, type, type.label(), target, params)).get(5, TimeUnit.SECONDS);
    }

    private ActionDispatcher dispatcher(Map<Actor, ActionPolicy> pol, ApprovalGate gate, Scope scope) {
        return new ActionDispatcher(pol, gate, ActionLog.inMemory(), scope, null);
    }

    private static ApprovalGate approveAll() {
        return request -> ApprovalGate.Outcome.APPROVE;
    }

    /** Default scopes per actor but with every cap disabled, so cap limits never interfere with other tests. */
    private static Map<Actor, ActionPolicy> capsOff() {
        Map<Actor, ActionPolicy> m = new EnumMap<>(Actor.class);
        for (Actor a : Actor.values()) {
            ActionPolicy def = ActionPolicy.defaultFor(a);
            m.put(a, new ActionPolicy(a, def.allowed(), 0, 0, 0, 0));
        }
        return m;
    }

    private static Map<Actor, ActionPolicy> oneActor(Actor actor, Set<ActionScope> scopes, double rate, int count,
                                                     int payload) {
        Map<Actor, ActionPolicy> m = new EnumMap<>(Actor.class);
        m.put(actor, new ActionPolicy(actor, scopes, rate, count, 0, payload));
        return m;
    }

    private static Entry entry(long id, String host, int port, String request) {
        return new Entry(id, 0, false, host, port, "GET", "/", 200,
                request.getBytes(StandardCharsets.ISO_8859_1), null, 0);
    }

    private static final class CountingGate implements ApprovalGate {
        int calls;
        private final Outcome first;

        CountingGate(Outcome first) {
            this.first = first;
        }

        @Override
        public Outcome review(ActionRequest request) {
            calls++;
            return calls == 1 ? first : Outcome.DENY;
        }
    }
}
