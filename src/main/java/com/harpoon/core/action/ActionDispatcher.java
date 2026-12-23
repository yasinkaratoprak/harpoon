package com.harpoon.core.action;

import com.harpoon.core.Scope;
import com.harpoon.core.ScopeGuard;

import java.util.EnumMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * The one place an action becomes a decision. Whatever the caller — the UI, the CLI, a future MCP tool, the AI —
 * {@link #submit} runs the request through the same gates, in order, and records every step in {@link ActionLog}:
 *
 * <ol>
 *   <li><b>Policy.</b> The actor's {@link ActionPolicy} must grant the action's {@link ActionScope}. By default no
 *       actor holds {@code traffic:execute}, so anything that would send traffic is denied until it is turned on.</li>
 *   <li><b>Scope.</b> A scope-aware action is cleared against the {@link ScopeGuard} (or the {@link Scope}) for its
 *       target host, so a model cannot aim traffic at something out of scope.</li>
 *   <li><b>Caps.</b> Rate, count and payload size from the policy, checked before the human is asked (so they also
 *       bound how often an actor can raise the approval dialog); the time cap stops a handler that runs too long.</li>
 *   <li><b>Approval.</b> The {@link ApprovalGate} — a human, below the protocol — must say yes (or have pre-approved
 *       ADD_NOTE for the session).</li>
 * </ol>
 *
 * <p>Only then does a registered {@link ActionHandler} run; a type with no handler reports {@code NOT_WIRED} and does
 * nothing. The dispatcher exposes no way for an action to change the scope, the policies or the gate — those are not
 * action types and handlers never receive them — so approval and scope cannot be bypassed from inside an action.
 * The one switch that widens a policy, {@link #allowAiSuggestions}, is application API for a settings control the user
 * operates; it can only add {@code notes:write} and {@code requester:write} to the AI actor, never
 * {@code traffic:execute}.
 *
 * <p>Submissions are serialised on one worker thread (so caps and the session-approval set need no locking), and the
 * blocking {@link ApprovalGate#review} runs there, never on the caller's thread.
 */
public final class ActionDispatcher {

    private static final String CLOSED = "the project was closed before the action was approved";

    private final Map<Actor, ActionPolicy> policies = new EnumMap<>(Actor.class);
    private final ApprovalGate gate;
    private final ActionLog log;
    private final Scope scope;
    private final ScopeGuard scopeGuard;
    private final LongSupplier nanoClock;
    /** The AI actor's policy as built; {@link #allowAiSuggestions} adds to it and switching it off restores this. */
    private final ActionPolicy aiBasePolicy;
    private boolean aiSuggestionsAllowed;

    private final Map<ActionType, ActionHandler> handlers = new ConcurrentHashMap<>();
    private final Set<String> sessionApprovals = ConcurrentHashMap.newKeySet();
    private final Map<Actor, Integer> counts = new EnumMap<>(Actor.class);
    private final Map<Actor, Long> lastAllowedNanos = new EnumMap<>(Actor.class);
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-action-dispatcher");
        t.setDaemon(true);
        return t;
    });
    /** Handlers of actors with a time cap run here, so the dispatcher's thread can give up on them. */
    private final ExecutorService handlerPool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "harpoon-action-handler");
        t.setDaemon(true);
        return t;
    });
    /** The last id handed out; only the log numbers actions, unless it cannot be written. */
    private long lastId;
    /** How long {@link #close} lets an action that already runs finish before it is interrupted. */
    private static final long CLOSE_GRACE_MS = 2_000;
    private volatile boolean closing;
    private final Object gateLock = new Object();
    /** The worker while it waits in the approval gate, else null; guarded by {@link #gateLock}. */
    private Thread atGate;

    public ActionDispatcher(Map<Actor, ActionPolicy> policies, ApprovalGate gate, ActionLog log, Scope scope,
                            ScopeGuard scopeGuard) {
        this(policies, gate, log, scope, scopeGuard, System::nanoTime);
    }

    public ActionDispatcher(Map<Actor, ActionPolicy> policies, ApprovalGate gate, ActionLog log, Scope scope,
                            ScopeGuard scopeGuard, LongSupplier nanoClock) {
        if (policies != null) {
            this.policies.putAll(policies);
        }
        this.gate = gate == null ? HeadlessApprovalGate.denyAll() : gate;
        this.log = log == null ? ActionLog.inMemory() : log;
        this.scope = scope;
        this.scopeGuard = scopeGuard;
        this.nanoClock = nanoClock == null ? System::nanoTime : nanoClock;
        this.aiBasePolicy = this.policies.getOrDefault(Actor.AI, ActionPolicy.defaultFor(Actor.AI));
    }

    /** Every actor on its least-privilege default policy. */
    public static ActionDispatcher withDefaultPolicies(ApprovalGate gate, ActionLog log, Scope scope,
                                                       ScopeGuard scopeGuard) {
        Map<Actor, ActionPolicy> defaults = new EnumMap<>(Actor.class);
        for (Actor a : Actor.values()) {
            defaults.put(a, ActionPolicy.defaultFor(a));
        }
        return new ActionDispatcher(defaults, gate, log, scope, scopeGuard);
    }

    /** Wires a handler for one action type. Only the two wired types do anything; the rest stay {@code NOT_WIRED}. */
    public ActionDispatcher register(ActionType type, ActionHandler handler) {
        if (type != null && handler != null) {
            handlers.put(type, handler);
        }
        return this;
    }

    public ActionPolicy policyFor(Actor actor) {
        synchronized (policies) {
            return policies.getOrDefault(actor, ActionPolicy.defaultFor(actor));
        }
    }

    /**
     * The user's explicit, off-by-default opt-in "Allow the assistant to propose notes and Requester tabs". While it is
     * on, the AI actor also holds {@code notes:write} and {@code requester:write}; switching it off puts the AI actor
     * back on the policy it was built with. It lasts as long as this dispatcher (one session) and is never persisted.
     * Nothing else changes: caps, scope and the approval gate still apply to every AI request, and
     * {@code traffic:execute} cannot be granted this way.
     */
    public void allowAiSuggestions(boolean allowed) {
        synchronized (policies) {
            aiSuggestionsAllowed = allowed;
            policies.put(Actor.AI, allowed
                    ? aiBasePolicy.granting(ActionScope.NOTES_WRITE).granting(ActionScope.REQUESTER_WRITE)
                    : aiBasePolicy);
        }
    }

    public boolean aiSuggestionsAllowed() {
        synchronized (policies) {
            return aiSuggestionsAllowed;
        }
    }

    /** Submits an action. The returned future completes with the outcome once every gate and the handler have run. */
    public CompletableFuture<ActionResult> submit(ActionRequest request) {
        if (request == null) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("request is null"));
        }
        return CompletableFuture.supplyAsync(() -> process(request), worker);
    }

    public ActionLog log() {
        return log;
    }

    /**
     * Stops taking work and closes the audit log. What is still queued or waiting for approval is denied, not run; an
     * action that already runs may finish for a moment. All of it is audited before the log closes.
     */
    public void close() {
        synchronized (gateLock) {
            closing = true;
            if (atGate != null) {
                atGate.interrupt();   // nobody is left to answer the dialog
            }
        }
        worker.shutdown();
        try {
            if (!worker.awaitTermination(CLOSE_GRACE_MS, TimeUnit.MILLISECONDS)) {
                handlerPool.shutdownNow();
                worker.shutdownNow();
                worker.awaitTermination(CLOSE_GRACE_MS, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException e) {
            worker.shutdownNow();
            Thread.currentThread().interrupt();
        }
        handlerPool.shutdownNow();
        log.close();
    }

    // ---- the pipeline (worker thread only) ----

    private ActionResult process(ActionRequest request) {
        Actor actor = request.actor();
        ActionType type = request.type();
        ActionPolicy policy = policyFor(actor);
        // The audit row holds what the request really carries (rendered from its fields) and, separately, what the
        // caller said about it. Parameter values stay out of the log: a note's text can hold anything.
        long logged = log.appendRequest(actor, type, "SUBMITTED", auditDetail(request));
        long id = logged > 0 ? logged : lastId + 1;
        lastId = id;

        if (closing) {
            return deny(id, actor, type, ActionResult.Status.DENIED_APPROVAL, CLOSED);
        }
        if (!policy.grants(type)) {
            return deny(id, actor, type, ActionResult.Status.DENIED_POLICY,
                    actor + " lacks " + type.requiredScope().id());
        }
        if (type.scopeAware()) {
            String host = request.targetHost();
            if (host == null || host.isBlank()) {
                // Nothing to clear against the scope: an action that sends traffic never runs "to wherever".
                return deny(id, actor, type, ActionResult.Status.DENIED_SCOPE,
                        type.label() + " needs a target host to check against the scope");
            }
            if (!hostAllowed(type, host, request.targetPort())) {
                return deny(id, actor, type, ActionResult.Status.DENIED_SCOPE, "target " + host + " is out of scope");
            }
        }
        String capDenial = capCheck(policy, actor, request);
        if (capDenial != null) {
            return deny(id, actor, type, ActionResult.Status.DENIED_CAP, capDenial);
        }

        // Stamped before the human is asked: the rate and count caps bound how often an actor can put a dialog in
        // front of the user, not only how often the user says yes.
        recordAllowed(actor);
        ApprovalGate.Outcome outcome = approve(request);
        log.append(id, actor, type, ActionLog.Phase.DECISION, outcome.name(), "");
        if (outcome == ApprovalGate.Outcome.DENY) {
            // the decision row already recorded the denial; record the terminal outcome too
            log.append(id, actor, type, ActionLog.Phase.OUTCOME, ActionResult.Status.DENIED_APPROVAL.name(), "");
            return ActionResult.of(id, type, ActionResult.Status.DENIED_APPROVAL, closing ? CLOSED : "the user declined");
        }
        if (outcome == ApprovalGate.Outcome.APPROVE_FOR_SESSION && type == ActionType.ADD_NOTE) {
            sessionApprovals.add(key(actor, type));
        }

        ActionHandler handler = handlers.get(type);
        if (handler == null) {
            log.append(id, actor, type, ActionLog.Phase.OUTCOME, ActionResult.Status.NOT_WIRED.name(), "");
            return ActionResult.of(id, type, ActionResult.Status.NOT_WIRED,
                    type.label() + " is not wired yet; nothing was executed");
        }
        try {
            String note = runWithDeadline(handler, request, policy.maxDurationMillis());
            log.append(id, actor, type, ActionLog.Phase.OUTCOME, ActionResult.Status.EXECUTED.name(),
                    note == null ? "" : note);
            return ActionResult.of(id, type, ActionResult.Status.EXECUTED, note == null ? "" : note);
        } catch (java.util.concurrent.TimeoutException e) {
            String msg = "stopped after the " + policy.maxDurationMillis() + " ms time cap for " + actor;
            log.append(id, actor, type, ActionLog.Phase.OUTCOME, ActionResult.Status.DENIED_CAP.name(), msg);
            return ActionResult.of(id, type, ActionResult.Status.DENIED_CAP, msg);
        } catch (Exception e) {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            log.append(id, actor, type, ActionLog.Phase.OUTCOME, ActionResult.Status.FAILED.name(), msg);
            return ActionResult.of(id, type, ActionResult.Status.FAILED, msg);
        }
    }

    private ActionResult deny(long id, Actor actor, ActionType type, ActionResult.Status status, String message) {
        log.append(id, actor, type, ActionLog.Phase.OUTCOME, status.name(), message);
        return ActionResult.of(id, type, status, message);
    }

    /**
     * The host must be in the Scope <em>and</em> pass the scope guard. The guard alone is not enough: it is OFF by
     * default and then allows everything, and an action is not a person typing a URL into Requester. With neither a
     * scope nor a guard there is nothing to clear the host against, so the answer is no.
     */
    private boolean hostAllowed(ActionType type, String host, int port) {
        if (scope == null && scopeGuard == null) {
            return false;
        }
        if (scope != null && !scope.contains(host)) {
            return false;
        }
        return scopeGuard == null || scopeGuard.peek(sourceFor(type), host, port).allowed();
    }

    private static String auditDetail(ActionRequest request) {
        StringBuilder sb = new StringBuilder();
        if (request.target() != null) {
            sb.append("target ");
            if (request.target().id() > 0) {
                sb.append('#').append(request.target().id()).append(' ');
            }
            sb.append(request.target().host());
            if (request.target().port() > 0) {
                sb.append(':').append(request.target().port());
            }
            sb.append("; ");
        }
        if (!request.params().isEmpty()) {
            sb.append("params");
            for (Map.Entry<String, String> e : new java.util.TreeMap<>(request.params()).entrySet()) {
                sb.append(' ').append(e.getKey()).append('(')
                        .append(e.getValue() == null ? 0 : e.getValue().length()).append(')');
            }
            sb.append("; ");
        }
        sb.append(request.payloadSize()).append(" bytes");
        if (!request.preview().isBlank()) {
            sb.append("; described as: ").append(request.preview());
        }
        return sb.toString();
    }

    /** Runs the handler; with a time cap it runs on its own thread and is interrupted when the cap passes. */
    private String runWithDeadline(ActionHandler handler, ActionRequest request, long maxMillis) throws Exception {
        if (maxMillis <= 0) {
            return handler.run(request);
        }
        java.util.concurrent.Future<String> running = handlerPool.submit(() -> handler.run(request));
        try {
            return running.get(maxMillis, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            running.cancel(true);
            throw e;
        } catch (java.util.concurrent.ExecutionException e) {
            if (e.getCause() instanceof Exception cause) {
                throw cause;
            }
            throw e;
        }
    }

    private String capCheck(ActionPolicy policy, Actor actor, ActionRequest request) {
        if (policy.maxPayloadBytes() > 0 && request.payloadSize() > policy.maxPayloadBytes()) {
            return "payload " + request.payloadSize() + " bytes exceeds the " + policy.maxPayloadBytes() + " cap";
        }
        if (policy.maxCount() > 0 && counts.getOrDefault(actor, 0) >= policy.maxCount()) {
            return "action count cap of " + policy.maxCount() + " reached for " + actor;
        }
        if (policy.maxPerSecond() > 0) {
            Long last = lastAllowedNanos.get(actor);
            long interval = (long) (1_000_000_000L / policy.maxPerSecond());
            if (last != null && nanoClock.getAsLong() - last < interval) {
                return "rate cap of " + policy.maxPerSecond() + "/s exceeded for " + actor;
            }
        }
        return null;
    }

    private void recordAllowed(Actor actor) {
        counts.merge(actor, 1, Integer::sum);
        lastAllowedNanos.put(actor, nanoClock.getAsLong());
    }

    private ApprovalGate.Outcome approve(ActionRequest request) {
        if (sessionApprovals.contains(key(request.actor(), request.type()))) {
            return ApprovalGate.Outcome.APPROVE;
        }
        synchronized (gateLock) {
            if (closing) {
                return ApprovalGate.Outcome.DENY;
            }
            atGate = Thread.currentThread();
        }
        ApprovalGate.Outcome outcome;
        try {
            outcome = gate.review(request);
        } finally {
            synchronized (gateLock) {
                atGate = null;
                if (closing) {
                    Thread.interrupted();   // close() woke the gate; the audit rows below must still be written
                }
            }
        }
        return closing ? ApprovalGate.Outcome.DENY : outcome;
    }

    private static String key(Actor actor, ActionType type) {
        return actor.name() + "|" + type.name();
    }

    private static ScopeGuard.Source sourceFor(ActionType type) {
        return switch (type) {
            case RUN_FUZZER -> ScopeGuard.Source.FUZZER;
            case START_CRAWL -> ScopeGuard.Source.CRAWLER;
            case START_SCAN -> ScopeGuard.Source.SCANNER;
            case REPLAY_WITH_MODIFICATIONS -> ScopeGuard.Source.REQUESTER;
            default -> ScopeGuard.Source.OTHER;
        };
    }
}
