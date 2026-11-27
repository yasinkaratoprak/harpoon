package com.harpoon.core.action;

/**
 * What an {@link ActionRequest} asks for. Each type names the single {@link ActionScope} it needs and whether it is
 * <em>scope-aware</em> (sends or would send traffic to a target host, so the dispatcher must run it past the scope
 * guard first).
 *
 * <p>Only {@link #ADD_NOTE} and {@link #CREATE_REQUESTER_TAB} are wired to real behaviour today. The rest are declared
 * so that policy, approval and audit can be built and tested against the full surface now; until a handler is
 * registered for them the dispatcher reports {@code NOT_WIRED} and executes nothing. Crucially, there is no action
 * type that changes scope, policy or approval settings — those are not actions.
 */
public enum ActionType {
    ADD_NOTE("Add note", ActionScope.NOTES_WRITE, false),
    CREATE_REQUESTER_TAB("Open in Requester", ActionScope.REQUESTER_WRITE, false),
    REPLAY_WITH_MODIFICATIONS("Replay with modifications", ActionScope.TRAFFIC_EXECUTE, true),
    RUN_FUZZER("Run Fuzzer", ActionScope.TRAFFIC_EXECUTE, true),
    START_CRAWL("Start crawl", ActionScope.TRAFFIC_EXECUTE, true),
    START_SCAN("Start scan", ActionScope.TRAFFIC_EXECUTE, true),
    // Cancelling reduces activity and sends nothing, so it needs only the lowest capability, not traffic:execute.
    CANCEL_TASK("Cancel task", ActionScope.HISTORY_READ, false);

    private final String label;
    private final ActionScope requiredScope;
    private final boolean scopeAware;

    ActionType(String label, ActionScope requiredScope, boolean scopeAware) {
        this.label = label;
        this.requiredScope = requiredScope;
        this.scopeAware = scopeAware;
    }

    public String label() {
        return label;
    }

    /** The capability an actor's policy must grant for this action to be allowed. */
    public ActionScope requiredScope() {
        return requiredScope;
    }

    /** Whether this action would send traffic to a target, so the scope guard must clear the target host first. */
    public boolean scopeAware() {
        return scopeAware;
    }
}
