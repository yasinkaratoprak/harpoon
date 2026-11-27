package com.harpoon.core.action;

/**
 * The outcome of {@link ActionDispatcher#submit}. Every denial names which gate stopped the action, so a caller (and
 * the audit trail) can tell a policy refusal from a scope block, a cap, or a human saying no.
 *
 * @param id      the dispatcher's audit id for this action
 * @param type    the action that was attempted
 * @param status  how it ended
 * @param message a short human-readable explanation
 */
public record ActionResult(long id, ActionType type, Status status, String message) {

    public enum Status {
        /** The handler ran and finished. */
        EXECUTED,
        /** The actor's policy does not grant the required scope. */
        DENIED_POLICY,
        /** The target host is out of scope (scope guard blocked it). */
        DENIED_SCOPE,
        /** A rate, count, payload or time cap was exceeded. */
        DENIED_CAP,
        /** The human (or the headless auto-approve list) declined. */
        DENIED_APPROVAL,
        /** Allowed and approved, but no handler is registered for this type yet — nothing was executed. */
        NOT_WIRED,
        /** A handler was registered but threw while running. */
        FAILED
    }

    public boolean executed() {
        return status == Status.EXECUTED;
    }

    public boolean denied() {
        return status == Status.DENIED_POLICY || status == Status.DENIED_SCOPE
                || status == Status.DENIED_CAP || status == Status.DENIED_APPROVAL;
    }

    static ActionResult of(long id, ActionType type, Status status, String message) {
        return new ActionResult(id, type, status, message);
    }
}
