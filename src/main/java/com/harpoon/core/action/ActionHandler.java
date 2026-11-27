package com.harpoon.core.action;

/**
 * Executes one kind of action. A handler is the <em>only</em> thing that actually does work, and it receives just the
 * {@link ActionRequest} — the dispatcher wires it with the concrete collaborators it needs (an {@code Annotations}, a
 * requester-tab opener) when it is registered, so a handler can touch those and nothing else. It never sees the scope,
 * the policies or the approval gate, which is why no action can change them.
 */
@FunctionalInterface
public interface ActionHandler {

    /**
     * Carries out the action. Returns a short, human-readable note for the audit trail and the result (may be empty).
     *
     * @throws Exception when the action fails; the dispatcher records {@code FAILED} and reports it
     */
    String run(ActionRequest request) throws Exception;
}
