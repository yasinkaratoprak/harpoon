package com.harpoon.core.action;

/**
 * The human-approval gate, below any protocol handler. Every action that passes policy, scope and caps still has to
 * clear this before it runs, so an MCP tool or the AI can never act without the user having said yes (or the user
 * having pre-authorised it). Implementations: a JavaFX modal, and a headless one that denies unless explicitly
 * pre-authorised.
 */
public interface ApprovalGate {

    enum Outcome {
        /** Run this one. */
        APPROVE,
        /** Run this one and stop asking for the same actor+type this session (offered only for ADD_NOTE). */
        APPROVE_FOR_SESSION,
        /** Do not run it. */
        DENY
    }

    /** Asks the user about {@code request}, blocking until they decide. Must not be called on the JavaFX thread. */
    Outcome review(ActionRequest request);
}
