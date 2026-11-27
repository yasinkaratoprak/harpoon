package com.harpoon.core.action;

import java.util.EnumSet;
import java.util.Set;

/**
 * The approval gate for a run with no UI (CLI, tests, a future headless mode). It denies everything by default; an
 * action type runs only if it was named in an explicit allow-list — the equivalent of starting with
 * {@code --auto-approve ADD_NOTE,CREATE_REQUESTER_TAB}. There is no interactive path and no "approve everything": a
 * headless run cannot silently gain the ability to act.
 */
public final class HeadlessApprovalGate implements ApprovalGate {

    private final Set<ActionType> autoApprove;

    public HeadlessApprovalGate(Set<ActionType> autoApprove) {
        EnumSet<ActionType> copy = EnumSet.noneOf(ActionType.class);
        if (autoApprove != null) {
            copy.addAll(autoApprove);
        }
        this.autoApprove = copy;
    }

    /** Denies every action. */
    public static HeadlessApprovalGate denyAll() {
        return new HeadlessApprovalGate(Set.of());
    }

    @Override
    public Outcome review(ActionRequest request) {
        return autoApprove.contains(request.type()) ? Outcome.APPROVE : Outcome.DENY;
    }
}
