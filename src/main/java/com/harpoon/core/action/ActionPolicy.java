package com.harpoon.core.action;

import java.util.EnumSet;
import java.util.Set;

/**
 * What one {@link Actor} may do: which {@link ActionScope}s it holds and the caps on how much. A policy is immutable
 * data; the dispatcher reads it and never writes it, and no action can change it.
 *
 * <p>Defaults ({@link #defaultFor}) are least-privilege and, above all, never grant {@link ActionScope#TRAFFIC_EXECUTE}
 * — not even to the UI actor. Traffic that sends bytes stays off until it is turned on deliberately, which matches the
 * rule that aggressive behaviour is opt-in. The AI and MCP actors get read-only defaults, because their input is
 * untrusted.
 *
 * @param actor             the actor this policy is for
 * @param allowed           the scopes granted
 * @param maxPerSecond      most actions per second (rate); the dispatcher spaces them out / denies the excess
 * @param maxCount          most actions of this actor that may reach the approval gate in the dispatcher's lifetime,
 *                          approved or not (0 = unlimited)
 * @param maxDurationMillis how long one handler may run before the dispatcher interrupts it and reports a cap
 *                          denial (0 = no limit)
 * @param maxPayloadBytes   largest {@link ActionRequest#payloadSize()} allowed (0 = unlimited)
 */
public record ActionPolicy(Actor actor, Set<ActionScope> allowed, double maxPerSecond, int maxCount,
                           long maxDurationMillis, int maxPayloadBytes) {

    public ActionPolicy {
        if (actor == null) {
            throw new IllegalArgumentException("actor is required");
        }
        allowed = allowed == null ? Set.of() : Set.copyOf(allowed);
        maxPerSecond = Double.isNaN(maxPerSecond) || maxPerSecond <= 0 ? 0 : maxPerSecond;
        maxCount = Math.max(0, maxCount);
        maxDurationMillis = Math.max(0, maxDurationMillis);
        maxPayloadBytes = Math.max(0, maxPayloadBytes);
    }

    public boolean grants(ActionScope scope) {
        return allowed.contains(scope);
    }

    public boolean grants(ActionType type) {
        return grants(type.requiredScope());
    }

    /** A copy with one more scope granted (for an explicit opt-in such as turning on traffic:execute). */
    public ActionPolicy granting(ActionScope scope) {
        EnumSet<ActionScope> next = EnumSet.noneOf(ActionScope.class);
        next.addAll(allowed);
        next.add(scope);
        return new ActionPolicy(actor, next, maxPerSecond, maxCount, maxDurationMillis, maxPayloadBytes);
    }

    private static final int MB = 1024 * 1024;

    /**
     * The least-privilege default for an actor. No actor gets {@link ActionScope#TRAFFIC_EXECUTE}. UI and CLI may read
     * history, write notes and open Requester tabs; MCP and AI may only read history. Caps tighten for the less trusted.
     */
    public static ActionPolicy defaultFor(Actor actor) {
        return switch (actor) {
            case UI -> new ActionPolicy(actor,
                    EnumSet.of(ActionScope.HISTORY_READ, ActionScope.NOTES_WRITE, ActionScope.REQUESTER_WRITE),
                    20, 0, 0, 8 * MB);
            case CLI -> new ActionPolicy(actor,
                    EnumSet.of(ActionScope.HISTORY_READ, ActionScope.NOTES_WRITE, ActionScope.REQUESTER_WRITE),
                    10, 0, 10 * 60_000L, 8 * MB);
            case MCP -> new ActionPolicy(actor, EnumSet.of(ActionScope.HISTORY_READ),
                    5, 1000, 60_000L, MB);
            case AI -> new ActionPolicy(actor, EnumSet.of(ActionScope.HISTORY_READ),
                    2, 200, 30_000L, 256 * 1024);
        };
    }
}
