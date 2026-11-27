package com.harpoon.core.action;

/**
 * A capability an {@link ActionPolicy} may grant an actor. These are coarse, like OAuth scopes: an action needs one
 * scope, and the actor's policy either grants it or the action is denied before anything runs.
 *
 * <p>{@link #TRAFFIC_EXECUTE} — anything that puts bytes on the wire on the user's behalf — is deliberately the
 * dangerous one and is never granted by default ({@link ActionPolicy#defaultFor}). It must be turned on explicitly.
 */
public enum ActionScope {
    HISTORY_READ("history:read"),
    NOTES_WRITE("notes:write"),
    REQUESTER_WRITE("requester:write"),
    TRAFFIC_EXECUTE("traffic:execute");

    private final String id;

    ActionScope(String id) {
        this.id = id;
    }

    /** The stable wire/config id ("traffic:execute"), used in audit rows and policy files. */
    public String id() {
        return id;
    }

    public static ActionScope byId(String id) {
        id = com.harpoon.core.LegacyNames.actionScope(id);
        for (ActionScope s : values()) {
            if (s.id.equalsIgnoreCase(id)) {
                return s;
            }
        }
        throw new IllegalArgumentException("unknown action scope: " + id);
    }
}
