package com.harpoon.core.action;

import com.harpoon.core.Entry;

import java.util.Map;

/**
 * One request to do something, from one {@link Actor}. It carries its own human-readable {@link #preview} — what the
 * approval dialog shows and what the audit trail records — so neither the gate nor the log has to know how to render
 * an action. {@code target} is the exchange an action works on (the note's entry, the request to open in Requester, the
 * host whose scope must be checked); it is {@code null} for actions that need none.
 *
 * <p>The request is inert data. It cannot reach into the application: a handler receives only the collaborators the
 * dispatcher chose to give it, and no field here can change scope, policy or settings.
 *
 * @param id      a correlation id the caller may set to tie a result back to a request (0 if unused)
 * @param actor   who is asking
 * @param type    what is asked
 * @param params  action-specific string parameters (note colour/text, modifications…), never code or collaborators
 * @param preview a short, already-rendered description for the human and the audit row
 * @param target  the exchange the action works on, or {@code null}
 */
public record ActionRequest(long id, Actor actor, ActionType type, Map<String, String> params, String preview,
                            Entry target) {

    public ActionRequest {
        if (actor == null || type == null) {
            throw new IllegalArgumentException("actor and type are required");
        }
        params = params == null ? Map.of() : Map.copyOf(params);
        preview = preview == null ? "" : preview;
    }

    public static ActionRequest of(Actor actor, ActionType type, String preview, Entry target,
                                   Map<String, String> params) {
        return new ActionRequest(0, actor, type, params, preview, target);
    }

    public String param(String key) {
        return params.get(key);
    }

    public String paramOr(String key, String fallback) {
        return params.getOrDefault(key, fallback);
    }

    /** The target host for a scope check, or {@code null} when there is no target. */
    public String targetHost() {
        return target == null ? null : target.host();
    }

    public int targetPort() {
        return target == null ? 0 : target.port();
    }

    /**
     * The byte size the caps measure against: everything the caller supplied — the target request, every parameter
     * name and value, and the preview text (UTF-8 bytes). Counting only the values would let an oversized preview or
     * parameter name through to the approval dialog and the audit trail.
     */
    public int payloadSize() {
        long size = target == null || target.request() == null ? 0 : target.request().length;
        size += utf8Length(preview);
        for (Map.Entry<String, String> e : params.entrySet()) {
            size += utf8Length(e.getKey()) + utf8Length(e.getValue());
        }
        return (int) Math.min(Integer.MAX_VALUE, size);
    }

    private static long utf8Length(String s) {
        return s == null ? 0 : s.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
    }

    /** Longest parameter value {@link #describe} prints in full; longer ones are cut and say so. */
    public static final int DESCRIBE_VALUE_LIMIT = 2000;

    /**
     * What this request will actually act on, rendered from its own fields and never from {@link #preview}: the
     * action, the target exchange (id, the request line taken from the request bytes, host, size) and every
     * parameter. The approval dialog and the audit trail show this next to the caller's description, so a caller
     * cannot describe one thing and submit another.
     */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        sb.append("Action: ").append(type.label()).append(" (").append(type.name()).append(")\n");
        if (target != null) {
            sb.append("Target: ");
            if (target.id() > 0) {
                sb.append('#').append(target.id()).append("  ");
            }
            byte[] req = target.request();
            String line = req == null || req.length == 0 ? "" : com.harpoon.core.RawHttp.firstLine(req);
            sb.append(clip(line, 300)).append("  →  ").append(target.tls() ? "https://" : "http://")
                    .append(target.host());
            if (target.port() > 0) {
                sb.append(':').append(target.port());
            }
            sb.append("  (request ").append(req == null ? 0 : req.length).append(" bytes)\n");
        }
        if (!params.isEmpty()) {
            sb.append("Parameters:\n");
            for (Map.Entry<String, String> e : new java.util.TreeMap<>(params).entrySet()) {
                String v = e.getValue() == null ? "" : e.getValue();
                sb.append("  ").append(clip(e.getKey(), 200)).append(" = ").append(clip(v, DESCRIBE_VALUE_LIMIT));
                if (v.length() > DESCRIBE_VALUE_LIMIT) {
                    sb.append("  [").append(v.length()).append(" characters in total, the rest is not shown]");
                }
                sb.append('\n');
            }
        }
        return sb.toString().strip();
    }

    private static String clip(String s, int max) {
        return s == null ? "" : s.length() <= max ? s : s.substring(0, max) + "…";
    }
}
