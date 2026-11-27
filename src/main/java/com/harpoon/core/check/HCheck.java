package com.harpoon.core.check;

import com.harpoon.core.Finding;
import com.harpoon.core.Severity;

import java.util.List;

/**
 * One custom check, parsed from a {@code .hcheck.json} file. It is pure data describing <em>what to look for</em>: a
 * passive check tests conditions on an observed response; an active check injects a value at each query/form insertion
 * point and compares the response to a baseline and a benign control. A check can never run code, open a browser, read
 * files or speak a non-HTTP protocol — those are deliberately out of the format.
 *
 * <p>{@link #safe()} must be {@code true} for a check to run in the default profile; an author marks a check unsafe if
 * its mutation could change state, and the user must then opt in.
 *
 * @param id          stable identifier (used for the rule id and dedupe)
 * @param name        human title
 * @param severity    severity of a finding it raises
 * @param confidence  confidence of a finding it raises
 * @param tags        free-form tags
 * @param type        passive or active
 * @param safe        whether it is non-destructive enough for the default profile
 * @param passive     the passive condition (null for active checks)
 * @param active      the active specification (null for passive checks)
 * @param evidence    a short evidence template shown on the finding ("" for a default)
 * @param rate        per-target rate limit and request budget for an active check
 */
public record HCheck(String id, String name, Severity severity, Finding.Confidence confidence, List<String> tags,
                     Type type, boolean safe, Passive passive, Active active, String evidence, RateLimit rate) {

    public enum Type { PASSIVE, ACTIVE }

    /** A passive check: a response matches this condition. */
    public record Passive(Matcher condition) {
    }

    /**
     * An active check: at each query/form insertion point, inject {@code mutation} (a template with {{value}},
     * {{random}} and {{oob}}), compare the response to the baseline and to {@code control} (a benign value), and
     * raise a finding when {@code matcher} holds in all {@code repeat} rounds.
     *
     * @param mutation the value template injected at the insertion point
     * @param control  a benign value template whose response the matcher must NOT match (differential control)
     * @param matcher  the condition on the mutated response
     * @param repeat   how many rounds must agree (reduces false positives); 1 to {@link CheckLoader#MAX_REPEAT}
     */
    public record Active(String mutation, String control, Matcher matcher, int repeat) {
        public Active {
            repeat = Math.max(1, Math.min(CheckLoader.MAX_REPEAT, repeat));
        }
    }

    /**
     * @param requestsPerSecond per-target cap; 0 or less means "no explicit limit" (the caller's default applies)
     * @param maxRequests       most requests this check may send per run (0 = caller's default)
     */
    public record RateLimit(double requestsPerSecond, int maxRequests) {
        public static final RateLimit NONE = new RateLimit(0, 0);
    }

    public HCheck {
        tags = tags == null ? List.of() : List.copyOf(tags);
        evidence = evidence == null ? "" : evidence;
        rate = rate == null ? RateLimit.NONE : rate;
    }

    public boolean isActive() {
        return type == Type.ACTIVE;
    }
}
