package com.harpoon.core.check;

import com.harpoon.core.RawHttp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A boolean condition over one response, as a tree. The leaves look at the status line, the body text, a header, or
 * how the response differs from the baseline in size or timing; {@code and}/{@code or}/{@code not} combine them. A
 * check never runs code — it only evaluates this tree — so a custom check can describe a detection without being able
 * to do anything else.
 *
 * <p>All text matching is on the <em>decoded</em> body (gzip/deflate undone), so a check author matches what a human
 * would see, not the wire bytes.
 */
public sealed interface Matcher permits Matcher.Status, Matcher.Word, Matcher.Regex, Matcher.Header,
        Matcher.LengthDiff, Matcher.TimeDiff, Matcher.Oob, Matcher.And, Matcher.Or, Matcher.Not {

    /** Text matching looks at no more than this much of a decoded body, so one huge response cannot stall a run. */
    int MAX_MATCH_CHARS = 1 << 20;

    /** The longest one regular-expression evaluation may run before the check is aborted. */
    long REGEX_BUDGET_MILLIS = 500;

    boolean matches(Context ctx);

    /** True when this tree contains an {@link Oob} leaf (the engine then waits for an out-of-band callback). */
    default boolean usesOob() {
        return switch (this) {
            case Oob o -> true;
            case And a -> a.of().stream().anyMatch(Matcher::usesOob);
            case Or o -> o.of().stream().anyMatch(Matcher::usesOob);
            case Not n -> n.of().usesOob();
            default -> false;
        };
    }

    /**
     * A regular expression from a check file ran out of time or stack on a response. The check is abandoned for that
     * response and the user is told; it is never left to spin.
     */
    final class MatchAbortedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public MatchAbortedException(String message) {
            super(message);
        }
    }

    /**
     * {@code pattern.find()} over {@code text} with a deadline. A check file is user-supplied, so its regex may
     * backtrack catastrophically or recurse too deeply; {@link java.util.regex} has no timeout of its own, so the
     * text is handed over through a view that checks the clock as the engine reads it.
     */
    static boolean find(Pattern pattern, String text) {
        return find(pattern, text, REGEX_BUDGET_MILLIS);
    }

    static boolean find(Pattern pattern, String text, long budgetMillis) {
        return search(pattern, text, budgetMillis, java.util.regex.Matcher::find);
    }

    /** Any use of a matcher ({@code find()} and its groups, say) under the deadline {@link #find} has. */
    static <T> T search(Pattern pattern, String text, java.util.function.Function<java.util.regex.Matcher, T> use) {
        return search(pattern, text, REGEX_BUDGET_MILLIS, use);
    }

    private static <T> T search(Pattern pattern, String text, long budgetMillis,
                                java.util.function.Function<java.util.regex.Matcher, T> use) {
        try {
            return use.apply(pattern.matcher(new DeadlineText(text, System.nanoTime() + budgetMillis * 1_000_000L)));
        } catch (StackOverflowError e) {
            throw new MatchAbortedException("regex recursed too deeply on this response: " + shortPattern(pattern));
        }
    }

    private static String shortPattern(Pattern pattern) {
        String p = pattern.pattern();
        return p.length() <= 80 ? p : p.substring(0, 80) + "…";
    }

    /** A read-only view of a string that throws once the deadline has passed. */
    final class DeadlineText implements CharSequence {
        private final CharSequence text;
        private final long deadlineNanos;
        private int reads;

        DeadlineText(CharSequence text, long deadlineNanos) {
            this.text = text;
            this.deadlineNanos = deadlineNanos;
        }

        @Override
        public char charAt(int index) {
            if ((++reads & 0x3FF) == 0 && System.nanoTime() - deadlineNanos > 0) {
                throw new MatchAbortedException("regex took longer than " + REGEX_BUDGET_MILLIS
                        + " ms on this response (catastrophic backtracking?)");
            }
            return text.charAt(index);
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new DeadlineText(text.subSequence(start, end), deadlineNanos);
        }

        @Override
        public String toString() {
            return text.toString();
        }
    }

    /** Where a word/regex is looked for. */
    enum Where { BODY, HEADERS, ANY }

    /** A numeric comparison for length/time differences. */
    enum Op {
        GT, GTE, LT, LTE, EQ, NEQ;

        boolean test(long left, long right) {
            return switch (this) {
                case GT -> left > right;
                case GTE -> left >= right;
                case LT -> left < right;
                case LTE -> left <= right;
                case EQ -> left == right;
                case NEQ -> left != right;
            };
        }

        public static Op byId(String id) {
            return switch (id == null ? "" : id.toLowerCase(Locale.ROOT)) {
                case "gt", ">" -> GT;
                case "gte", ">=" -> GTE;
                case "lt", "<" -> LT;
                case "lte", "<=" -> LTE;
                case "eq", "==", "=" -> EQ;
                case "neq", "!=" -> NEQ;
                default -> throw new IllegalArgumentException("unknown operator: " + id);
            };
        }
    }

    /** Status equal to a value, or within [min,max] (so "2xx" is min 200 max 299). */
    record Status(int min, int max) implements Matcher {
        public static Status eq(int value) {
            return new Status(value, value);
        }

        @Override
        public boolean matches(Context ctx) {
            return ctx.status() >= min && ctx.status() <= max;
        }
    }

    /** A literal substring (case-insensitive) in the body, the headers, or either. */
    record Word(String value, Where where) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            String needle = value.toLowerCase(Locale.ROOT);
            return ctx.haystack(where).contains(needle);
        }
    }

    /** A regular expression (already compiled) against the body, the headers, or either. */
    record Regex(Pattern pattern, Where where) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            return find(pattern, ctx.rawHaystack(where));
        }
    }

    /** A header is present; and, if {@code valuePattern} is given, its value matches it. */
    record Header(String name, Pattern valuePattern) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            List<String> values = ctx.headers().get(name.toLowerCase(Locale.ROOT));
            if (values == null || values.isEmpty()) {
                return false;
            }
            if (valuePattern == null) {
                return true;
            }
            for (String v : values) {
                if (find(valuePattern, v)) {
                    return true;
                }
            }
            return false;
        }
    }

    /** The body-length difference from the baseline compared against a value. */
    record LengthDiff(Op op, int value) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            return op.test((long) ctx.length() - ctx.baselineLength(), value);
        }
    }

    /** The response took at least {@code thresholdMs} longer than the baseline. */
    record TimeDiff(long thresholdMs) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            return ctx.timingMs() - ctx.baselineTimingMs() >= thresholdMs;
        }
    }

    /**
     * The target called back to the out-of-band URL that the mutation carried ({{oob}}). Only meaningful in an
     * active check; false when no OOB listener is running.
     */
    record Oob() implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            return ctx.oobHit();
        }
    }

    record And(List<Matcher> of) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            for (Matcher m : of) {
                if (!m.matches(ctx)) {
                    return false;
                }
            }
            return true;
        }
    }

    record Or(List<Matcher> of) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            for (Matcher m : of) {
                if (m.matches(ctx)) {
                    return true;
                }
            }
            return false;
        }
    }

    record Not(Matcher of) implements Matcher {
        @Override
        public boolean matches(Context ctx) {
            return !of.matches(ctx);
        }
    }

    /**
     * One response, decoded and indexed for matching, plus the baseline figures a diff compares against. Build it with
     * {@link #of}.
     */
    final class Context {
        private final int status;
        private final String body;
        private final String bodyLower;
        private final Map<String, List<String>> headers;
        private final String headerBlob;
        private final String headerBlobLower;
        private final int length;
        private final long timingMs;
        private final int baselineLength;
        private final long baselineTimingMs;
        private final boolean oobHit;

        private Context(int status, String body, Map<String, List<String>> headers, String headerBlob, long timingMs,
                        int baselineLength, long baselineTimingMs, int length, boolean oobHit) {
            this.status = status;
            this.body = body;
            this.bodyLower = body.toLowerCase(Locale.ROOT);
            this.headers = headers;
            this.headerBlob = headerBlob;
            this.headerBlobLower = headerBlob.toLowerCase(Locale.ROOT);
            this.length = length;
            this.oobHit = oobHit;
            this.timingMs = timingMs;
            this.baselineLength = baselineLength;
            this.baselineTimingMs = baselineTimingMs;
        }

        public static Context of(byte[] response, long timingMs, int baselineLength, long baselineTimingMs) {
            int status = RawHttp.responseStatus(response);
            String text;
            try {
                text = RawHttp.toView(response, true).text();
            } catch (RuntimeException e) {
                text = "";
            }
            int split = text.indexOf("\n\n");
            String head = split < 0 ? text : text.substring(0, split);
            String body = split < 0 ? "" : text.substring(split + 2);
            int length = body.length();                    // length diffs use the whole body, matching a capped view
            if (body.length() > MAX_MATCH_CHARS) {
                body = body.substring(0, MAX_MATCH_CHARS);
            }
            Map<String, List<String>> headers = new LinkedHashMap<>();
            StringBuilder blob = new StringBuilder();
            String[] lines = head.split("\n");
            for (int i = 1; i < lines.length; i++) {       // skip the status line
                int colon = lines[i].indexOf(':');
                if (colon <= 0) {
                    continue;
                }
                String name = lines[i].substring(0, colon).trim();
                String value = lines[i].substring(colon + 1).trim();
                headers.computeIfAbsent(name.toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(value);
                blob.append(name).append(": ").append(value).append('\n');
            }
            return new Context(status, body, headers, blob.toString(), timingMs, baselineLength, baselineTimingMs,
                    length, false);
        }

        /** The same response, with whether the out-of-band URL sent with it was called back. */
        public Context withOobHit(boolean hit) {
            return new Context(status, body, headers, headerBlob, timingMs, baselineLength, baselineTimingMs, length,
                    hit);
        }

        boolean oobHit() {
            return oobHit;
        }

        /** A baseline-free context (passive checks have no baseline to diff against). */
        public static Context of(byte[] response) {
            return of(response, 0, 0, 0);
        }

        int status() {
            return status;
        }

        int length() {
            return length;
        }

        long timingMs() {
            return timingMs;
        }

        int baselineLength() {
            return baselineLength;
        }

        long baselineTimingMs() {
            return baselineTimingMs;
        }

        Map<String, List<String>> headers() {
            return headers;
        }

        /** Lower-cased text for a case-insensitive word search. */
        String haystack(Where where) {
            return switch (where) {
                case BODY -> bodyLower;
                case HEADERS -> headerBlobLower;
                case ANY -> bodyLower + "\n" + headerBlobLower;
            };
        }

        /** Original-case text for a regex (the author controls case-insensitivity with (?i)). */
        String rawHaystack(Where where) {
            return switch (where) {
                case BODY -> body;
                case HEADERS -> headerBlob;
                case ANY -> body + "\n" + headerBlob;
            };
        }
    }
}
