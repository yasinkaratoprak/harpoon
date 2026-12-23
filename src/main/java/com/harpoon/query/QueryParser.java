package com.harpoon.query;

import com.harpoon.core.Entry;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Hand-written lexer and recursive-descent parser for {@link HttpQuery}.
 *
 * <pre>
 * or    := and ( OR and )*
 * and   := unary ( [AND] unary )*        neighbours are ANDed
 * unary := NOT unary | '(' or ')' | term
 * term  := field (':' | '=' | '!=' | '&gt;' | '&gt;=' | '&lt;' | '&lt;=') value | "quoted" | word
 * </pre>
 * Nothing here touches the network, files or the UI; the produced predicate is pure.
 */
final class QueryParser {

    /** Why a text is not a valid query. The message is shown next to the filter field. */
    static final class QueryException extends Exception {
        private static final long serialVersionUID = 1L;

        QueryException(String message) {
            super(message);
        }
    }

    private enum Type { WORD, LPAREN, RPAREN, AND, OR, NOT }

    /** @param quoteStart index in {@code text} where the first quoted part begins, or -1 */
    private record Tok(Type type, String text, int quoteStart) {
    }

    /** A compiled sub-expression; {@code heavy} = reads header/body bytes, {@code notes} = reads notes/colours. */
    private record Node(Predicate<Entry> test, boolean heavy, boolean notes) {
    }

    private static final int MAX_DEPTH = 40;
    private static final int MAX_REGEX_LENGTH = 500;
    /** charAt() calls one regex match may spend (plus 10 per input char) before it is abandoned (guards against catastrophic patterns). */
    private static final int REGEX_BUDGET = 3_000_000;
    private static final Set<String> FIELDS = Set.of(
            "method", "host", "path", "scheme", "port", "status", "ms", "dropped", "header", "body",
            "req.header", "res.header", "req.body", "res.body", "hasnote", "note", "colour", "color",
            "inscope", "re", "time", "after", "before");

    private final QueryContext ctx;
    private final List<Tok> toks;
    private int pos;
    private int depth;
    private final long now;

    private QueryParser(QueryContext ctx, List<Tok> toks) {
        this.ctx = ctx;
        this.toks = toks;
        this.now = ctx.now();
    }

    private Predicate<Entry> predicate;
    private boolean heavy;
    private boolean notes;

    Predicate<Entry> predicate() {
        return predicate;
    }

    boolean heavy() {
        return heavy;
    }

    /** True when the answer depends on notes/colours, which can change while the query stays the same. */
    boolean usesNotes() {
        return notes;
    }

    /**
     * @return the parsed query, or {@code null} when the text is plain (no query structure at all)
     * @throws QueryException when the text has query structure but is not valid
     */
    static QueryParser parse(String text, QueryContext ctx) throws QueryException {
        List<Tok> toks = lex(text);
        if (isPlain(toks)) {
            return null;
        }
        QueryParser p = new QueryParser(ctx, toks);
        Node root = p.parseOr();
        if (p.pos < toks.size()) {
            throw new QueryException(toks.get(p.pos).type() == Type.RPAREN
                    ? "unmatched ')'" : "unexpected '" + toks.get(p.pos).text() + "'");
        }
        p.predicate = root.test();
        p.heavy = root.heavy();
        p.notes = root.notes();
        return p;
    }

    // ---- lexer ----

    private static List<Tok> lex(String s) throws QueryException {
        List<Tok> out = new ArrayList<>();
        int i = 0;
        int n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
            } else if (c == '(') {
                out.add(new Tok(Type.LPAREN, "(", -1));
                i++;
            } else if (c == ')') {
                out.add(new Tok(Type.RPAREN, ")", -1));
                i++;
            } else {
                StringBuilder sb = new StringBuilder();
                int quoteStart = -1;
                while (i < n) {
                    char ch = s.charAt(i);
                    if (Character.isWhitespace(ch) || ch == '(' || ch == ')') {
                        break;
                    }
                    if (ch == '"') {
                        if (quoteStart < 0) {
                            quoteStart = sb.length();
                        }
                        i++;
                        boolean closed = false;
                        while (i < n) {
                            char q = s.charAt(i);
                            if (q == '\\' && i + 1 < n && s.charAt(i + 1) == '"') {
                                sb.append('"');
                                i += 2;
                            } else if (q == '"') {
                                closed = true;
                                i++;
                                break;
                            } else {
                                sb.append(q);
                                i++;
                            }
                        }
                        if (!closed) {
                            throw new QueryException("unterminated quote");
                        }
                    } else {
                        sb.append(ch);
                        i++;
                    }
                }
                String word = sb.toString();
                if (quoteStart < 0) {
                    switch (word) {
                        case "AND" -> {
                            out.add(new Tok(Type.AND, word, -1));
                            continue;
                        }
                        case "OR" -> {
                            out.add(new Tok(Type.OR, word, -1));
                            continue;
                        }
                        case "NOT" -> {
                            out.add(new Tok(Type.NOT, word, -1));
                            continue;
                        }
                        default -> { }
                    }
                }
                out.add(new Tok(Type.WORD, word, quoteStart));
            }
        }
        return out;
    }

    /**
     * Plain text: no keyword, parenthesis or quote, and no word that starts with a KNOWN field. So
     * {@code http://x/a?b=c} or {@code foo bar} stay an ordinary substring search with no warning.
     */
    private static boolean isPlain(List<Tok> toks) {
        for (Tok t : toks) {
            if (t.type() != Type.WORD || t.quoteStart() >= 0) {
                return false;
            }
            String[] fieldAndOp = splitField(t);
            if (fieldAndOp != null && FIELDS.contains(fieldAndOp[0].toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    /** {@code [field, op, value]} when the word starts with {@code name op}, else {@code null}. */
    private static String[] splitField(Tok t) {
        String w = t.text();
        int limit = t.quoteStart() >= 0 ? t.quoteStart() : w.length();
        int i = 0;
        if (limit == 0 || !Character.isLetter(w.charAt(0))) {
            return null;
        }
        while (i < limit && (Character.isLetterOrDigit(w.charAt(i)) || w.charAt(i) == '.')) {
            i++;
        }
        if (i == 0 || i >= limit) {
            return null;
        }
        String op;
        if (w.startsWith(">=", i) || w.startsWith("<=", i) || w.startsWith("!=", i)) {
            op = w.substring(i, i + 2);
        } else if (":=<>".indexOf(w.charAt(i)) >= 0) {
            op = w.substring(i, i + 1);
        } else {
            return null;
        }
        return new String[] {w.substring(0, i), op, w.substring(i + op.length())};
    }

    // ---- parser ----

    private Tok peek() {
        return pos < toks.size() ? toks.get(pos) : null;
    }

    private Node parseOr() throws QueryException {
        if (++depth > MAX_DEPTH) {
            throw new QueryException("query is nested too deeply");
        }
        Node left = parseAnd();
        while (peek() != null && peek().type() == Type.OR) {
            pos++;
            left = or(left, parseAnd());
        }
        depth--;
        return left;
    }

    private Node parseAnd() throws QueryException {
        Node left = parseUnary();
        while (peek() != null) {
            Type t = peek().type();
            if (t == Type.AND) {
                pos++;
            } else if (t != Type.WORD && t != Type.LPAREN && t != Type.NOT) {
                break;
            }
            left = and(left, parseUnary());
        }
        return left;
    }

    private Node parseUnary() throws QueryException {
        Tok t = peek();
        if (t == null) {
            throw new QueryException("the query ends where a term is expected");
        }
        switch (t.type()) {
            case NOT -> {
                pos++;
                if (++depth > MAX_DEPTH) {
                    throw new QueryException("query is nested too deeply");
                }
                Node inner = parseUnary();
                depth--;
                return new Node(inner.test().negate(), inner.heavy(), inner.notes());
            }
            case LPAREN -> {
                pos++;
                Node inner = parseOr();
                if (peek() == null || peek().type() != Type.RPAREN) {
                    throw new QueryException("missing ')'");
                }
                pos++;
                return inner;
            }
            case WORD -> {
                pos++;
                return term(t);
            }
            default -> throw new QueryException("unexpected '" + t.text() + "'");
        }
    }

    /** Cheap side first, so a heavy body term only runs on rows the cheap terms already kept. */
    private static Node and(Node a, Node b) {
        Node first = a.heavy() && !b.heavy() ? b : a;
        Node second = first == a ? b : a;
        return new Node(e -> first.test().test(e) && second.test().test(e), a.heavy() || b.heavy(),
                a.notes() || b.notes());
    }

    private static Node or(Node a, Node b) {
        Node first = a.heavy() && !b.heavy() ? b : a;
        Node second = first == a ? b : a;
        return new Node(e -> first.test().test(e) || second.test().test(e), a.heavy() || b.heavy(),
                a.notes() || b.notes());
    }

    // ---- terms ----

    private Node term(Tok t) throws QueryException {
        String[] f = splitField(t);
        if (f == null) {
            return cheap(substring(t.text()));        // bare word or "quoted text"
        }
        String field = f[0].toLowerCase(Locale.ROOT);
        String op = f[1];
        String value = f[2];
        if (!FIELDS.contains(field)) {
            throw new QueryException("unknown field '" + f[0] + "'");
        }
        if (value.isEmpty()) {
            throw new QueryException("'" + f[0] + op + "' needs a value");
        }
        boolean regex = false;
        if (op.equals(":") && value.regionMatches(true, 0, "re:", 0, 3)) {
            regex = true;
            value = value.substring(3);
            if (value.isEmpty()) {
                throw new QueryException("'" + f[0] + ":re:' needs a pattern");
            }
        }
        boolean comparison = !op.equals(":");
        switch (field) {
            case "method" -> {
                needColon(field, op);
                return cheap(textField(Entry::method, value, regex, true));
            }
            case "host" -> {
                needColon(field, op);
                return cheap(textField(Entry::host, value, regex, false));
            }
            case "path" -> {
                needColon(field, op);
                return cheap(textField(Entry::path, value, regex, false));
            }
            case "re" -> {
                if (comparison) {
                    throw new QueryException("use re:pattern");
                }
                Predicate<String> rx = regexTest(f[2]);
                return cheap(e -> rx.test(nz(e.host())) || rx.test(nz(e.path())) || rx.test(nz(e.method())));
            }
            case "scheme" -> {
                needColon(field, op);
                String v = value.toLowerCase(Locale.ROOT);
                if (!v.equals("http") && !v.equals("https")) {
                    throw new QueryException("scheme must be http or https");
                }
                boolean wantTls = v.equals("https");
                return cheap(e -> e.tls() == wantTls);
            }
            case "status" -> {
                return cheap(statusTest(op, value));
            }
            case "port" -> {
                Cmp cmp = new Cmp(op, number(f[0], value));
                return cheap(e -> cmp.test(e.port()));
            }
            case "ms" -> {
                Cmp cmp = new Cmp(op, number(f[0], value));
                return cheap(e -> cmp.test(e.durationMillis()));
            }
            case "dropped" -> {
                needColon(field, op);
                boolean want = bool(f[0], value);
                return cheap(e -> e.dropped() == want);
            }
            case "hasnote" -> {
                needColon(field, op);
                boolean want = bool(f[0], value);
                return notes(e -> !ctx.note(e.id()).text().isEmpty() == want);
            }
            case "inscope" -> {
                needColon(field, op);
                boolean want = bool(f[0], value);
                return cheap(e -> ctx.inScope(nz(e.host())) == want);
            }
            case "note" -> {
                needColon(field, op);
                Predicate<String> text = stringTest(value, regex, false);
                return notes(e -> text.test(ctx.note(e.id()).text()));
            }
            case "colour", "color" -> {
                needColon(field, op);
                String want = value.equalsIgnoreCase("none") ? "" : value;
                return notes(e -> ctx.note(e.id()).color().equalsIgnoreCase(want));
            }
            case "time", "after", "before" -> {
                if (field.equals("time")) {
                    return cheap(timeTest(op, parseTime(value)));
                }
                needColon(field, op);
                return cheap(timeTest(field.equals("after") ? ">=" : "<", parseTime(value)));
            }
            case "header", "req.header", "res.header", "body", "req.body", "res.body" -> {
                needColon(field, op);
                return new Node(messageTest(field, value, regex), true, false);
            }
            default -> throw new QueryException("unknown field '" + f[0] + "'");
        }
    }

    private static Node cheap(Predicate<Entry> p) {
        return new Node(p, false, false);
    }

    private static Node notes(Predicate<Entry> p) {
        return new Node(p, false, true);
    }

    private static void needColon(String field, String op) throws QueryException {
        if (!op.equals(":")) {
            throw new QueryException("'" + field + "' only takes ':' (e.g. " + field + ":value)");
        }
    }

    private static boolean bool(String field, String v) throws QueryException {
        switch (v.toLowerCase(Locale.ROOT)) {
            case "true", "yes", "1" -> {
                return true;
            }
            case "false", "no", "0" -> {
                return false;
            }
            default -> throw new QueryException("'" + field + "' takes true or false");
        }
    }

    private static long number(String field, String v) throws QueryException {
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException ex) {
            throw new QueryException("'" + field + "' needs a number, not '" + v + "'");
        }
    }

    static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static Predicate<Entry> substring(String text) {
        String q = text.toLowerCase(Locale.ROOT);
        return e -> lower(e.host()).contains(q) || lower(e.path()).contains(q) || lower(e.method()).contains(q);
    }

    // ---- text fields ----

    private static Predicate<Entry> textField(java.util.function.Function<Entry, String> get, String value,
                                              boolean regex, boolean exact) throws QueryException {
        Predicate<String> test = stringTest(value, regex, exact);
        return e -> test.test(nz(get.apply(e)));
    }

    private static Predicate<String> stringTest(String value, boolean regex, boolean exact) throws QueryException {
        if (regex) {
            return regexTest(value);
        }
        if (exact) {
            return s -> s.equalsIgnoreCase(value);
        }
        String q = value.toLowerCase(Locale.ROOT);
        return s -> s.toLowerCase(Locale.ROOT).contains(q);
    }

    private static Predicate<String> regexTest(String pattern) throws QueryException {
        Pattern p = compile(pattern);
        return s -> find(p, s);
    }

    private static Pattern compile(String pattern) throws QueryException {
        if (pattern.length() > MAX_REGEX_LENGTH) {
            throw new QueryException("regex is longer than " + MAX_REGEX_LENGTH + " characters");
        }
        try {
            return Pattern.compile(pattern, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
        } catch (PatternSyntaxException ex) {
            throw new QueryException("bad regex: " + ex.getDescription());
        }
    }

    /** find() with a step budget: a runaway pattern counts as "no match" instead of freezing the filter. */
    private static boolean find(Pattern p, CharSequence s) {
        try {
            return p.matcher(new Budgeted(s)).find();
        } catch (BudgetExceeded ex) {
            return false;
        }
    }

    private static final class BudgetExceeded extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BudgetExceeded() {
            super(null, null, false, false);
        }
    }

    private static final class Budgeted implements CharSequence {
        private final CharSequence base;
        private final int start;
        private final int end;
        private final int[] left;

        Budgeted(CharSequence base) {
            this(base, 0, base.length(), new int[] {(int) Math.min(Integer.MAX_VALUE, REGEX_BUDGET + 10L * base.length())});
        }

        private Budgeted(CharSequence base, int start, int end, int[] left) {
            this.base = base;
            this.start = start;
            this.end = end;
            this.left = left;
        }

        @Override
        public int length() {
            return end - start;
        }

        @Override
        public char charAt(int index) {
            if (--left[0] < 0) {
                throw new BudgetExceeded();
            }
            return base.charAt(start + index);
        }

        @Override
        public CharSequence subSequence(int from, int to) {
            return new Budgeted(base, start + from, start + to, left);
        }

        @Override
        public String toString() {
            return base.subSequence(start, end).toString();
        }
    }

    // ---- header / body ----

    private enum Side { REQUEST, RESPONSE, EITHER }

    private Predicate<Entry> messageTest(String field, String value, boolean regex) throws QueryException {
        boolean body = field.endsWith("body");
        Side side = field.startsWith("req.") ? Side.REQUEST : field.startsWith("res.") ? Side.RESPONSE : Side.EITHER;
        Predicate<Part> test;
        if (regex) {
            Pattern p = compile(value);
            test = part -> part.length() > 0 && find(p, new String(part.bytes(), part.from(), part.length(), StandardCharsets.UTF_8));
        } else if (value.chars().anyMatch(c -> c > 0x7F)) {
            // the byte search below folds ASCII letters only, so other text is decoded and folded like the value
            String needle = foldCase(value);
            test = part -> part.length() > 0
                    && foldCase(new String(part.bytes(), part.from(), part.length(), StandardCharsets.UTF_8)).contains(needle);
        } else {
            byte[] needle = value.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
            test = part -> indexOfIgnoreCase(part.bytes(), part.from(), part.to(), needle) >= 0;
        }
        return e -> {
            if (side != Side.RESPONSE && test.test(part(e.request(), body))) {
                return true;
            }
            return side != Side.REQUEST && test.test(part(e.response(), body));
        };
    }

    /** Lower case in any locale; the dot that Unicode leaves over from a Turkish capital I with dot is dropped. */
    private static String foldCase(String s) {
        return s.toLowerCase(Locale.ROOT).replace("i\u0307", "i");
    }

    private record Part(byte[] bytes, int from, int to) {
        int length() {
            return to - from;
        }
    }

    private static final Part EMPTY = new Part(new byte[0], 0, 0);

    /** Header block or body of a raw message, found without RawHttp (no framing is interpreted). */
    private static Part part(byte[] msg, boolean body) {
        if (msg == null) {
            return EMPTY;
        }
        int headEnd = -1;
        int bodyStart = msg.length;
        for (int i = 0; i + 1 < msg.length; i++) {
            if (msg[i] == '\n' && msg[i + 1] == '\n') {
                headEnd = i;
                bodyStart = i + 2;
                break;
            }
            if (msg[i] == '\r' && i + 3 < msg.length && msg[i + 1] == '\n' && msg[i + 2] == '\r' && msg[i + 3] == '\n') {
                headEnd = i;
                bodyStart = i + 4;
                break;
            }
        }
        if (headEnd < 0) {
            headEnd = msg.length;
        }
        return body ? new Part(msg, bodyStart, msg.length) : new Part(msg, 0, headEnd);
    }

    /** ASCII case-insensitive search; {@code needle} is already lower-case. No allocation. */
    private static int indexOfIgnoreCase(byte[] hay, int from, int to, byte[] needle) {
        int m = needle.length;
        if (m == 0) {
            return from;
        }
        byte first = needle[0];
        for (int i = from; i + m <= to; i++) {
            if (fold(hay[i]) != first) {
                continue;
            }
            int k = 1;
            while (k < m && fold(hay[i + k]) == needle[k]) {
                k++;
            }
            if (k == m) {
                return i;
            }
        }
        return -1;
    }

    private static byte fold(byte b) {
        return b >= 'A' && b <= 'Z' ? (byte) (b + 32) : b;
    }

    // ---- numbers and times ----

    private record Cmp(String op, long value) {
        boolean test(long v) {
            return switch (op) {
                case ":", "=" -> v == value;
                case "!=" -> v != value;
                case ">" -> v > value;
                case ">=" -> v >= value;
                case "<" -> v < value;
                default -> v <= value;
            };
        }
    }

    private static Predicate<Entry> statusTest(String op, String value) throws QueryException {
        String v = value.toLowerCase(Locale.ROOT);
        if (op.equals(":") || op.equals("=") || op.equals("!=")) {
            long lo;
            long hi;
            if (v.matches("[1-5]xx")) {
                lo = (v.charAt(0) - '0') * 100L;
                hi = lo + 99;
            } else if (v.matches("\\d+\\.\\.\\d+")) {
                String[] parts = v.split("\\.\\.");
                lo = number("status", parts[0]);
                hi = number("status", parts[1]);
                if (lo > hi) {
                    throw new QueryException("status range is backwards");
                }
            } else {
                lo = number("status", v);
                hi = lo;
            }
            boolean negate = op.equals("!=");
            return e -> e.status() > 0 && (e.status() >= lo && e.status() <= hi) != negate;
        }
        Cmp cmp = new Cmp(op, number("status", v));
        return e -> e.status() > 0 && cmp.test(e.status());   // 0 = no response, -1 = dropped: no status to compare
    }

    private static Predicate<Entry> timeTest(String op, long millis) {
        Cmp cmp = new Cmp(op, millis);
        return e -> cmp.test(e.timeMillis());
    }

    /** Relative ({@code 15m}), date, date+time, clock time (today) or today/yesterday; local zone. */
    private long parseTime(String v) throws QueryException {
        ZoneId zone = ctx.zone();
        String s = v.trim();
        try {
            if (s.matches("\\d+[smhdSMHD]")) {
                long n = Long.parseLong(s.substring(0, s.length() - 1));
                long unit = switch (Character.toLowerCase(s.charAt(s.length() - 1))) {
                    case 's' -> 1_000L;
                    case 'm' -> 60_000L;
                    case 'h' -> 3_600_000L;
                    default -> 86_400_000L;
                };
                return now - Math.multiplyExact(n, unit);
            }
            LocalDate today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate();
            if (s.equalsIgnoreCase("today")) {
                return today.atStartOfDay(zone).toInstant().toEpochMilli();
            }
            if (s.equalsIgnoreCase("yesterday")) {
                return today.minusDays(1).atStartOfDay(zone).toInstant().toEpochMilli();
            }
            if (s.matches("\\d{4}-\\d{2}-\\d{2}")) {
                return LocalDate.parse(s).atStartOfDay(zone).toInstant().toEpochMilli();
            }
            if (s.matches("\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}(:\\d{2})?")) {
                return LocalDateTime.parse(s.replace(' ', 'T')).atZone(zone).toInstant().toEpochMilli();
            }
            if (s.matches("\\d{1,2}:\\d{2}(:\\d{2})?")) {
                return LocalDateTime.of(today, LocalTime.parse(s.indexOf(':') == 1 ? "0" + s : s))
                        .atZone(zone).toInstant().toEpochMilli();
            }
        } catch (DateTimeParseException | ArithmeticException | NumberFormatException ex) {
            // falls through to the message below
        }
        throw new QueryException("cannot read '" + v + "' as a time (try 15m, 2h, 2026-11-03 or 09:30)");
    }
}
