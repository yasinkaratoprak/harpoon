package com.harpoon.query;

import com.harpoon.core.Entry;

import java.util.Locale;
import java.util.function.Predicate;

/**
 * Entry point of the History/Logger filter language: a small boolean grammar over named fields
 * (see {@link #CHEAT_SHEET}). {@link #parse} never throws and never needs an error dialog: anything that is
 * not a valid query is matched as the plain text the user typed, exactly like the old substring filter.
 *
 * <p>Plain text (no field, quote, parenthesis or AND/OR/NOT in it) is always one single substring match over
 * host, path and method, so every filter typed before the language existed still means the same.
 */
public final class HttpQuery {

    /** Queries longer than this are not parsed, only matched as plain text. */
    public static final int MAX_QUERY_LENGTH = 2_000;

    public enum Kind {
        /** Blank: everything matches. */
        EMPTY,
        /** Plain text: today's host/path/method substring filter. */
        PLAIN,
        /** A valid fielded query. */
        QUERY,
        /** Looked like a query but did not parse; matched as plain text. {@code message} says why. */
        FALLBACK
    }

    /**
     * @param predicate pure and thread-safe; may be slow when {@code heavy}
     * @param heavy     true when it reads header or body bytes or runs a regex over them, so callers should
     *                  evaluate it off the UI thread
     * @param usesNotes the answer depends on notes/colours, so it must be re-evaluated when those change
     * @param message   why a FALLBACK happened, otherwise {@code null}
     */
    public record Result(Kind kind, Predicate<Entry> predicate, boolean heavy, boolean usesNotes, String message) {
    }

    private HttpQuery() {
    }

    public static Result parse(String text, QueryContext context) {
        String trimmed = text == null ? "" : text.trim();
        if (trimmed.isEmpty()) {
            return new Result(Kind.EMPTY, e -> true, false, false, null);
        }
        if (trimmed.length() > MAX_QUERY_LENGTH) {
            return new Result(Kind.FALLBACK, plain(trimmed), false, false,
                    "query is longer than " + MAX_QUERY_LENGTH + " characters");
        }
        try {
            QueryParser parsed = QueryParser.parse(trimmed, context);
            if (parsed == null) {
                return new Result(Kind.PLAIN, plain(trimmed), false, false, null);
            }
            return new Result(Kind.QUERY, parsed.predicate(), parsed.heavy(), parsed.usesNotes(), null);
        } catch (QueryParser.QueryException e) {
            return new Result(Kind.FALLBACK, plain(trimmed), false, false, e.getMessage());
        }
    }

    /** The old filter: the whole text, case-insensitive, contained in host, path or method. */
    public static Predicate<Entry> plain(String text) {
        String q = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
        return e -> q.isEmpty()
                || QueryParser.lower(e.host()).contains(q)
                || QueryParser.lower(e.path()).contains(q)
                || QueryParser.lower(e.method()).contains(q);
    }

    /** One line of syntax for a tooltip. */
    public static final String TOOLTIP = """
            Plain text matches host, path or method. Or write a query:
              method:POST  host:example.com  path:/api  status>=400  status:4xx  scheme:https
              header:token  body:re:"id=\\d+"  after:15m  before:2026-11-03  hasNote:true  colour:red  inscope:true
              combine with AND  OR  NOT  ( )   -   Help > Filter query syntax lists everything""";

    /** Full reference shown by Help > Filter query syntax. */
    public static final String CHEAT_SHEET = """
            HARPOON FILTER QUERIES  (History and Logger)

            Plain text
              api/v1            host, path or method contains the text (case-insensitive).
                                Spaces are part of the text: "a b" looks for "a b".
              A filter is only read as a query when it has a field:value term, a "quoted text",
              parentheses or the words AND / OR / NOT (upper case). Anything that does not parse
              is searched as plain text, so a typo never hides your traffic.

            Fields
              method:POST            request method (exact, case-insensitive)
              host:example.com       host contains the text
              path:/api/users        path (with query string) contains the text
              scheme:https           http or https
              port:8443              port (comparisons allowed)
              status:200             exact status; also status:4xx and status:200..299
              status>=400            comparisons: =  !=  >  >=  <  <=   (also on port, ms, time)
              ms>500                 round-trip time in milliseconds
              dropped:true           dropped by Intercept
              header:token           request OR response header block contains the text
              body:error             request OR response body contains the text
              req.header: res.header: req.body: res.body:   the same, one side only
              hasNote:true           the entry has a note (false: no note)
              note:todo              the note contains the text
              colour:red             highlight colour (colour:none = no highlight; "color" also works)
              inscope:true           host is in the target scope
              re:pattern             regex over host, path or method

            Regular expressions
              Put re: in front of a value:  path:re:^/api/v[0-9]+/   body:re:"token=[a-z0-9]{8,}"
              Case-insensitive; a match anywhere counts. Very slow patterns are cut off and do not match.

            Time
              after:15m   before:2h     relative: s, m, h, d ago
              after:2026-11-03          a date (start of the day, local time)
              after:2026-11-03T10:15    date and time (seconds optional)
              after:09:30               today at that time;  also after:today  after:yesterday
              time>=10:00               same values with comparisons
              Relative times are fixed when you edit the query.

            Combining
              status>=400 method:POST          neighbours are combined with AND
              method:GET OR method:HEAD
              NOT scheme:https
              host:example.com AND (status:5xx OR body:exception)
              Precedence: NOT, then AND, then OR.  Quote values with spaces or parentheses:
              header:"content-type: json"   path:re:"^/(a|b)/"

            Header and body terms read the bytes of every entry, so they are the slowest;
            put cheap terms (method, status, host) first and Harpoon checks those first anyway.
            """;
}
