package com.harpoon.query;

import com.harpoon.core.Annotations;
import com.harpoon.core.Scope;

import java.time.ZoneId;

/**
 * What a query needs besides the entry itself: notes/colours, the scope and the clock. Kept as an interface
 * so the parser is testable without a project and so a tab without Annotations/Scope can still filter.
 */
public interface QueryContext {

    /** Note/colour of an entry; never {@code null} (empty colour and text when there is none). */
    Annotations.Note note(long entryId);

    boolean inScope(String host);

    /** "Now" for relative times such as {@code after:15m}; read once when the query is parsed. */
    default long now() {
        return System.currentTimeMillis();
    }

    /** Zone in which dates and clock times in a query are read. */
    default ZoneId zone() {
        return ZoneId.systemDefault();
    }

    /** Either argument may be {@code null}: no note is then found and nothing counts as in scope. */
    static QueryContext of(Annotations annotations, Scope scope) {
        return new QueryContext() {
            @Override
            public Annotations.Note note(long entryId) {
                return annotations == null ? new Annotations.Note(entryId, "", "") : annotations.get(entryId);
            }

            @Override
            public boolean inScope(String host) {
                return scope != null && scope.contains(host);
            }
        };
    }
}
