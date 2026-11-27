package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.query.HttpQuery;
import com.harpoon.query.QueryContext;
import javafx.application.Platform;
import javafx.collections.transformation.FilteredList;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.util.Duration;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Applies the {@link HttpQuery} language to a table's FilteredList. Cheap queries (method, host, status ...)
 * are set as the list predicate right away, exactly like the old substring filter. A query that reads header
 * or body bytes is evaluated for the current rows on a background thread and the result is swapped in on the
 * FX thread, so typing in a 10 000-row History never freezes the window; rows that arrive meanwhile are
 * checked on demand. A newer keystroke abandons an older, still-running search.
 *
 * <p>Call {@link #apply} on the FX thread only.
 */
final class QueryFilter {

    private final FilteredList<Entry> shown;
    private final Supplier<List<Entry>> rows;
    private final QueryContext context;
    private final Predicate<Entry> extra;
    private final Label hint = new Label();
    private volatile long generation;
    private boolean usesNotes;

    /**
     * @param rows    the unfiltered rows (read on the FX thread when a background search starts)
     * @param extra   an additional always-on condition, for example History's "In-scope only" box
     */
    QueryFilter(FilteredList<Entry> shown, Supplier<List<Entry>> rows, QueryContext context,
                Predicate<Entry> extra) {
        this.shown = shown;
        this.rows = rows;
        this.context = context;
        this.extra = extra;
        hint.getStyleClass().add("hint-label");
        hint.setWrapText(true);
        hint.setVisible(false);
        hint.setManaged(false);
    }

    /** Warning / progress line to place under the filter field; hidden when there is nothing to say. */
    Label hintLabel() {
        return hint;
    }

    /** True when the current query depends on notes/colours (the tab re-applies it when those change). */
    boolean usesNotes() {
        return usesNotes;
    }

    void apply(String text) {
        HttpQuery.Result q = HttpQuery.parse(text, context);
        long gen = ++generation;
        usesNotes = q.usesNotes();
        if (q.kind() == HttpQuery.Kind.FALLBACK) {
            say("Not a valid query (" + q.message() + ") — searching for the text instead.");
        } else {
            say(null);
        }
        if (!q.heavy()) {
            shown.setPredicate(e -> extra.test(e) && q.predicate().test(e));
            return;
        }
        say("Searching headers and bodies…");
        List<Entry> snapshot = new ArrayList<>(rows.get());
        Thread.startVirtualThread(() -> {
            Map<Entry, Boolean> done = new IdentityHashMap<>();
            for (Entry e : snapshot) {
                if (gen != generation) {
                    return;                     // a newer query replaced this one
                }
                // A trimmed preview is searched in full (read from the project file on this background thread).
                done.put(e, q.predicate().test(e.trimmed() ? FullEntries.stored(e).join() : e));
            }
            Platform.runLater(() -> {
                if (gen != generation) {
                    return;
                }
                shown.setPredicate(e -> {
                    if (!extra.test(e)) {
                        return false;
                    }
                    Boolean known = done.get(e);
                    return known != null ? known : q.predicate().test(e);
                });
                say(null);
            });
        });
    }

    private void say(String text) {
        hint.setText(text == null ? "" : text);
        hint.setVisible(text != null);
        hint.setManaged(text != null);
    }

    /** Syntax tooltip for a filter field. */
    static void decorate(TextField field) {
        Tooltip tip = new Tooltip(HttpQuery.TOOLTIP);
        tip.setShowDuration(Duration.seconds(30));
        tip.setShowDelay(Duration.millis(400));
        field.setTooltip(tip);
    }
}
