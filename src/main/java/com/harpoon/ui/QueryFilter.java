package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.query.HttpQuery;
import com.harpoon.query.QueryContext;
import javafx.application.Platform;
import javafx.collections.ListChangeListener;
import javafx.collections.transformation.FilteredList;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.util.Duration;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Applies the {@link HttpQuery} language to a table's FilteredList. Cheap queries (method, host, status ...)
 * are set as the list predicate right away, exactly like the old substring filter. A query that reads header
 * or body bytes is evaluated for the current rows on a background thread and the result is swapped in on the
 * FX thread, so typing in a 10 000-row History never freezes the window. Rows that arrive later are evaluated the
 * same way and stay hidden until their answer is known. A newer keystroke abandons an older, still-running search.
 *
 * <p>Call {@link #apply} on the FX thread only.
 */
final class QueryFilter {

    private final FilteredList<Entry> shown;
    private final Supplier<List<Entry>> rows;
    private final QueryContext context;
    private final Predicate<Entry> extra;
    private final Label hint = new Label();
    /** The header/body query in effect; {@code null} for a cheap one. */
    private volatile Search search;
    private boolean usesNotes;
    /** True while this filter itself touches rows to have them tested again. */
    private boolean retesting;

    /**
     * @param rows    the unfiltered rows behind {@code shown} (used on the FX thread only)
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
        shown.getSource().addListener((ListChangeListener<Entry>) this::rowsChanged);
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
        usesNotes = q.usesNotes();
        if (q.kind() == HttpQuery.Kind.FALLBACK) {
            say("Not a valid query (" + q.message() + ") — searching for the text instead.");
        } else {
            say(null);
        }
        if (!q.heavy()) {
            search = null;
            shown.setPredicate(e -> extra.test(e) && q.predicate().test(e));
            return;
        }
        say("Searching headers and bodies…");
        search = new Search(q.predicate());
        search.add(rows.get());
        search.evaluateWaiting();
    }

    private void rowsChanged(ListChangeListener.Change<? extends Entry> c) {
        Search s = search;
        if (s == null || retesting) {
            return;
        }
        while (c.next()) {
            s.remove(c.getRemoved());
            s.add(c.getAddedSubList());
        }
        if (!s.running && !s.waiting.isEmpty()) {
            s.evaluateWaiting();
        }
    }

    /** One header/body query and its answers. All state belongs to the FX thread; only the evaluation runs elsewhere. */
    private final class Search {

        /** Up to this many late matches are inserted one by one, which keeps the table's selection. */
        private static final int SINGLE_INSERTS = 50;
        /** Rounds for rows that arrive during the first search, so steady traffic cannot hold back its result. */
        private static final int MAX_EXTRA_ROUNDS = 3;

        private final Predicate<Entry> query;
        /** Exactly the rows of the table, so rows that left it are not kept in memory; {@code null} = not known yet. */
        private final Map<Entry, Boolean> answers = new IdentityHashMap<>();
        private final Set<Entry> waiting = Collections.newSetFromMap(new IdentityHashMap<>());
        private boolean running;
        private boolean applied;
        private int extraRounds;

        Search(Predicate<Entry> query) {
            this.query = query;
        }

        void add(List<? extends Entry> added) {
            for (Entry e : added) {
                answers.put(e, null);
                waiting.add(e);
            }
        }

        void remove(List<? extends Entry> removed) {
            for (Entry e : removed) {
                answers.remove(e);
                waiting.remove(e);
            }
        }

        /** One evaluation at a time; rows that arrive meanwhile form the next batch. */
        void evaluateWaiting() {
            List<Entry> batch = new ArrayList<>(waiting);
            batch.sort(Comparator.comparingLong(Entry::id));    // the order in which the project file holds them
            waiting.clear();
            running = true;
            Thread.startVirtualThread(() -> {
                Map<Entry, Boolean> done = new IdentityHashMap<>();
                for (Entry e : batch) {
                    if (search != this) {
                        return;                 // a newer query replaced this one
                    }
                    done.put(e, matches(e));
                }
                Platform.runLater(() -> finished(done));
            });
        }

        private boolean matches(Entry e) {
            try {
                // A trimmed preview is searched in full (read from the project file on this background thread).
                return query.test(e.trimmed() ? FullEntries.stored(e).join() : e);
            } catch (RuntimeException | StackOverflowError failed) {
                return false;       // one unsearchable row (a deeply recursive regex) must not end the search for all
            }
        }

        private void finished(Map<Entry, Boolean> done) {
            if (search != this) {
                return;
            }
            running = false;
            Set<Entry> matches = Collections.newSetFromMap(new IdentityHashMap<>());
            done.forEach((e, match) -> {
                if (answers.containsKey(e)) {   // still in the table
                    answers.put(e, match);
                    if (match) {
                        matches.add(e);
                    }
                }
            });
            if (!applied && !waiting.isEmpty() && extraRounds++ < MAX_EXTRA_ROUNDS) {
                evaluateWaiting();              // the previous query may show these: do not hide them for a moment
                return;
            }
            if (!applied || matches.size() > SINGLE_INSERTS) {
                applied = true;
                shown.setPredicate(e -> extra.test(e) && Boolean.TRUE.equals(answers.get(e)));
                say(null);
            } else {
                insert(matches);
            }
            if (!waiting.isEmpty()) {
                evaluateWaiting();
            }
        }

        /** Has the list test just these rows again: a new predicate would replace every row and drop the selection. */
        private void insert(Set<Entry> matches) {
            List<Entry> list = rows.get();
            retesting = true;
            try {
                for (int i = list.size() - 1; i >= 0 && !matches.isEmpty(); i--) {
                    Entry e = list.get(i);
                    if (matches.remove(e)) {
                        list.set(i, e);
                    }
                }
            } finally {
                retesting = false;
            }
        }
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
