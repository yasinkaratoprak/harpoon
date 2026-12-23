package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryLoader;
import com.harpoon.query.QueryContext;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ListChangeListener;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.scene.control.TableView;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Rows that arrive while a header/body query is active ("Load older", live traffic). */
@Tag("ui")
class QueryFilterLateRowsTest {

    private static final long UNSEARCHABLE = 999_999;

    @TempDir
    Path tmp;

    private final ObservableList<Entry> all = FXCollections.observableArrayList();
    private final FilteredList<Entry> shown = new FilteredList<>(all);
    /** Every "hasNote:" term asks for the note first, so this sees each evaluation of a row and its thread. */
    private final Map<Long, AtomicInteger> evaluations = new ConcurrentHashMap<>();
    private final AtomicInteger onFxThread = new AtomicInteger();
    private volatile CountDownLatch gate = new CountDownLatch(0);
    private final QueryContext context = new QueryContext() {
        @Override
        public Annotations.Note note(long id) {
            evaluations.computeIfAbsent(id, i -> new AtomicInteger()).incrementAndGet();
            if (id == UNSEARCHABLE) {
                throw new IllegalStateException("cannot be searched");
            }
            if (Platform.isFxApplicationThread()) {
                onFxThread.incrementAndGet();
            } else {
                try {
                    gate.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }
            return new Annotations.Note(id, "", "");
        }

        @Override
        public boolean inScope(String host) {
            return true;
        }
    };

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    private static void run(Runnable task) throws Exception {
        fx(() -> {
            task.run();
            return null;
        });
    }

    private QueryFilter filter(String query) throws Exception {
        QueryFilter filter = fx(() -> new QueryFilter(shown, () -> all, context, e -> true));
        search(filter, query);
        return filter;
    }

    private void search(QueryFilter filter, String query) throws Exception {
        run(() -> filter.apply(query));
        await("the first search", () -> !filter.hintLabel().isVisible());
    }

    private List<Long> ids() throws Exception {
        return fx(() -> shown.stream().map(Entry::id).toList());
    }

    /** Previews of {@code count} stored rows; only the end of the complete response i holds "NEEDLE-i". */
    private static List<Entry> stored(Engine engine, int count) throws Exception {
        List<Entry> added = new CopyOnWriteArrayList<>();
        CountDownLatch written = new CountDownLatch(count);
        for (int i = 1; i <= count; i++) {
            byte[] response = ("HTTP/1.1 200 OK\r\n\r\n" + "x".repeat(200 * 1024) + "NEEDLE-" + i).getBytes(StandardCharsets.ISO_8859_1);
            engine.history.add(new Entry(0, i, false, "big.test", 80, "GET", "/" + i, 200,
                    "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), response, 1), e -> {
                        added.add(e);
                        written.countDown();
                    });
        }
        assertTrue(written.await(30, TimeUnit.SECONDS));
        List<Entry> previews = HistoryLoader.previews(added);
        assertTrue(previews.stream().allMatch(Entry::trimmed));
        return previews;
    }

    @Test
    void lateRowsAreSearchedInFullOffTheFxThreadAndOnlyOnce() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        FullEntries.use(engine.history);
        try {
            List<Entry> rows = stored(engine, 4);
            run(() -> all.add(rows.get(0)));
            filter("hasNote:false body:NEEDLE");
            assertEquals(List.of(1L), ids());

            run(() -> all.addAll(0, rows.subList(1, 3)));       // as "Load older" does
            await("the older matches", () -> shown.size() == 3);
            run(() -> all.add(rows.get(3)));                    // as live traffic does
            await("the live match", () -> shown.size() == 4);

            assertEquals(List.of(2L, 3L, 1L, 4L), ids());
            assertEquals(0, onFxThread.get(), "a message was searched on the JavaFX thread");
            assertTrue(evaluations.values().stream().allMatch(n -> n.get() == 1), "searched again: " + evaluations);
        } finally {
            FullEntries.use(null);
            engine.close();
        }
    }

    @Test
    void aRowIsNotShownOnTheStrengthOfItsPreview() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        FullEntries.use(engine.history);
        try {
            List<Entry> rows = stored(engine, 3);
            filter("NOT body:NEEDLE-2");
            List<Long> appeared = new ArrayList<>();
            List<Long> vanished = new ArrayList<>();
            run(() -> shown.addListener((ListChangeListener<Entry>) c -> {
                while (c.next()) {
                    c.getAddedSubList().forEach(e -> appeared.add(e.id()));
                    c.getRemoved().forEach(e -> vanished.add(e.id()));
                }
            }));
            run(() -> all.addAll(rows));
            await("the matching rows", () -> shown.size() >= 2);
            assertEquals(List.of(1L, 3L), fx(() -> appeared.stream().sorted().toList()));
            assertEquals(List.of(), fx(() -> List.copyOf(vanished)));
        } finally {
            FullEntries.use(null);
            engine.close();
        }
    }

    @Test
    void theAnswerOfAnOutdatedQueryIsDropped() throws Exception {
        QueryFilter filter = filter("hasNote:false body:xx");
        gate = new CountDownLatch(1);
        run(() -> all.add(UiTestSupport.entry(1, 10)));
        await("the late search to start", () -> evaluations.containsKey(1L));
        run(() -> filter.apply("body:other"));
        await("the newer search", () -> !filter.hintLabel().isVisible());
        gate.countDown();
        Thread.sleep(200);
        assertEquals(List.of(), ids());
        run(() -> all.add(UiTestSupport.entry(2, 10)));     // still answered by the newer query only
        Thread.sleep(200);
        assertEquals(List.of(), ids());
    }

    @Test
    void rowsThatArriveDuringTheFirstSearchDoNotVanishAndComeBack() throws Exception {
        QueryFilter filter = filter("");
        run(() -> all.add(UiTestSupport.entry(1, 10)));
        gate = new CountDownLatch(1);
        run(() -> filter.apply("hasNote:false body:xx"));
        await("the search to start", () -> evaluations.containsKey(1L));
        run(() -> all.add(UiTestSupport.entry(2, 10)));     // shown by the previous, empty query
        List<Integer> sizes = new ArrayList<>();
        run(() -> shown.predicateProperty().addListener((o, old, now) -> sizes.add(shown.size())));
        gate.countDown();
        await("the search to end", () -> !filter.hintLabel().isVisible());
        assertEquals(List.of(2), fx(() -> List.copyOf(sizes)));
    }

    @Test
    void aLiveMatchKeepsTheSelection() throws Exception {
        run(() -> all.addAll(UiTestSupport.entry(1, 10), UiTestSupport.entry(2, 10)));
        TableView<Entry> table = fx(() -> new TableView<>(new SortedList<>(shown)));
        filter("body:xx");
        Entry second = fx(() -> all.get(1));
        run(() -> table.getSelectionModel().select(second));
        List<Entry> selections = new ArrayList<>();
        run(() -> table.getSelectionModel().selectedItemProperty().addListener((o, old, now) -> selections.add(now)));
        run(() -> all.add(UiTestSupport.entry(3, 10)));
        await("the live match", () -> shown.size() == 3);
        assertSame(second, fx(() -> table.getSelectionModel().getSelectedItem()));
        assertEquals(List.of(), fx(() -> List.copyOf(selections)), "the detail panes were reloaded");
    }

    @Test
    void aLargeLateBatchArrivesWhole() throws Exception {
        filter("hasNote:false body:xx");
        List<Entry> batch = new ArrayList<>();
        for (int i = 1; i <= 2_000; i++) {
            batch.add(UiTestSupport.entry(i, i % 2 == 0 ? 10 : 0));
        }
        run(() -> all.addAll(batch));
        await("the matches", () -> shown.size() == 1_000);
        assertEquals(0, onFxThread.get());
    }

    @Test
    void anUnsearchableRowDoesNotHideTheOnesAfterIt() throws Exception {
        filter("hasNote:false body:xx");
        run(() -> all.add(UiTestSupport.entry(UNSEARCHABLE, 10)));
        await("the late search to start", () -> evaluations.containsKey(UNSEARCHABLE));
        run(() -> all.add(UiTestSupport.entry(1, 10)));
        await("the next row", () -> shown.size() == 1);
        assertEquals(List.of(1L), ids());
    }

    @Test
    void removedRowsAreForgotten() throws Exception {
        QueryFilter filter = filter("hasNote:false body:xx");
        run(() -> all.addAll(UiTestSupport.entry(1, 10), UiTestSupport.entry(2, 10)));
        await("the matches", () -> shown.size() == 2);
        gate = new CountDownLatch(1);
        run(() -> all.add(UiTestSupport.entry(3, 10)));
        await("the late search to start", () -> evaluations.containsKey(3L));
        run(() -> all.add(UiTestSupport.entry(4, 10)));     // waits for the running search
        run(all::clear);
        gate.countDown();
        run(() -> all.add(UiTestSupport.entry(5, 10)));
        await("the row after the clear", () -> shown.size() == 1);
        assertEquals(List.of(5L), ids());
        Object search = field(filter, "search");
        Map<Entry, Boolean> answers = field(search, "answers");
        assertEquals(1, fx(answers::size), "rows that left the table are still held");
        assertTrue(!evaluations.containsKey(4L), "a removed row was searched");
    }
}
