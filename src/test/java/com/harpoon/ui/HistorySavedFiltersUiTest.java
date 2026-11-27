package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.SavedFilters;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Labeled;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * History'nin kayıtlı filtreleri (gerçek JavaFX, başsız platform): kayıtlı bir filtreyi seçmek elle yazmakla
 * aynı satırları gösterir, üzerine yazma onayı, silme, arka planda yükleme ve projeyi yeniden açınca kalıcılık.
 */
@Tag("ui")
class HistorySavedFiltersUiTest {

    @TempDir
    static Path tmp;

    private static Engine engine;

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterAll
    static void shutdown() throws Exception {
        engine.close();
    }

    @Test
    void applyingASavedFilterShowsTheSameRowsAsTypingIt() throws Exception {
        SavedFilters store = new SavedFilters();
        store.put("API paths", "/api");
        store.put("Posts", "post");                 // matches the Method column
        store.put("Other CDN", "  CDN.OTHER  ");    // mixed case and padding: stored trimmed, matched case-insensitively
        HistoryTab tab = newTab(CompletableFuture.completedFuture(store));
        TableView<Entry> table = field(tab, "table");
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        fx(() -> {
            tab.addAll(traffic());
            return null;
        });

        assertEquals(List.of("API paths", "Other CDN", "Posts"), fx(() -> List.copyOf(combo.getItems())));
        for (String name : store.names()) {
            String text = store.get(name);
            fx(() -> {
                filter.setText("");
                filter.setText(text);          // typed by hand
                return null;
            });
            List<Long> typed = visibleIds(table);
            fx(() -> {
                filter.setText("");
                return null;
            });
            assertEquals(5, visibleIds(table).size(), "an empty filter shows every row");
            fx(() -> {
                combo.getSelectionModel().select(name);      // picked from the saved-filter dropdown
                return null;
            });
            assertEquals(text, fx(filter::getText), name);
            assertEquals(typed, visibleIds(table), "saved filter '" + name + "' must show the rows typing it shows");
            assertFalse(typed.isEmpty() || typed.size() == 5, "'" + name + "' should actually narrow the table");
        }
    }

    @Test
    void savingAsksBeforeOverwritingAndSelectsTheSavedFilter() throws Exception {
        SavedFilters store = new SavedFilters();
        HistoryTab tab = newTab(CompletableFuture.completedFuture(store));
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        Button delete = field(tab, "deleteFilterButton");

        assertTrue(fx(delete::isDisable), "nothing selected yet");
        fx(() -> {
            filter.setText("/api");
            return null;
        });
        assertTrue(fx(() -> tab.saveFilterAs("  Login  ", existing -> {
            throw new AssertionError("no name clash expected");
        })));
        assertEquals(List.of("Login"), store.names());
        assertEquals("/api", store.get("Login"));
        assertEquals("Login", fx(combo::getValue));
        assertFalse(fx(delete::isDisable));

        // A name clash that is declined leaves the stored filter untouched.
        fx(() -> {
            filter.setText("/other");
            return null;
        });
        List<String> asked = new ArrayList<>();
        assertFalse(fx(() -> tab.saveFilterAs("login", existing -> {
            asked.add(existing);
            return false;
        })));
        assertEquals(List.of("Login"), asked, "the dialog is told the stored spelling of the clashing name");
        assertEquals("/api", store.get("Login"));

        // A confirmed overwrite replaces the text and the new spelling wins.
        assertTrue(fx(() -> tab.saveFilterAs("LOGIN", existing -> true)));
        assertEquals(List.of("LOGIN"), store.names());
        assertEquals("/other", store.get("LOGIN"));
        assertEquals("LOGIN", fx(combo::getValue));
        assertEquals(List.of("LOGIN"), fx(() -> List.copyOf(combo.getItems())));

        // An empty filter or an invalid name is refused without touching the store.
        fx(() -> {
            filter.setText("   ");
            return null;
        });
        assertFalse(fx(() -> tab.saveFilterAs("blank", e -> true)));
        fx(() -> {
            filter.setText("/x");
            return null;
        });
        assertFalse(fx(() -> tab.saveFilterAs("   ", e -> true)));
        assertEquals(List.of("LOGIN"), store.names());
    }

    @Test
    void deletingASavedFilterKeepsTheFilterText() throws Exception {
        SavedFilters store = new SavedFilters();
        store.put("api", "/api");
        store.put("login", "/login");
        HistoryTab tab = newTab(CompletableFuture.completedFuture(store));
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        Button delete = field(tab, "deleteFilterButton");
        fx(() -> {
            combo.getSelectionModel().select("api");
            return null;
        });
        assertEquals("/api", fx(filter::getText));
        assertFalse(fx(delete::isDisable));

        assertTrue(fx(() -> tab.deleteSavedFilter("api")));
        assertEquals(List.of("login"), store.names());
        assertEquals(List.of("login"), fx(() -> List.copyOf(combo.getItems())));
        assertNull(fx(combo::getValue));
        assertTrue(fx(delete::isDisable));
        assertEquals("/api", fx(filter::getText), "the typed filter stays after the saved entry is gone");
        assertFalse(fx(() -> tab.deleteSavedFilter("api")), "already deleted");
    }

    @Test
    void editingTheFilterTextReleasesTheSavedSelection() throws Exception {
        SavedFilters store = new SavedFilters();
        store.put("api", "/api");
        HistoryTab tab = newTab(CompletableFuture.completedFuture(store));
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        Button delete = field(tab, "deleteFilterButton");
        fx(() -> {
            combo.getSelectionModel().select("api");
            return null;
        });
        assertEquals("api", fx(combo::getValue));

        fx(() -> {
            filter.setText("/api/users");
            return null;
        });
        assertNull(fx(combo::getValue), "the text no longer matches the saved filter");
        assertTrue(fx(delete::isDisable));

        fx(() -> {
            combo.getSelectionModel().select("api");
            return null;
        });
        assertEquals("/api", fx(filter::getText), "picking it again re-applies the saved text");
    }

    @Test
    void controlsStayDisabledUntilTheProjectFileHasLoadedWithoutBlocking() throws Exception {
        CompletableFuture<SavedFilters> pending = new CompletableFuture<>();
        HistoryTab tab = newTab(pending);       // returns at once: the FX thread never waits for the file
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        Button save = field(tab, "saveFilterButton");
        assertTrue(fx(combo::isDisabled));
        assertTrue(fx(save::isDisabled));

        SavedFilters store = new SavedFilters();
        store.put("Late", "/late");
        Thread loader = new Thread(() -> pending.complete(store));   // like the project-open loader thread
        loader.start();
        waitFor(() -> fx(() -> !combo.isDisabled() && combo.getItems().size() == 1));
        assertEquals(List.of("Late"), fx(() -> List.copyOf(combo.getItems())));
        assertFalse(fx(save::isDisabled));
    }

    @Test
    void savedFiltersSurviveReopeningTheProject() throws Exception {
        Path file = tmp.resolve("reopen").resolve("savedfilters.txt");

        // First session: open the project (file does not exist yet), save two filters, close (flush).
        CompletableFuture<SavedFilters> firstOpen = SavedFilters.openInBackground(file);
        HistoryTab first = newTab(firstOpen);
        TextField firstFilter = field(first, "filter");
        ComboBox<String> firstCombo = field(first, "savedFilterCombo");
        waitFor(() -> fx(() -> !firstCombo.isDisabled()));
        fx(() -> {
            firstFilter.setText("/api");
            return null;
        });
        assertTrue(fx(() -> first.saveFilterAs("API", e -> true)));
        fx(() -> {
            firstFilter.setText("post");
            return null;
        });
        assertTrue(fx(() -> first.saveFilterAs("Posts", e -> true)));
        firstOpen.get(10, TimeUnit.SECONDS).flushAutoSave();

        // Second session: the project is opened again from the same folder.
        HistoryTab second = newTab(SavedFilters.openInBackground(file));
        TextField secondFilter = field(second, "filter");
        ComboBox<String> secondCombo = field(second, "savedFilterCombo");
        waitFor(() -> fx(() -> secondCombo.getItems().size() == 2));
        assertEquals(List.of("API", "Posts"), fx(() -> List.copyOf(secondCombo.getItems())));
        fx(() -> {
            secondCombo.getSelectionModel().select("Posts");
            return null;
        });
        assertEquals("post", fx(secondFilter::getText));
    }

    @Test
    void tabsBuiltWithoutAProjectFileKeepSavedFiltersInMemory() throws Exception {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        HistoryTab tab = fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry,
                noEntry, noEntry, () -> { }, noEntry));
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        assertFalse(fx(combo::isDisabled), "there is no project file to wait for");
        fx(() -> {
            filter.setText("/api");
            return null;
        });
        assertTrue(fx(() -> tab.saveFilterAs("API", e -> true)));
        assertEquals(List.of("API"), fx(() -> List.copyOf(combo.getItems())));
    }

    @Test
    void savedFilterControlsAreNotTruncatedAtTheMinimumWindowSize() throws Exception {
        SavedFilters store = new SavedFilters();
        store.put("Login endpoints", "/login");
        HistoryTab tab = newTab(CompletableFuture.completedFuture(store));
        Button save = field(tab, "saveFilterButton");
        Button delete = field(tab, "deleteFilterButton");
        CheckBox scopeOnly = field(tab, "scopeOnly");
        TextField filter = field(tab, "filter");
        ComboBox<String> combo = field(tab, "savedFilterCombo");
        Button clear = findButton(tab.getContent(), "Clear history");
        Stage stage = fx(() -> {
            Stage s = new Stage();
            s.setScene(new Scene((Parent) tab.getContent(), 960, 600));
            s.show();
            return s;
        });
        try {
            for (Theme theme : Theme.values()) {
                fx(() -> {
                    theme.applyTo(stage.getScene());
                    combo.getSelectionModel().select("Login endpoints");
                    return null;
                });
                settle();
                for (Labeled control : List.of(save, delete, clear, scopeOnly)) {
                    double width = fx(control::getWidth);
                    double needed = fx(() -> control.prefWidth(-1));
                    assertTrue(width + 2 >= needed, theme + ": '" + control.getText() + "' is truncated: width="
                            + width + " needs=" + needed);
                }
                assertTrue(fx(combo::getWidth) + 2 >= 190, theme + ": the saved-filter dropdown was squeezed");
                assertTrue(fx(filter::getWidth) >= 100, theme + ": the filter field has no usable width left");
            }
        } finally {
            fx(() -> {
                stage.hide();
                return null;
            });
        }
    }

    // ---- yardımcılar ----

    private static HistoryTab newTab(CompletableFuture<SavedFilters> loading) throws Exception {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        return fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry, noEntry,
                noEntry, () -> { }, noEntry, loading));
    }

    private static List<Entry> traffic() {
        return List.of(
                entry(1, "api.example.com", "GET", "/api/users"),
                entry(2, "www.example.com", "GET", "/index.html"),
                entry(3, "api.example.com", "POST", "/login"),
                entry(4, "cdn.other.net", "GET", "/static/app.js"),
                entry(5, "www.example.com", "DELETE", "/api/items/9"));
    }

    private static Entry entry(long id, String host, String method, String path) {
        byte[] req = (method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(id, System.currentTimeMillis(), false, host, 80, method, path, 200, req, res, 1);
    }

    private static List<Long> visibleIds(TableView<Entry> table) throws Exception {
        return fx(() -> table.getItems().stream().map(Entry::id).sorted().toList());
    }

    private static void waitFor(Callable<Boolean> condition) throws Exception {
        long deadline = System.currentTimeMillis() + 10_000;
        while (!condition.call() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(condition.call(), "condition was not reached in time");
    }

    /** Yerleşimin oturması için birkaç darbe (pulse) bekler. */
    private static void settle() throws Exception {
        for (int i = 0; i < 3; i++) {
            fx(() -> null);
            Thread.sleep(80);
        }
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(20, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(target);
    }

    private static Button findButton(Node root, String text) throws Exception {
        return fx(() -> descendants(root).stream().filter(n -> n instanceof Button b && text.equals(b.getText()))
                .map(n -> (Button) n).findFirst().orElseThrow(() -> new AssertionError("no button: " + text)));
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(Node n, List<Node> out) {
        out.add(n);
        // SplitPane/ScrollPane/TitledPane içerikleri skin oluşmadan alt düğüm olarak görünmez; ayrıca gezilir.
        if (n instanceof SplitPane sp) {
            sp.getItems().forEach(c -> collect(c, out));
        } else if (n instanceof ScrollPane sc && sc.getContent() != null) {
            collect(sc.getContent(), out);
        } else if (n instanceof TitledPane tp && tp.getContent() != null) {
            collect(tp.getContent(), out);
        }
        if (n instanceof Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collect(c, out);
            }
        }
    }
}
