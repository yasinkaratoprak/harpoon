package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.EnvironmentStore;
import com.harpoon.graphql.GraphQlSchema;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import javafx.stage.Window;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Input and answers that arrive at an awkward moment. */
@Tag("ui")
class UiEdgeCasesTest {

    @TempDir
    Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void rowsStillLoadingDoNotComeBackAfterClear() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            int rows = 1500;
            CountDownLatch written = new CountDownLatch(rows);
            for (int i = 0; i < rows; i++) {
                engine.history.add(new Entry(0, i, false, "a.test", 80, "GET", "/" + i, 200,
                        "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), new byte[0], 1), e -> written.countDown());
            }
            assertTrue(written.await(30, TimeUnit.SECONDS));
            HistoryTab history = fx(() -> new HistoryTab(engine, e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { },
                    e -> { }, e -> { }, e -> { }, () -> { }));
            AtomicInteger siteMap = new AtomicInteger();
            AtomicInteger firstBatch = new AtomicInteger();
            HistoryOpen.start(engine.history, rows, history, e -> {
                if (siteMap.incrementAndGet() == 1) {      // the clear ends while the first rows are being shown
                    firstBatch.set(history.loadedCount());
                    history.cleared();
                }
            }, l -> { }, (found, e) -> { }, () -> { }).get(30, TimeUnit.SECONDS);
            await("the first rows", () -> siteMap.get() > 0);
            await("the load to end", () -> !history.loadingOlder());
            assertTrue(firstBatch.get() < rows, "the load has more than one batch");
            assertEquals(List.of(), fx(history::loadedIds));
            assertEquals(firstBatch.get(), siteMap.get(), "the site map gets no deleted rows either");
        } finally {
            engine.close();
        }
    }

    @Test
    void theInterceptTimeoutIsTakenWhenItIsComplete() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            InterceptTab tab = fx(() -> new InterceptTab(engine, s -> { }));
            TextField timeout = field(tab, "timeout");
            var intercept = engine.intercept;
            long before = intercept.timeoutSeconds();
            fx(() -> {
                timeout.setText("3");
                assertEquals(before, intercept.timeoutSeconds(), "half a number is not applied");
                timeout.setText("");
                timeout.fireEvent(new javafx.event.ActionEvent());
                assertEquals(before, intercept.timeoutSeconds());
                assertEquals(Long.toString(before), timeout.getText(), "the field shows what is in force");
                timeout.setText("120");
                timeout.fireEvent(new javafx.event.ActionEvent());
                assertEquals(120, intercept.timeoutSeconds());
                return null;
            });
        } finally {
            engine.close();
        }
    }

    @Test
    void everyGraphQlOperationIsListedAlsoInALargeSchema() {
        var text = new GraphQlSchema.TypeRef(GraphQlSchema.Kind.SCALAR, "String", null);
        Map<String, GraphQlSchema.Type> types = new LinkedHashMap<>();
        List<GraphQlSchema.Field> top = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            List<GraphQlSchema.Field> fields = new ArrayList<>();
            for (int j = 0; j < 40; j++) {
                fields.add(new GraphQlSchema.Field("f" + j, new GraphQlSchema.TypeRef(GraphQlSchema.Kind.OBJECT, "T" + j, null), List.of()));
            }
            types.put("T" + i, new GraphQlSchema.Type("T" + i, GraphQlSchema.Kind.OBJECT, "", fields, List.of(), List.of(), List.of()));
            top.add(new GraphQlSchema.Field("op" + i, new GraphQlSchema.TypeRef(GraphQlSchema.Kind.OBJECT, "T" + i, null), List.of()));
        }
        types.put("Query", new GraphQlSchema.Type("Query", GraphQlSchema.Kind.OBJECT, "", top, List.of(), List.of(), List.of()));
        var tree = GraphQlTab.operationTree(new GraphQlSchema("Query", null, types), "query", "");
        assertEquals(40, tree.getChildren().size());
        assertTrue(tree.getChildren().stream().noneMatch(c -> c.getChildren().isEmpty()), "each one can be opened");
    }

    @Test
    void aShortenedTextInDiffCannotReplaceTheFullOne() throws Exception {
        fx(() -> {
            DiffTab tab = new DiffTab();
            TextArea a = field(tab, "a");
            tab.setA("x".repeat(3_000_000));
            assertTrue(a.getLength() < 3_000_000);
            assertFalse(a.isEditable());
            tab.setA("short");
            assertTrue(a.isEditable());
            return null;
        });
    }

    @Test
    void aValueIsMaskedAsSoonAsItIsMarkedSecretAndAskedForAgain() throws Exception {
        EnvironmentStore store = EnvironmentStore.inMemory();
        store.put(new EnvironmentStore.Environment("dev", List.of(new EnvironmentStore.Variable("token", "S3CR3T", false))));
        EnvironmentsTab tab = fx(() -> new EnvironmentsTab(store));
        TableView<EnvironmentsTab.Row> table = field(tab, "table");
        javafx.scene.control.ListView<String> names = field(tab, "names");
        Stage stage = fx(() -> UiTestSupport.show(tab));
        try {
            fx(() -> {
                names.getSelectionModel().select("dev");
                return null;
            });
            await("the value", () -> cellTexts(table).contains("S3CR3T"));
            fx(() -> {
                table.getItems().get(0).secret.set(true);
                return null;
            });
            await("the mask", () -> cellTexts(table).contains(EnvironmentStore.MASK) && !cellTexts(table).contains("S3CR3T"));
            for (int i = 0; i < 2; i++) {
                Platform.runLater(() -> table.edit(0, table.getColumns().get(1)));
                await("the prompt, time " + (i + 1), () -> dialog() != null);
                fx(() -> {
                    ((javafx.scene.control.Button) dialog().lookupButton(ButtonType.CANCEL)).fire();
                    return null;
                });
                await("the prompt to close", () -> dialog() == null);
            }
        } finally {
            fx(() -> {
                stage.hide();
                return null;
            });
        }
    }

    @Test
    void oneUnreadableRequestDoesNotEndACheckRun() throws Exception {
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            FullEntries.use(engine.history);
            var body = engine.history.bodies.store(new byte[2 * 1024 * 1024]);
            Entry gone = new Entry(999, 1, false, "a.test", 80, "GET", "/", 200, "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                    body.preview(), 1, null, body.reference());
            CustomChecksTab tab = fx(() -> new CustomChecksTab(com.harpoon.core.check.CheckStore.discover(tmp.resolve("checks"), null),
                    () -> List.of(gone, UiTestSupport.entry(1, 10)), found -> { }, null, null));
            TextArea status = field(tab, "status");
            fx(() -> {
                ((javafx.scene.control.Button) nodes(tab.getContent()).stream()
                        .filter(n -> n instanceof javafx.scene.control.Button b && b.getText().startsWith("Run")).findFirst().orElseThrow()).fire();
                return null;
            });
            await("the end of the run", () -> status.getText().contains("finding(s) from"));
            String text = fx(status::getText);
            assertFalse(text.contains("Run failed"), text);
            assertTrue(text.contains("skipped"), text);
        } finally {
            FullEntries.use(null);
            engine.close();
        }
    }

    @Test
    void theBrowserButtonWaitsForTheLauncherAndShowsItsAnswer() throws Exception {
        fx(() -> {
            BrowserButton button = new BrowserButton();
            assertFalse(button.isVisible(), "nothing to start without a launcher");
            List<java.util.function.Consumer<String>> reports = new ArrayList<>();
            button.connect(reports::add);
            assertTrue(button.isVisible());
            button.fire();
            reports.getFirst().accept(BrowserButton.STARTING);
            assertTrue(button.isDisabled(), "a second click would open a second browser");
            reports.getFirst().accept("Browser opened.");
            assertFalse(button.isDisabled());
            assertEquals("Browser opened.", button.status().getText());
            return null;
        });
    }

    private static List<String> cellTexts(Node root) {
        return nodes(root).stream().filter(n -> n instanceof TableCell<?, ?> c && c.getText() != null)
                .map(n -> ((TableCell<?, ?>) n).getText()).toList();
    }

    private static List<Node> nodes(Node root) {
        List<Node> out = new ArrayList<>(List.of(root));
        if (root instanceof Parent p) {
            p.getChildrenUnmodifiable().forEach(c -> out.addAll(nodes(c)));
        }
        return out;
    }

    private static DialogPane dialog() {
        for (Window w : Window.getWindows()) {
            if (w.isShowing() && w.getScene() != null && w.getScene().getRoot() instanceof DialogPane d) {
                return d;
            }
        }
        return null;
    }
}
