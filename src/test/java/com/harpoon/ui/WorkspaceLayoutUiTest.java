package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Notebook;
import com.harpoon.core.OobServer;
import javafx.application.Platform;
import javafx.geometry.Rectangle2D;
import javafx.scene.Scene;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.BorderPane;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.prefs.Preferences;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pencere, sekme ve bölme düzeninin kayıt/geri yükleme döngüsü (gerçek JavaFX, başsız platform).
 * Kayıtlar yalıtılmış bir Preferences düğümünde tutulur ve testlerden sonra silinir. Pencere
 * yapısı MainApp.start()'taki beş üst grubun aynısıdır (groupTab ile); ekran bilgisi sabittir.
 */
@Tag("ui")
class WorkspaceLayoutUiTest {

    @TempDir
    static Path tmp;

    private static Engine engine;
    private static Preferences prefs;
    private static final List<Rectangle2D> SCREENS = List.of(new Rectangle2D(0, 0, 1920, 1080));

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
        prefs = Preferences.userRoot().node("com/harpoon/test-workspace-layout");
    }

    @AfterAll
    static void shutdown() throws Exception {
        engine.close();
        prefs.removeNode();
    }

    @BeforeEach
    void clearSavedLayout() throws Exception {
        prefs.clear();
    }

    @Test
    void dividersSelectedTabAndWindowBoundsSurviveARebuild() throws Exception {
        WorkspaceLayout layout = new WorkspaceLayout(prefs, () -> SCREENS);
        TabPane window = fx(WorkspaceLayoutUiTest::buildMainWindow);
        Stage stage = fx(() -> {
            Stage s = new Stage();
            s.setScene(new Scene(window, 1280, 820));
            s.setX(100);
            s.setY(120);
            s.setWidth(1100);
            s.setHeight(700);
            s.show();
            return s;
        });
        settle();
        fx(() -> {
            Tab attack = group(window, "Attack");
            window.getSelectionModel().select(attack);
            tabsOf(attack).getSelectionModel().select(leaf(attack, "Requester"));
            splitOf(leaf(group(window, "Traffic"), "HistoryTab")).setDividerPositions(0.37);
            splitOf(leaf(group(window, "Analysis"), "IssuesTab")).setDividerPositions(0.61);
            return null;
        });
        settle();
        double shownX = fx(stage::getX);
        double shownY = fx(stage::getY);
        double shownWidth = fx(stage::getWidth);
        double shownHeight = fx(stage::getHeight);
        // Bölmeler piksel hizasına oturur; kaydedilen değer çizim sonrası değerdir, bu yüzden onu karşılaştırıyoruz.
        double shownHistory = fx(() -> divider(window, "Traffic", "HistoryTab"));
        double shownIssues = fx(() -> divider(window, "Analysis", "IssuesTab"));
        assertEquals(0.37, shownHistory, 0.01, "the divider change must be applied before saving");
        assertEquals(0.61, shownIssues, 0.01, "the divider change must be applied before saving");

        // Kapanış yolu (MainApp.stop ile aynı çağrı), sonra pencere kapanır.
        fx(() -> {
            layout.save(stage, window);
            stage.hide();
            return null;
        });

        // Yeniden kurulan pencere varsayılan düzende başlar.
        TabPane rebuilt = fx(WorkspaceLayoutUiTest::buildMainWindow);
        Stage restored = fx(Stage::new);
        assertEquals("Traffic", fx(() -> selectedGroupKey(rebuilt)));
        assertEquals(0.5, fx(() -> divider(rebuilt, "Traffic", "HistoryTab")), 1e-9);

        fx(() -> {
            layout.restoreWindow(restored);
            layout.restoreTabs(rebuilt);
            return null;
        });

        assertEquals(shownX, fx(restored::getX), 0.5);
        assertEquals(shownY, fx(restored::getY), 0.5);
        assertEquals(shownWidth, fx(restored::getWidth), 0.5);
        assertEquals(shownHeight, fx(restored::getHeight), 0.5);
        assertEquals("Attack", fx(() -> selectedGroupKey(rebuilt)));
        assertEquals("Requester", fx(() -> selectedLeafKey(rebuilt)));
        assertEquals(shownHistory, fx(() -> divider(rebuilt, "Traffic", "HistoryTab")), 1e-9);
        assertEquals(shownIssues, fx(() -> divider(rebuilt, "Analysis", "IssuesTab")), 1e-9);
    }

    @Test
    void offScreenWindowIsLeftToJavaFxAndKeepsItsSavedSize() throws Exception {
        // Kayıtlı konum artık hiçbir ekranda değil (ekran çıkarıldı): konum uygulanmaz, boyut korunur.
        prefs.putDouble(WorkspaceLayout.WINDOW_X, -9000);
        prefs.putDouble(WorkspaceLayout.WINDOW_Y, -9000);
        prefs.putDouble(WorkspaceLayout.WINDOW_WIDTH, 1100);
        prefs.putDouble(WorkspaceLayout.WINDOW_HEIGHT, 700);
        WorkspaceLayout layout = new WorkspaceLayout(prefs, () -> SCREENS);
        Stage stage = fx(Stage::new);
        fx(() -> {
            stage.setScene(new Scene(new BorderPane(), 1280, 820));
            layout.restoreWindow(stage);
            return null;
        });
        assertTrue(Double.isNaN(fx(stage::getX)), "an off-screen X must not be applied; JavaFX centres the window");
        assertTrue(Double.isNaN(fx(stage::getY)), "an off-screen Y must not be applied; JavaFX centres the window");
        assertEquals(1100, fx(stage::getWidth), 0.5);
        assertEquals(700, fx(stage::getHeight), 0.5);
    }

    @Test
    void unknownSavedGroupFallsBackToTheDefaultLayout() throws Exception {
        prefs.put(WorkspaceLayout.SELECTED_GROUP, "Removed in a later version");
        prefs.put(WorkspaceLayout.SELECTED_TAB, "HistoryTab");
        WorkspaceLayout layout = new WorkspaceLayout(prefs, () -> SCREENS);
        TabPane window = fx(WorkspaceLayoutUiTest::buildMainWindow);
        String defaultGroup = fx(() -> selectedGroupKey(window));
        String defaultLeaf = fx(() -> selectedLeafKey(window));
        fx(() -> {
            layout.restoreTabs(window);
            return null;
        });
        assertEquals(defaultGroup, fx(() -> selectedGroupKey(window)));
        assertEquals(defaultLeaf, fx(() -> selectedLeafKey(window)));
    }

    @Test
    void unknownSavedLeafKeepsTheSavedGroupAndTheDefaultLeaf() throws Exception {
        prefs.put(WorkspaceLayout.SELECTED_GROUP, "Attack");
        prefs.put(WorkspaceLayout.SELECTED_TAB, "Removed tab");
        WorkspaceLayout layout = new WorkspaceLayout(prefs, () -> SCREENS);
        TabPane window = fx(WorkspaceLayoutUiTest::buildMainWindow);
        String defaultLeaf = fx(() -> selectedLeafKey(group(window, "Attack")));
        fx(() -> {
            layout.restoreTabs(window);
            return null;
        });
        assertEquals("Attack", fx(() -> selectedGroupKey(window)));
        assertEquals(defaultLeaf, fx(() -> selectedLeafKey(window)));
    }

    @Test
    void malformedOrMismatchedDividersAreIgnored() throws Exception {
        prefs.put(WorkspaceLayout.SPLIT_PREFIX + "HistoryTab.0", "0.2,0.3,0.4"); // 2 panes need 1 divider
        prefs.put(WorkspaceLayout.SPLIT_PREFIX + "IssuesTab.0", "abc");          // not a number
        prefs.put(WorkspaceLayout.SPLIT_PREFIX + "LoggerTab.0", "1.5");          // outside 0..1
        WorkspaceLayout layout = new WorkspaceLayout(prefs, () -> SCREENS);
        TabPane window = fx(WorkspaceLayoutUiTest::buildMainWindow);
        double history = fx(() -> divider(window, "Traffic", "HistoryTab"));
        double issues = fx(() -> divider(window, "Analysis", "IssuesTab"));
        double logger = fx(() -> divider(window, "Recon", "LoggerTab"));
        fx(() -> {
            layout.restoreTabs(window);
            return null;
        });
        assertEquals(history, fx(() -> divider(window, "Traffic", "HistoryTab")), 1e-9);
        assertEquals(issues, fx(() -> divider(window, "Analysis", "IssuesTab")), 1e-9);
        assertEquals(logger, fx(() -> divider(window, "Recon", "LoggerTab")), 1e-9);
    }

    // ---- yardımcılar ----

    /** MainApp.start()'taki beş üst grubun aynısı (aynı başlıklar ve groupTab), gerçek sekme sınıflarıyla. */
    private static TabPane buildMainWindow() {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        Tab traffic = MainApp.groupTab("Traffic", "#58a6ff",
                new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry, noEntry, noEntry,
                        () -> { }, noEntry),
                new InterceptTab(engine, noText),
                new WebSocketTab(engine));
        Tab attack = MainApp.groupTab("Attack", "#f85149",
                new Tab("Requester", new BorderPane()), new Tab("Fuzzer", new BorderPane()),
                new TokenAnalyzerTab(engine), new AccessControlTab(engine));
        Tab recon = MainApp.groupTab("Recon", "#3fb950",
                new SiteMapTab(noEntry, noEntry, noEntry, noEntry, engine.scope, () -> { }),
                new CrawlerTab(engine, noEntry),
                new NotebookTab(Notebook.loadOrCreate(tmp.resolve("notebook.txt")), noEntry),
                new LoggerTab(Annotations.loadOrCreate(tmp.resolve("annotations.txt")), noEntry, noEntry));
        Tab analysis = MainApp.groupTab("Analysis", "#d6a622",
                new InspectorTab(), new DecoderTab(), new DiffTab(), new JwtTab(noText), new IssuesTab(),
                new GraphQlTab(engine, tmp.resolve("graphql-layout"), noEntry, noEntry));
        Tab config = MainApp.groupTab("Config", "#9ea1aa",
                new ScopeTab(engine.scope), new RewriteRulesTab(engine.rewriteRules),
                new SessionRulesTab(engine.sessionRules, engine.upstream), new ExtensionsTab(engine.extensions),
                new OobTab(new AtomicReference<>(new OobServer("oob.test", 0, 0, "127.0.0.1")), "127.0.0.1"),
                new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        TabPane window = new TabPane();
        window.getTabs().addAll(traffic, attack, recon, analysis, config);
        return window;
    }

    private static Tab group(TabPane window, String key) {
        return window.getTabs().stream().filter(t -> key.equals(WorkspaceLayout.keyOf(t))).findFirst()
                .orElseThrow(() -> new AssertionError("no group " + key));
    }

    private static Tab leaf(Tab group, String key) {
        return tabsOf(group).getTabs().stream().filter(t -> key.equals(WorkspaceLayout.keyOf(t))).findFirst()
                .orElseThrow(() -> new AssertionError("no tab " + key));
    }

    private static TabPane tabsOf(Tab group) {
        return (TabPane) group.getContent();
    }

    private static SplitPane splitOf(Tab leaf) {
        return WorkspaceLayout.splitsOf(leaf.getContent()).get(0);
    }

    private static double divider(TabPane window, String groupKey, String leafKey) {
        return splitOf(leaf(group(window, groupKey), leafKey)).getDividerPositions()[0];
    }

    private static String selectedGroupKey(TabPane window) {
        return WorkspaceLayout.keyOf(window.getSelectionModel().getSelectedItem());
    }

    private static String selectedLeafKey(TabPane window) {
        return selectedLeafKey(window.getSelectionModel().getSelectedItem());
    }

    private static String selectedLeafKey(Tab group) {
        return WorkspaceLayout.keyOf(tabsOf(group).getSelectionModel().getSelectedItem());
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
}
