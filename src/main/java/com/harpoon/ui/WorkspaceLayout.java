package com.harpoon.ui;

import javafx.geometry.Point2D;
import javafx.geometry.Rectangle2D;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TitledPane;
import javafx.stage.Screen;
import javafx.stage.Stage;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;
import java.util.stream.Collectors;

/**
 * Çalışma alanı düzeni: pencere konumu ve boyutu, seçili üst grup ile sekme, SplitPane bölme oranları.
 * Tercihler Theme ile aynı Preferences düğümünde ({@code com/harpoon}) tutulur. Kapanışta {@link #save}
 * çağrılır; açılışta arayüz kurulduktan sonra {@link #restoreTabs} ve {@link #restoreWindow} çağrılır.
 * Kayıt eksik ya da geçersizse (ekran değişti, sekme kalktı) varsayılan düzen sessizce kalır.
 */
final class WorkspaceLayout {

    /** Üst grup ve sekmelerin kararlı adı; başlıklar rozet alabildiği ("Traffic (1)") için kullanılmaz. */
    static final String KEY = "workspaceKey";

    /** MainApp'in pencere alt sınırı; MainApp de bu sabitleri kullanır. */
    static final double MIN_WIDTH = 960;
    static final double MIN_HEIGHT = 600;

    static final String WINDOW_X = "layout.window.x";
    static final String WINDOW_Y = "layout.window.y";
    static final String WINDOW_WIDTH = "layout.window.width";
    static final String WINDOW_HEIGHT = "layout.window.height";
    static final String SELECTED_GROUP = "layout.selectedGroup";
    static final String SELECTED_TAB = "layout.selectedTab";
    static final String SPLIT_PREFIX = "layout.split.";

    /** Pencerenin bu kadarlık köşesi (başlık çubuğu tutamağı) bir ekranda görünmüyorsa konum sıfırlanır. */
    private static final double GRAB_WIDTH = 120;
    private static final double GRAB_HEIGHT = 60;

    /** Kayıtlı pencere ölçüsü; kayıt yoksa alanlar NaN olur. */
    record WindowBounds(double x, double y, double width, double height) {
    }

    /** Uygulanacak ölçü. {@code position} null ise konum verilmez; JavaFX pencereyi ekranın ortasına koyar. */
    record Placement(double width, double height, Point2D position) {
    }

    private final Preferences prefs;
    private final Supplier<List<Rectangle2D>> screens;

    /** @param screens ekranların görünür alanları; ilk eleman birincil ekran olmalıdır */
    WorkspaceLayout(Preferences prefs, Supplier<List<Rectangle2D>> screens) {
        this.prefs = prefs;
        this.screens = screens;
    }

    /** Bağlı ekranların görünür alanları (menü çubuğu ve Dock hariç); birincil ekran önde. */
    static List<Rectangle2D> currentScreens() {
        Screen primary = Screen.getPrimary();
        List<Rectangle2D> out = new ArrayList<>();
        out.add(primary.getVisualBounds());
        for (Screen screen : Screen.getScreens()) {
            if (screen != primary) {
                out.add(screen.getVisualBounds());
            }
        }
        return out;
    }

    /** Kapanışta çağrılır (Application.stop). Kayıt yazılamazsa uygulama kapanışı etkilenmez. */
    void save(Stage stage, TabPane groups) {
        try {
            saveWindow(stage);
            Tab group = groups.getSelectionModel().getSelectedItem();
            if (group != null) {
                prefs.put(SELECTED_GROUP, keyOf(group));
                TabPane inner = innerOf(group);
                Tab leaf = inner == null ? null : inner.getSelectionModel().getSelectedItem();
                if (leaf != null) {
                    prefs.put(SELECTED_TAB, keyOf(leaf));
                } else {
                    prefs.remove(SELECTED_TAB);
                }
            }
            for (Tab leaf : leavesOf(groups)) {
                List<SplitPane> splits = splitsOf(leaf.getContent());
                for (int i = 0; i < splits.size(); i++) {
                    prefs.put(splitKey(leaf, i), encode(splits.get(i).getDividerPositions()));
                }
            }
            prefs.flush();
        } catch (RuntimeException | BackingStoreException ignored) {
            // kalıcılık kritik değil (Theme ile aynı)
        }
    }

    /** Açılışta, sekmeler kurulup eklendikten sonra çağrılır: bölme oranları ve seçili grup/sekme. */
    void restoreTabs(TabPane groups) {
        try {
            for (Tab leaf : leavesOf(groups)) {
                List<SplitPane> splits = splitsOf(leaf.getContent());
                for (int i = 0; i < splits.size(); i++) {
                    SplitPane split = splits.get(i);
                    String saved = prefs.get(splitKey(leaf, i), null);
                    String legacyKey = com.harpoon.core.LegacyNames.legacyTabKey(keyOf(leaf));
                    if (saved == null && legacyKey != null) {
                        saved = prefs.get(SPLIT_PREFIX + legacyKey + "." + i, null);
                    }
                    double[] positions = decode(saved);
                    if (positions != null && positions.length == split.getItems().size() - 1) {
                        split.setDividerPositions(positions);
                    }
                }
            }
            Tab group = find(groups.getTabs(), prefs.get(SELECTED_GROUP, null));
            if (group == null) {
                return;
            }
            groups.getSelectionModel().select(group);
            TabPane inner = innerOf(group);
            Tab leaf = inner == null ? null : find(inner.getTabs(), prefs.get(SELECTED_TAB, null));
            if (leaf != null) {
                inner.getSelectionModel().select(leaf);
            }
        } catch (RuntimeException ignored) {
            // bozuk ya da eski kayıt: varsayılan düzen kalır
        }
    }

    /** Açılışta, Scene bağlandıktan sonra ve show() çağrılmadan önce çağrılır. */
    void restoreWindow(Stage stage) {
        try {
            Placement placement = resolveWindow(savedWindow(), screens.get());
            if (placement == null) {
                return;
            }
            stage.setWidth(placement.width());
            stage.setHeight(placement.height());
            if (placement.position() != null) {
                stage.setX(placement.position().getX());
                stage.setY(placement.position().getY());
            }
        } catch (RuntimeException ignored) {
            // geçersiz kayıt: JavaFX varsayılanı (Scene boyutu, ekranın ortası)
        }
    }

    /**
     * Kayıtlı pencereyi şu anki ekranlara göre düzeltir. Boyut en az {@link #MIN_WIDTH}x{@link #MIN_HEIGHT}
     * olur ve seçilen ekrana sığdırılır. Pencerenin köşesi hiçbir ekranda görünmüyorsa konum null kalır
     * (JavaFX ortalar). Kayıt yoksa ya da geçersizse null döner.
     */
    static Placement resolveWindow(WindowBounds saved, List<Rectangle2D> screens) {
        if (saved == null || screens.isEmpty()) {
            return null;
        }
        if (!Double.isFinite(saved.x()) || !Double.isFinite(saved.y())
                || !Double.isFinite(saved.width()) || !Double.isFinite(saved.height())
                || saved.width() <= 0 || saved.height() <= 0) {
            return null;
        }
        Rectangle2D best = null;
        double bestArea = 0;
        for (Rectangle2D screen : screens) {
            double area = overlapArea(saved, screen);
            if (area > bestArea) {
                best = screen;
                bestArea = area;
            }
        }
        Rectangle2D reference = best != null ? best : screens.get(0);
        double width = Math.min(Math.max(saved.width(), MIN_WIDTH), reference.getWidth());
        double height = Math.min(Math.max(saved.height(), MIN_HEIGHT), reference.getHeight());
        if (best == null || !grabVisible(saved.x(), saved.y(), width, height, best)) {
            return new Placement(width, height, null);
        }
        double x = clamp(saved.x(), best.getMinX(), best.getMaxX() - width);
        double y = clamp(saved.y(), best.getMinY(), best.getMaxY() - height);
        return new Placement(width, height, new Point2D(x, y));
    }

    /**
     * Sekmenin kalıcı adı. Üst gruplar {@link MainApp} tarafından {@link #KEY} ile etiketlenir; düz
     * {@link Tab} olan Requester/Fuzzer başlıklarıyla, diğer sekmeler (HistoryTab ...) sınıf adıyla anılır.
     */
    static String keyOf(Tab tab) {
        Object explicit = tab.getProperties().get(KEY);
        if (explicit != null) {
            return explicit.toString();
        }
        if (tab.getClass() == Tab.class) {
            return tab.getText() == null ? "" : tab.getText();
        }
        return tab.getClass().getSimpleName();
    }

    /**
     * Sekme içeriğindeki SplitPane'ler, ağaç sırasıyla (ana bölme önce). İç TabPane'lere girilmez:
     * Requester ve Fuzzer kendi düzenlerini kullanır ve bu kapsamın dışındadır.
     */
    static List<SplitPane> splitsOf(Node root) {
        List<SplitPane> out = new ArrayList<>();
        collectSplits(root, out);
        return out;
    }

    private static void collectSplits(Node node, List<SplitPane> out) {
        if (node == null || node instanceof TabPane) {
            return;
        }
        if (node instanceof SplitPane split) {
            out.add(split);
            for (Node item : split.getItems()) {
                collectSplits(item, out);
            }
        } else if (node instanceof ScrollPane scroll) {
            collectSplits(scroll.getContent(), out);
        } else if (node instanceof TitledPane titled) {
            collectSplits(titled.getContent(), out);
        } else if (node instanceof Parent parent) {
            for (Node child : parent.getChildrenUnmodifiable()) {
                collectSplits(child, out);
            }
        }
    }

    private void saveWindow(Stage stage) {
        String[] keys = {WINDOW_X, WINDOW_Y, WINDOW_WIDTH, WINDOW_HEIGHT};
        double[] values = {stage.getX(), stage.getY(), stage.getWidth(), stage.getHeight()};
        for (int i = 0; i < keys.length; i++) {
            if (Double.isFinite(values[i])) {
                prefs.putDouble(keys[i], values[i]);
            } else {
                prefs.remove(keys[i]);
            }
        }
    }

    private WindowBounds savedWindow() {
        return new WindowBounds(prefs.getDouble(WINDOW_X, Double.NaN), prefs.getDouble(WINDOW_Y, Double.NaN),
                prefs.getDouble(WINDOW_WIDTH, Double.NaN), prefs.getDouble(WINDOW_HEIGHT, Double.NaN));
    }

    private static List<Tab> leavesOf(TabPane groups) {
        List<Tab> leaves = new ArrayList<>();
        for (Tab group : groups.getTabs()) {
            TabPane inner = innerOf(group);
            if (inner != null) {
                leaves.addAll(inner.getTabs());
            }
        }
        return leaves;
    }

    private static TabPane innerOf(Tab group) {
        return group.getContent() instanceof TabPane inner ? inner : null;
    }

    private static Tab find(List<Tab> tabs, String key) {
        if (key == null) {
            return null;
        }
        key = com.harpoon.core.LegacyNames.tabKey(key);
        for (Tab tab : tabs) {
            if (key.equals(keyOf(tab))) {
                return tab;
            }
        }
        return null;
    }

    private static String splitKey(Tab leaf, int index) {
        return SPLIT_PREFIX + keyOf(leaf) + "." + index;
    }

    private static String encode(double[] positions) {
        return Arrays.stream(positions).mapToObj(Double::toString).collect(Collectors.joining(","));
    }

    /** Geçersiz bir kayıt (sayı değil, 0..1 dışında) null döner; çağıran varsayılanı kullanır. */
    private static double[] decode(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            double[] positions = Arrays.stream(text.split(",")).mapToDouble(Double::parseDouble).toArray();
            for (double position : positions) {
                if (!(position >= 0 && position <= 1)) {
                    return null;
                }
            }
            return positions;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static double overlapArea(WindowBounds w, Rectangle2D s) {
        double width = Math.min(w.x() + w.width(), s.getMaxX()) - Math.max(w.x(), s.getMinX());
        double height = Math.min(w.y() + w.height(), s.getMaxY()) - Math.max(w.y(), s.getMinY());
        return width > 0 && height > 0 ? width * height : 0;
    }

    private static boolean grabVisible(double x, double y, double width, double height, Rectangle2D screen) {
        double visibleWidth = Math.min(x + width, screen.getMaxX()) - Math.max(x, screen.getMinX());
        double visibleHeight = Math.min(y + height, screen.getMaxY()) - Math.max(y, screen.getMinY());
        return visibleWidth >= Math.min(width, GRAB_WIDTH) && visibleHeight >= Math.min(height, GRAB_HEIGHT);
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(value, max));
    }
}
