package com.harpoon.ui;

import com.harpoon.core.TextDiff;
import com.harpoon.core.TextDiff.Line;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;

/** İki metni (A ve B) satır satır (Unified veya Side-by-Side) ve kelime/karakter bazlı karşılaştırır. */
final class DiffTab extends Tab {

    private final TextArea a = Ui.mono(true);
    private final TextArea b = Ui.mono(true);
    private final ListView<Line> unifiedView = new ListView<>();
    private final ListView<Line> sideLeftView = new ListView<>();
    private final ListView<Line> sideRightView = new ListView<>();
    private final SplitPane sideBySidePane;
    private final CheckBox inlineDiffCheck = new CheckBox("Highlight inline word diff ⟪…⟫");
    private final Label summary = new Label();
    private final Button compare = new Button("Compare");
    private String rawA = "";
    private String rawB = "";
    private boolean suppressListener;

    DiffTab() {
        super("Diff");
        setClosable(false);

        a.textProperty().addListener((obs, old, now) -> {
            if (!suppressListener) {
                rawA = now == null ? "" : now;
            }
        });
        b.textProperty().addListener((obs, old, now) -> {
            if (!suppressListener) {
                rawB = now == null ? "" : now;
            }
        });

        compare.getStyleClass().add("button-primary");
        compare.setOnAction(e -> runDiff());
        Button swap = new Button("A ↔ B");
        swap.setOnAction(e -> {
            String tmp = rawA;
            setA(rawB);
            setB(tmp);
            runDiff();
        });
        Button clear = new Button("Clear");
        clear.setOnAction(e -> {
            suppressListener = true;
            rawA = "";
            rawB = "";
            show(a, "");
            show(b, "");
            suppressListener = false;
            unifiedView.getItems().clear();
            sideLeftView.getItems().clear();
            sideRightView.getItems().clear();
            diffGeneration.incrementAndGet();       // a comparison still running must not fill the view again
            compare.setDisable(false);
            summary.setText("");
        });

        ToggleGroup modeGroup = new ToggleGroup();
        ToggleButton unifiedBtn = new ToggleButton("Unified");
        ToggleButton sideBtn = new ToggleButton("Side-by-Side");
        unifiedBtn.setToggleGroup(modeGroup);
        sideBtn.setToggleGroup(modeGroup);
        unifiedBtn.setSelected(true);

        inlineDiffCheck.setSelected(true);
        inlineDiffCheck.setOnAction(e -> runDiff());

        HBox bar = new HBox(8, compare, swap, clear, new Label("View:"), unifiedBtn, sideBtn, inlineDiffCheck, summary);
        bar.setPadding(new Insets(6));
        bar.setAlignment(Pos.CENTER_LEFT);

        SplitPane inputs = new SplitPane(titled("A", a), titled("B", b));
        inputs.setOrientation(Orientation.HORIZONTAL);

        unifiedView.setCellFactory(v -> new DiffCell(true));
        sideLeftView.setCellFactory(v -> new DiffCell(false));
        sideRightView.setCellFactory(v -> new DiffCell(false));
        unifiedView.setPlaceholder(Ui.placeholder("Click 'Compare' to view differences between A and B."));
        sideLeftView.setPlaceholder(Ui.placeholder("Left (A) diff"));
        sideRightView.setPlaceholder(Ui.placeholder("Right (B) diff"));

        sideLeftView.getSelectionModel().selectedIndexProperty().addListener((obs, old, idx) -> {
            int i = idx.intValue();
            if (i >= 0 && i < sideRightView.getItems().size()
                    && sideRightView.getSelectionModel().getSelectedIndex() != i) {
                sideRightView.getSelectionModel().select(i);
                sideRightView.scrollTo(i);
            }
        });
        sideRightView.getSelectionModel().selectedIndexProperty().addListener((obs, old, idx) -> {
            int i = idx.intValue();
            if (i >= 0 && i < sideLeftView.getItems().size()
                    && sideLeftView.getSelectionModel().getSelectedIndex() != i) {
                sideLeftView.getSelectionModel().select(i);
                sideLeftView.scrollTo(i);
            }
        });

        VBox leftBox = new VBox(2, new Label("A (Removed / Baseline)"), sideLeftView);
        VBox rightBox = new VBox(2, new Label("B (Added / Modified)"), sideRightView);
        VBox.setVgrow(sideLeftView, Priority.ALWAYS);
        VBox.setVgrow(sideRightView, Priority.ALWAYS);
        sideBySidePane = new SplitPane(leftBox, rightBox);
        sideBySidePane.setOrientation(Orientation.HORIZONTAL);
        sideBySidePane.setVisible(false);
        sideBySidePane.setManaged(false);

        modeGroup.selectedToggleProperty().addListener((obs, old, now) -> {
            if (now == null) {
                old.setSelected(true);
                return;
            }
            boolean showSide = now == sideBtn;
            unifiedView.setVisible(!showSide);
            unifiedView.setManaged(!showSide);
            sideBySidePane.setVisible(showSide);
            sideBySidePane.setManaged(showSide);
        });

        StackPane diffStack = new StackPane(unifiedView, sideBySidePane);
        VBox diffBox = new VBox(2, new Label("Diff (green: added in B, red: removed from A)"), diffStack);
        VBox.setVgrow(diffStack, Priority.ALWAYS);
        diffBox.setPadding(new Insets(4));

        SplitPane main = new SplitPane(inputs, diffBox);
        main.setOrientation(Orientation.VERTICAL);
        main.setDividerPositions(0.45);

        BorderPane root = new BorderPane(main);
        root.setTop(bar);
        setContent(root);
    }

    /** Dışarıdan A ya da B kutusuna metin yükler (görünüm kırpılsa bile karşılaştırma tam metinle yapılır). */
    void setA(String text) {
        rawA = text == null ? "" : text;
        suppressListener = true;
        show(a, rawA);
        suppressListener = false;
    }

    void setB(String text) {
        rawB = text == null ? "" : text;
        suppressListener = true;
        show(b, rawB);
        suppressListener = false;
    }

    /** A shortened text is read-only: an edit of it would replace the full text that is compared. */
    private static void show(TextArea box, String text) {
        String shown = Ui.clip(text);
        box.setText(shown);
        box.setEditable(shown.equals(text));
    }

    /** Load an experiment pair and reuse the existing background diff implementation. */
    void compareTexts(String left, String right) {
        setA(left); setB(right); runDiff();
    }

    /** Son başlatılan diff'in sıra numarası; eski (geç kalmış) sonuçlar arayüze yazılmaz. */
    private final java.util.concurrent.atomic.AtomicLong diffGeneration = new java.util.concurrent.atomic.AtomicLong();

    private record DiffResult(List<Line> unified, List<Line> left, List<Line> right, long added, long removed) {
    }

    private void runDiff() {
        long generation = diffGeneration.incrementAndGet();
        String textA = rawA;
        String textB = rawB;
        boolean markInline = inlineDiffCheck.isSelected();
        compare.setDisable(true);
        summary.setText("Comparing…");
        // Büyük yanıtlarda Myers diff saniyelerce sürebilir; FX thread'ini bloklamamak için arka planda hesaplanır.
        java.util.concurrent.CompletableFuture
                .supplyAsync(() -> computeDiff(textA, textB, markInline))
                .whenComplete((result, err) -> javafx.application.Platform.runLater(() -> {
                    if (generation != diffGeneration.get()) {
                        return;
                    }
                    compare.setDisable(false);
                    if (err != null) {
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        summary.setText("Diff failed: " + Ui.message(cause));
                        return;
                    }
                    unifiedView.getItems().setAll(result.unified());
                    sideLeftView.getItems().setAll(result.left());
                    sideRightView.getItems().setAll(result.right());
                    summary.setText(result.added() + " added, " + result.removed() + " removed lines");
                }));
    }

    private static DiffResult computeDiff(String textA, String textB, boolean markInline) {
        List<Line> rawLines = TextDiff.diff(textA, textB);
        List<Line> unified = markInline ? annotateInlineDiffs(rawLines) : rawLines;

        List<Line> left = new ArrayList<>();
        List<Line> right = new ArrayList<>();
        int i = 0;
        while (i < unified.size()) {
            Line cur = unified.get(i);
            if (cur.kind() == TextDiff.Kind.SAME) {
                left.add(cur);
                right.add(cur);
                i++;
            } else if (cur.kind() == TextDiff.Kind.REMOVED
                    && i + 1 < unified.size()
                    && unified.get(i + 1).kind() == TextDiff.Kind.ADDED) {
                left.add(cur);
                right.add(unified.get(i + 1));
                i += 2;
            } else if (cur.kind() == TextDiff.Kind.REMOVED) {
                left.add(cur);
                right.add(new Line(TextDiff.Kind.SAME, ""));
                i++;
            } else {
                left.add(new Line(TextDiff.Kind.SAME, ""));
                right.add(cur);
                i++;
            }
        }

        long added = rawLines.stream().filter(l -> l.kind() == TextDiff.Kind.ADDED).count();
        long removed = rawLines.stream().filter(l -> l.kind() == TextDiff.Kind.REMOVED).count();
        return new DiffResult(unified, left, right, added, removed);
    }

    /** Ardışık REMOVED + ADDED satır çiftlerinde değişen orta bölgeyi ⟪...⟫ ile işaretler. */
    private static List<Line> annotateInlineDiffs(List<Line> lines) {
        List<Line> out = new ArrayList<>(lines.size());
        int i = 0;
        while (i < lines.size()) {
            Line cur = lines.get(i);
            if (cur.kind() == TextDiff.Kind.REMOVED
                    && i + 1 < lines.size()
                    && lines.get(i + 1).kind() == TextDiff.Kind.ADDED) {
                Line next = lines.get(i + 1);
                String[] marked = highlightInlineSpan(cur.text(), next.text());
                out.add(new Line(TextDiff.Kind.REMOVED, marked[0]));
                out.add(new Line(TextDiff.Kind.ADDED, marked[1]));
                i += 2;
            } else {
                out.add(cur);
                i++;
            }
        }
        return out;
    }

    private static String[] highlightInlineSpan(String s1, String s2) {
        int minLen = Math.min(s1.length(), s2.length());
        int prefix = 0;
        while (prefix < minLen && s1.charAt(prefix) == s2.charAt(prefix)) {
            prefix++;
        }
        int suffix = 0;
        while (suffix < (minLen - prefix)
                && s1.charAt(s1.length() - 1 - suffix) == s2.charAt(s2.length() - 1 - suffix)) {
            suffix++;
        }
        if (prefix == 0 && suffix == 0) {
            return new String[]{s1, s2};
        }
        String m1 = s1.substring(0, prefix) + "⟪" + s1.substring(prefix, s1.length() - suffix) + "⟫"
                + s1.substring(s1.length() - suffix);
        String m2 = s2.substring(0, prefix) + "⟪" + s2.substring(prefix, s2.length() - suffix) + "⟫"
                + s2.substring(s2.length() - suffix);
        return new String[]{m1, m2};
    }

    private static VBox titled(String title, TextArea area) {
        VBox.setVgrow(area, Priority.ALWAYS);
        VBox box = new VBox(2, new Label(title), area);
        box.setPadding(new Insets(4));
        return box;
    }

    private static final class DiffCell extends ListCell<Line> {
        private final boolean showPrefix;

        DiffCell(boolean showPrefix) {
            this.showPrefix = showPrefix;
            getStyleClass().add("mono-area");
        }

        @Override
        protected void updateItem(Line item, boolean empty) {
            super.updateItem(item, empty);
            getStyleClass().removeAll("diff-added", "diff-removed");
            if (empty || item == null) {
                setText(null);
                return;
            }
            String prefix = !showPrefix ? "" : switch (item.kind()) {
                case ADDED -> "+ ";
                case REMOVED -> "- ";
                case SAME -> "  ";
            };
            setText(prefix + item.text());
            switch (item.kind()) {
                case ADDED -> getStyleClass().add("diff-added");
                case REMOVED -> getStyleClass().add("diff-removed");
                case SAME -> {
                }
            }
        }
    }
}
