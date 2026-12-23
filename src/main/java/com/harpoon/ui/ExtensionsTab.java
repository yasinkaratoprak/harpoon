package com.harpoon.ui;

import com.harpoon.core.ExtensionContext;
import com.harpoon.core.ExtensionHealth;
import com.harpoon.core.ExtensionManager;
import com.harpoon.core.HookExecutor;
import com.harpoon.core.ScriptCompiler;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.util.Duration;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Çalışma anında derlenip yüklenen ({@link ScriptCompiler}) eklentileri yönetme arayüzü: yükle, şablon oluştur,
 * etkinleştir/pasifleştir, yetenek onayla, diskte değişmiş bir dosyayı yeniden onayla, kaldır. Her eklentinin
 * durumu (çalışıyor / devre dışı / karantinada / diskte değişti), manifest durumu, onaylı yetenekleri, son hatası
 * ve hook metrikleri gösterilir. Gerçek mantık {@link ExtensionManager}'dadır; bu sekme ince bir JavaFX katmanıdır.
 */
final class ExtensionsTab extends Tab {

    private final ExtensionManager manager;
    private final ObservableList<ExtensionManager.Info> items = FXCollections.observableArrayList();
    private final TableView<ExtensionManager.Info> table = new TableView<>(items);
    private final Label banner = new Label();
    private final Button toggle = new Button("Disable");
    private final Button approve = new Button("Approve capabilities…");
    private final Button reapprove = new Button("Re-approve changed file");
    private final Button errors = new Button("Errors…");
    private final Button remove = new Button("Remove");
    /** Arka planda bir etkinleştirme (gerekirse derleme) sürüyor; Enable ikinci kez basılamaz. */
    private boolean enabling;

    ExtensionsTab(ExtensionManager manager) {
        super("Extensions");
        this.manager = manager;
        setClosable(false);

        Label warning = new Label("⚠ Extensions run without a sandbox and have ALL of the application's privileges. "
                + "Only load code you wrote yourself or fully trust. Capability approval is a permission convention "
                + "of Harpoon's API, not isolation.");
        warning.setWrapText(true);
        warning.getStyleClass().add("warning-banner");
        warning.setPadding(new Insets(8));

        banner.setWrapText(true);
        banner.getStyleClass().add("warning-banner");
        banner.setPadding(new Insets(8));
        banner.setVisible(false);
        banner.setManaged(false);

        Button loadButton = new Button("Load (select .java file)");
        loadButton.getStyleClass().add("button-primary");
        loadButton.setOnAction(a -> onLoad());
        Button templateButton = new Button("Generate template");
        templateButton.setOnAction(a -> onTemplate(false));
        Button templateV2Button = new Button("Generate v2 template");
        templateV2Button.setOnAction(a -> onTemplate(true));
        toggle.setOnAction(a -> onToggle());
        approve.setOnAction(a -> onApprove());
        reapprove.setOnAction(a -> onReapprove());
        errors.setOnAction(a -> {
            ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
            if (i != null) {
                showErrors(i);
            }
        });
        remove.setOnAction(a -> {
            ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
            if (i != null) {
                manager.remove(i.name());
                reload();
            }
        });
        FlowPane buttonBar = new FlowPane(8, 6, loadButton, templateButton, templateV2Button, toggle, approve,
                reapprove, errors, remove);
        for (javafx.scene.Node n : buttonBar.getChildren()) {
            ((Region) n).setMinWidth(Region.USE_PREF_SIZE);
        }
        buttonBar.setAlignment(Pos.CENTER_LEFT);
        buttonBar.setPadding(new Insets(0, 8, 8, 8));

        table.getColumns().add(column("Name", 170, ExtensionManager.Info::name));
        table.getColumns().add(column("API", 45, i -> "v" + i.apiVersion()));
        table.getColumns().add(column("State", 150, ExtensionsTab::stateText));
        table.getColumns().add(column("Capabilities", 200, ExtensionsTab::capabilitiesText));
        table.getColumns().add(column("Manifest", 230, ExtensionManager.Info::manifestStatus));
        table.getColumns().add(column("Hooks", 190, i -> metricsText(i.metrics())));
        table.getColumns().add(column("Last error", 320, ExtensionManager.Info::lastError));
        table.getColumns().add(column("Source file", 320, i -> String.valueOf(i.sourceFile())));
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        Ui.sortable(table, items);     // the refresh below would undo a sort of the plain list every second
        table.setPlaceholder(Ui.placeholder("No extensions loaded yet. Click 'Generate template' or 'Load' to add one."));
        table.getSelectionModel().selectedItemProperty().addListener((o, was, now) -> updateButtons());
        VBox.setVgrow(table, Priority.ALWAYS);

        VBox top = new VBox(4, warning, banner, buttonBar);
        BorderPane root = new BorderPane(table);
        root.setTop(top);
        BorderPane.setMargin(table, new Insets(0, 8, 8, 8));
        setContent(root);

        reload();

        // Durum, sayaçlar ve arka plandaki manifest geri yüklemesi başka iş parçacıklarında değişir;
        // UI'yi kabaca 1 sn'de bir senkronize et (seçim korunur).
        Timeline sync = new Timeline(new KeyFrame(Duration.seconds(1), e -> reload()));
        sync.setCycleCount(Timeline.INDEFINITE);
        sync.play();
    }

    static String stateText(ExtensionManager.Info i) {
        return switch (i.state()) {
            case RUNNING -> "● Running";
            case DISABLED -> "○ Disabled";
            case QUARANTINED -> "⛔ Quarantined";
            case CHANGED_ON_DISK -> "⚠ Changed on disk";
            case NEEDS_APPROVAL -> "⚠ Needs approval";
            case MISSING -> "⚠ File missing";
            case FAILED_TO_LOAD -> "✖ Failed to load";
        };
    }

    private static String capabilitiesText(ExtensionManager.Info i) {
        if (i.requested().isEmpty() && i.approved().isEmpty()) {
            return i.apiVersion() < 2 ? "(none, v1 API)" : "(none requested)";
        }
        List<String> parts = new ArrayList<>();
        for (ExtensionContext.Capability c : ExtensionContext.Capability.values()) {
            if (i.approved().contains(c)) {
                parts.add(c.name() + " ✓");
            } else if (i.requested().contains(c)) {
                parts.add(c.name() + " (denied)");
            }
        }
        return String.join(", ", parts);
    }

    private static String metricsText(HookExecutor.Metrics m) {
        return m.calls() + " calls, " + m.timeouts() + " timeouts, " + m.rejected() + " rejected, queue " + m.queued()
                + ", max " + m.maxMillis() + " ms";
    }

    private void updateButtons() {
        ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
        boolean loaded = i != null && switch (i.state()) {
            case RUNNING, DISABLED, QUARANTINED -> true;
            default -> false;
        };
        // DISABLED / QUARANTINED, projeyle derlenmeden açılmış bir girdi de olabilir: Enable onu yükler.
        toggle.setDisable(!loaded || enabling);
        toggle.setText(i == null ? "Disable" : i.state() == ExtensionManager.State.QUARANTINED ? "Re-enable"
                : i.state() == ExtensionManager.State.RUNNING ? "Disable" : "Enable");
        approve.setDisable(!loaded || i.requested().isEmpty());
        // "Re-approve" is only true for a file that was approved before; one that never was is approved for the first time.
        reapprove.setText(i != null && i.state() == ExtensionManager.State.NEEDS_APPROVAL ? "Approve file"
                : "Re-approve changed file");
        reapprove.setDisable(i == null || !(i.state() == ExtensionManager.State.CHANGED_ON_DISK
                || i.state() == ExtensionManager.State.NEEDS_APPROVAL
                || i.state() == ExtensionManager.State.FAILED_TO_LOAD));
        errors.setDisable(!loaded);
        remove.setDisable(i == null);
    }

    private void onToggle() {
        ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
        if (i == null || enabling) {
            return;
        }
        String name = i.name();
        if (i.state() == ExtensionManager.State.RUNNING) {
            manager.setEnabled(name, false);
            reload();
            return;
        }
        // Karantinadaki bir eklentide bu "Re-enable" olur; setEnabled(true) sayacı sıfırlar. Projeyle devre dışı
        // açılan bir eklenti henüz derlenmemiştir: etkinleştirmek derleme demektir, FX thread'i donmasın.
        enabling = true;
        updateButtons();
        java.util.concurrent.CompletableFuture.runAsync(() -> manager.setEnabled(name, true))
                .whenComplete((ok, err) -> javafx.application.Platform.runLater(() -> {
                    enabling = false;
                    reload();
                    if (err != null) {
                        Throwable cause = err.getCause() != null ? err.getCause() : err;
                        showErrorAlert("Failed to enable extension", cause.getMessage() == null ? cause.toString()
                                : cause.getMessage());
                        return;
                    }
                    // Dosya açılıştan beri değiştiyse ya da derlenemediyse eklenti yüklenmez: nedenini söyle.
                    items.stream().filter(x -> x.name().equals(name)).findFirst()
                            .filter(x -> switch (x.state()) {
                                case CHANGED_ON_DISK, NEEDS_APPROVAL, MISSING, FAILED_TO_LOAD -> true;
                                default -> false;
                            })
                            .ifPresent(x -> showErrorAlert("Extension not enabled", stateText(x) + ": "
                                    + x.manifestStatus()));
                }));
    }

    private void onApprove() {
        ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
        if (i == null || i.requested().isEmpty()) {
            return;
        }
        Dialog<Set<ExtensionContext.Capability>> dialog = new Dialog<>();
        dialog.setTitle("Approve capabilities");
        dialog.setHeaderText("\"" + i.name() + "\" asks for these capabilities. Each stays denied until you tick it.");
        VBox box = new VBox(6);
        List<CheckBox> boxes = new ArrayList<>();
        for (ExtensionContext.Capability c : i.requested()) {
            CheckBox cb = new CheckBox(c.name() + " — " + describe(c));
            cb.setUserData(c);
            cb.setSelected(i.approved().contains(c));
            boxes.add(cb);
            box.getChildren().add(cb);
        }
        box.setPadding(new Insets(8));
        dialog.getDialogPane().setContent(box);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        dialog.setResultConverter(b -> {
            if (b != ButtonType.OK) {
                return null;
            }
            Set<ExtensionContext.Capability> chosen = EnumSet.noneOf(ExtensionContext.Capability.class);
            for (CheckBox cb : boxes) {
                if (cb.isSelected()) {
                    chosen.add((ExtensionContext.Capability) cb.getUserData());
                }
            }
            return chosen;
        });
        if (ownerWindow() != null) {
            dialog.initOwner(ownerWindow());
        }
        Ui.styleDialog(dialog);
        dialog.showAndWait().ifPresent(chosen -> {
            manager.approveCapabilities(i.name(), chosen);
            reload();
        });
    }

    private static String describe(ExtensionContext.Capability c) {
        return switch (c) {
            case ADD_ISSUE -> "report findings to the Issues tab";
            case READ_SCOPE -> "ask whether a host is in the target scope";
        };
    }

    private void onReapprove() {
        ExtensionManager.Info i = table.getSelectionModel().getSelectedItem();
        if (i == null) {
            return;
        }
        // Say what is actually the case: never approved here, changed since the approval, or failed to load.
        String why = switch (i.state()) {
            case NEEDS_APPROVAL -> "It was never approved on this computer (the project's extension list came with "
                    + "the project folder).";
            case CHANGED_ON_DISK -> "The file changed since you approved it.";
            default -> "It did not load last time.";
        };
        Alert confirm = Ui.alert(Alert.AlertType.CONFIRMATION, "Load the CURRENT content of " + i.sourceFile()
                + " and enable it? " + why + " Extensions run with your privileges. Capabilities must be approved "
                + "again.", ButtonType.OK, ButtonType.CANCEL);
        confirm.setHeaderText(i.state() == ExtensionManager.State.NEEDS_APPROVAL ? "Approve extension code"
                : "Re-approve changed extension code");
        if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
            return;
        }
        String name = i.name();
        java.util.concurrent.CompletableFuture.runAsync(() -> {
            try {
                manager.reapprove(name);
            } catch (Exception e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((ok, err) -> javafx.application.Platform.runLater(() -> {
            reload();
            if (err != null) {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                showErrorAlert("Failed to load extension", cause.getMessage() == null ? cause.toString() : cause.getMessage());
            }
        }));
    }

    private void onLoad() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select extension .java file");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Java file", "*.java"));
        File file = chooser.showOpenDialog(ownerWindow());
        if (file == null) {
            return;
        }
        // javac başlatma/derleme 1-3 sn sürebilir; FX thread'i donmasın diye arka planda yapılır.
        java.util.concurrent.CompletableFuture.runAsync(() -> {
            try {
                manager.load(file.toPath());
            } catch (Exception e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        }).whenComplete((ok, err) -> javafx.application.Platform.runLater(() -> {
            if (err == null) {
                reload();
                return;
            }
            Throwable cause = err.getCause() != null ? err.getCause() : err;
            showErrorAlert("Failed to load extension", cause.getMessage() == null ? cause.toString() : cause.getMessage());
        }));
    }

    private void onTemplate(boolean v2) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Where should the template .java file be saved?");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Java file", "*.java"));
        chooser.setInitialFileName(v2 ? "ExampleExtensionV2.java" : "ExampleExtension.java");
        File file = chooser.showSaveDialog(ownerWindow());
        if (file == null) {
            return;
        }
        try {
            Files.writeString(file.toPath(), v2 ? ScriptCompiler.templateSourceV2() : ScriptCompiler.templateSource(),
                    StandardCharsets.UTF_8);
            Alert info = Ui.alert(Alert.AlertType.INFORMATION,
                    "File written: " + file.getAbsolutePath() + ". Edit it and click 'Load'.");
            info.setTitle("Template created");
            info.setHeaderText(null);
            info.showAndWait();
        } catch (Exception e) {
            showErrorAlert("Failed to write template", e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }

    private javafx.stage.Window ownerWindow() {
        return (getTabPane() == null || getTabPane().getScene() == null) ? null : getTabPane().getScene().getWindow();
    }

    /** Derleyici/yükleme hatasının tam metnini okunabilir kılan büyük, genişletilebilir bir Alert. */
    private static void showErrorAlert(String title, String message) {
        Alert alert = Ui.alert(Alert.AlertType.ERROR, "Extension failed to compile/load.");
        alert.setTitle(title);
        alert.setHeaderText(title);
        alert.setResizable(true);
        TextArea detail = Ui.mono(false);
        detail.setText(message);
        detail.setWrapText(true);
        detail.setPrefSize(640, 360);
        alert.getDialogPane().setExpandableContent(detail);
        alert.getDialogPane().setExpanded(true);
        alert.showAndWait();
    }

    /** Listeyi yöneticiden tazeler; seçili eklenti seçili kalır. */
    void reload() {
        ExtensionManager.Info sel = table.getSelectionModel().getSelectedItem();
        List<ExtensionManager.Info> now = manager.infos();
        items.setAll(now);
        if (sel != null) {
            for (ExtensionManager.Info i : items) {
                if (i.name().equals(sel.name())) {
                    table.getSelectionModel().select(i);
                    break;
                }
            }
        }
        updateBanner(now);
        updateButtons();
    }

    /** Karantinadaki ve diskte değişmiş eklentileri üstte gösterir; hiç yoksa banner gizlenir. */
    private void updateBanner(List<ExtensionManager.Info> now) {
        List<String> parts = new ArrayList<>();
        String quarantined = now.stream().filter(i -> i.state() == ExtensionManager.State.QUARANTINED)
                .map(ExtensionManager.Info::name).collect(Collectors.joining(", "));
        if (!quarantined.isEmpty()) {
            parts.add("⛔ Quarantined after repeated hook failures or timeouts: " + quarantined
                    + ". Their hooks no longer run; select one and click 'Re-enable' to resume.");
        }
        String changed = now.stream().filter(i -> i.state() == ExtensionManager.State.CHANGED_ON_DISK)
                .map(ExtensionManager.Info::name).collect(Collectors.joining(", "));
        if (!changed.isEmpty()) {
            parts.add("⚠ Changed since approval, not loaded: " + changed + ". Review the file, then 'Re-approve'.");
        }
        String unapproved = now.stream().filter(i -> i.state() == ExtensionManager.State.NEEDS_APPROVAL)
                .map(ExtensionManager.Info::name).collect(Collectors.joining(", "));
        if (!unapproved.isEmpty()) {
            parts.add("⚠ This project lists extensions that were never approved on this computer, not loaded: "
                    + unapproved + ". Extensions run with your privileges: review the file, then 'Approve file'.");
        }
        banner.setText(String.join("\n", parts));
        banner.setVisible(!parts.isEmpty());
        banner.setManaged(!parts.isEmpty());
    }

    /** Eklentinin son hatalarını (en yeni önce) kopyalanabilir bir metin alanında gösterir. */
    private void showErrors(ExtensionManager.Info i) {
        ExtensionHealth.Snapshot s = manager.health(i.name());
        StringBuilder sb = new StringBuilder();
        for (ExtensionHealth.Error e : s.recent()) {
            sb.append(e.at()).append("  ").append(e.hook().label()).append("  ").append(e.durationMillis())
                    .append(" ms  flow ").append(e.flowId()).append("  ").append(e.summary()).append('\n');
            sb.append(e.stackTrace()).append('\n');
        }
        String text = sb.toString();

        Label header = new Label(s.totalErrors() == 0
                ? "No errors recorded for this extension."
                : "Showing the last " + s.recent().size() + " of " + s.totalErrors()
                        + " error(s), newest first. Stack traces contain no request/response bodies.");
        header.setWrapText(true);

        TextArea area = Ui.mono(false);
        area.setText(text);
        area.setPrefSize(760, 440);
        VBox.setVgrow(area, Priority.ALWAYS);

        Button copy = new Button("Copy to clipboard");
        copy.setOnAction(a -> Ui.copyToClipboard(text));

        VBox box = new VBox(8, header, copy, area);
        box.setPadding(new Insets(12));

        Dialog<Void> dialog = new Dialog<>();
        dialog.setTitle("Errors: " + i.name());
        dialog.setHeaderText(null);
        dialog.getDialogPane().setContent(box);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dialog.setResizable(true);
        javafx.stage.Window owner = ownerWindow();
        if (owner != null) {
            dialog.initOwner(owner);
        }
        Ui.styleDialog(dialog);
        dialog.showAndWait();
    }

    private static TableColumn<ExtensionManager.Info, String> column(String title, double width,
            Function<ExtensionManager.Info, String> f) {
        TableColumn<ExtensionManager.Info, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
