package com.harpoon.ui;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.prefs.Preferences;

/**
 * Açılışta bir proje seçimi sunar: var olan/yeni bir proje klasörü aç ya da
 * kaydedilmeyen geçici bir projeyle başla. Seçilen klasör geçmiş, kapsam ve Rewrite Rules
 * kurallarını tutar; CA sertifikası bundan bağımsız, tüm projeler arasında paylaşılan sabit bir
 * klasörde (~/.harpoon) kalır — proje değiştirince tarayıcıya tekrar sertifika yüklemek gerekmez.
 */
final class ProjectChooser {

    private static final Preferences PREFS = Preferences.userRoot().node("com/harpoon");
    private static final String LAST_PROJECT_KEY = "lastProjectDir";
    private static final String PROJECT_OPENED_KEY = "projectOpenedBefore";
    private static final String SETUP_WIZARD_SHOWN_KEY = "setupWizardShown";

    /** Seçilen proje klasörü ve bunun gerçekten "geçici" (kapanışta silinmesi gereken) olup olmadığı. */
    record Choice(Path dir, boolean temporary) {
    }

    private ProjectChooser() {
    }

    static boolean isFirstRun() {
        return isFirstRun(PREFS);
    }

    static boolean shouldOfferSetupWizard() {
        return shouldOfferSetupWizard(PREFS);
    }

    static void markProjectOpened() {
        markProjectOpened(PREFS);
    }

    static void markSetupWizardShown() {
        markSetupWizardShown(PREFS);
    }

    static boolean isFirstRun(Preferences preferences) {
        return !preferences.getBoolean(PROJECT_OPENED_KEY, false);
    }

    static boolean shouldOfferSetupWizard(Preferences preferences) {
        return isFirstRun(preferences) && !preferences.getBoolean(SETUP_WIZARD_SHOWN_KEY, false);
    }

    static void markProjectOpened(Preferences preferences) {
        preferences.putBoolean(PROJECT_OPENED_KEY, true);
    }

    static void markSetupWizardShown(Preferences preferences) {
        preferences.putBoolean(SETUP_WIZARD_SHOWN_KEY, true);
    }

    /** Kullanıcı bir proje seçene kadar bloklar; pencereyi kapatırsa {@code null} döner. */
    static Choice choose() {
        Choice[] result = new Choice[1];
        Stage dialog = new Stage();
        dialog.setTitle("Harpoon — Select Project");
        Ui.applyAppIcon(dialog);
        dialog.initModality(Modality.APPLICATION_MODAL);

        Label info = new Label("Open/create a project folder, or start with a temporary project (deleted when the app closes).\n"
                + "History, scope, and rewrite rules are stored in the folder you choose.\n"
                + "The HTTPS root certificate is independent of the project and shared across all projects.");
        info.setWrapText(true);

        VBox box = new VBox(12, info);
        box.setPadding(new Insets(20));
        box.setAlignment(Pos.CENTER_LEFT);
        box.setPrefWidth(460);

        String last = PREFS.get(LAST_PROJECT_KEY, null);
        if (last != null && Files.isDirectory(Path.of(last))) {
            Button openLast = new Button("Open last project (" + Path.of(last).getFileName() + ")");
            openLast.setMaxWidth(Double.MAX_VALUE);
            openLast.setOnAction(a -> {
                result[0] = new Choice(Path.of(last), false);
                dialog.close();
            });
            box.getChildren().add(openLast);
        }

        Button openPick = new Button("Select / create project folder…");
        openPick.setMaxWidth(Double.MAX_VALUE);
        openPick.setOnAction(a -> {
            DirectoryChooser chooser = new DirectoryChooser();
            chooser.setTitle("Select a project folder or create a new one");
            var dir = chooser.showDialog(dialog);
            if (dir != null) {
                result[0] = new Choice(dir.toPath(), false);
                dialog.close();
            }
        });

        Button temp = new Button("Temporary project (deleted on close)");
        temp.setMaxWidth(Double.MAX_VALUE);
        temp.setOnAction(a -> {
            try {
                result[0] = new Choice(Files.createTempDirectory("harpoon-temp-"), true);
            } catch (IOException e) {
                Path uniqueFallback = Path.of(System.getProperty("java.io.tmpdir", "."),
                        "harpoon-temp-" + ProcessHandle.current().pid() + "-" + System.nanoTime());
                try {
                    Files.createDirectories(uniqueFallback);
                } catch (IOException ignored) {
                }
                result[0] = new Choice(uniqueFallback, true);
            }
            dialog.close();
        });

        Button export = new Button("Export project…"); export.setOnAction(e -> ProjectArchiveUi.exportProject(dialog, null));
        Button importProject = new Button("Import project…"); importProject.setOnAction(e -> ProjectArchiveUi.importProject(dialog, null, false));
        Button restore = new Button("Restore from backup…"); restore.setOnAction(e -> ProjectArchiveUi.importProject(dialog, null, true));
        for (Button button : new Button[] {export, importProject, restore}) button.setMaxWidth(Double.MAX_VALUE);
        box.getChildren().addAll(openPick, temp, export, importProject, restore);
        Scene scene = new Scene(box);
        Theme.load().applyTo(scene);
        dialog.setScene(scene);
        dialog.showAndWait();

        // Geçici projeler "son proje" olarak HATIRLANMAZ: kapanışta silinecek bir klasörü bir
        // sonraki açılışta "son projeyi aç" diye önermek yanıltıcı olurdu.
        if (result[0] != null && !result[0].temporary()) {
            PREFS.put(LAST_PROJECT_KEY, result[0].dir().toString());
        }
        return result[0];
    }
}
