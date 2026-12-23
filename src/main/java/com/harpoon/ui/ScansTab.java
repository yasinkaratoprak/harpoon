package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.scan.ScanJob;
import com.harpoon.core.scan.ScanProfile;
import com.harpoon.core.scan.ScanScheduler;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * The scan queue (Analysis group): one table of every scan job with its profile, progress and counts, and
 * pause / resume / cancel / remove. "Scan this" actions in History and Site Map create jobs here; this tab is
 * where they are watched and controlled. All engine work happens in {@link ScanScheduler}; this tab only shows
 * its {@link ScanScheduler#addListener progress events} and sends control commands.
 */
final class ScansTab extends Tab {

    private final ScanScheduler scans;
    private final ObservableList<ScanJob> rows = FXCollections.observableArrayList();
    private final TableView<ScanJob> table = new TableView<>(rows);
    private final Label summary = new Label();
    /** Latest snapshot per job that the table has not shown yet; guarded by itself, like {@link #flushQueued}. */
    private final java.util.Map<Long, ScanJob> pendingEvents = new java.util.LinkedHashMap<>();
    private boolean flushQueued;

    ScansTab(ScanScheduler scans) {
        super("Scans");
        this.scans = scans;
        setClosable(false);

        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No scan jobs yet. Right-click a request in History or Site Map and "
                + "choose “Active scan”, or crawl from the Crawler tab."));
        table.getColumns().add(col("Job", 240, j -> j.name()));
        table.getColumns().add(col("Kind", 90, j -> j.kind() == ScanJob.Kind.CRAWL ? "Crawl" : "Active scan"));
        table.getColumns().add(col("Profile", 110, j -> j.profile().name()));
        table.getColumns().add(stateColumn());
        table.getColumns().add(progressColumn());
        table.getColumns().add(Ui.numeric(col("Requests", 80, j -> Long.toString(j.requests()))));
        table.getColumns().add(Ui.numeric(col("Findings", 80, j -> Integer.toString(j.issues()))));
        table.getColumns().add(Ui.numeric(col("Skipped", 75, j -> j.skipped() == 0 ? "" : Integer.toString(j.skipped()))));
        table.getColumns().add(Ui.numeric(col("Errors", 65, j -> j.errors() == 0 ? "" : Integer.toString(j.errors()))));
        table.getColumns().add(col("Elapsed", 85, ScansTab::elapsed));
        table.getColumns().add(col("Note", 260, j -> j.message()));

        Button pause = new Button("Pause");
        Button resume = new Button("Resume");
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("button-danger");
        Button remove = new Button("Remove");
        pause.setOnAction(a -> withSelection(j -> scans.pause(j.id())));
        resume.setOnAction(a -> withSelection(j -> scans.resume(j.id())));
        cancel.setOnAction(a -> withSelection(j -> scans.cancel(j.id())));
        remove.setOnAction(a -> withSelection(j -> {
            if (scans.remove(j.id())) {
                rows.removeIf(r -> r.id() == j.id());   // the scheduler sends no event for a job it forgot
                updateSummary();
            }
        }));

        table.getSelectionModel().selectedItemProperty().addListener((o, was, is) -> refreshButtons(pause, resume, cancel, remove));
        refreshButtons(pause, resume, cancel, remove);

        FlowPane buttons = new FlowPane(8, 8, pause, resume, cancel, remove);
        buttons.setAlignment(Pos.CENTER_LEFT);
        VBox top = new VBox(8, Ui.hint("Scans run in the background through one shared queue; each job is rate-limited "
                + "per host by its profile. Pause, resume and cancel take effect within about a second, even mid-request. "
                + "Unfinished jobs come back paused after a restart."), buttons);
        top.setPadding(new Insets(8));

        summary.getStyleClass().add("hint-label");
        summary.setPadding(new Insets(6, 8, 6, 8));

        BorderPane root = new BorderPane(table);
        root.setTop(top);
        root.setBottom(summary);
        setContent(root);

        // Zamanlayıcıdan gelen her ilerleme olayı FX thread'ine taşınır; tablo yerinde güncellenir.
        // Bir iş her istekte olay üretir; olaylar iş başına son anlık görüntüde birleştirilir ve bekleyen tek bir
        // runLater ile tabloya topluca uygulanır (istek başına bir runLater FX kuyruğunu doldururdu).
        scans.addListener(this::queueJobEvent);
        scans.ready().thenRun(() -> Platform.runLater(() -> {
            rows.setAll(scans.jobs());
            updateSummary();
        }));
    }

    /** Any thread: remembers the latest snapshot of the job and makes sure one flush is queued on the FX thread. */
    private void queueJobEvent(ScanJob job) {
        synchronized (pendingEvents) {
            pendingEvents.put(job.id(), job);
            if (flushQueued) {
                return;
            }
            flushQueued = true;
        }
        Platform.runLater(this::flushJobEvents);
    }

    private void flushJobEvents() {
        List<ScanJob> batch;
        synchronized (pendingEvents) {
            batch = new java.util.ArrayList<>(pendingEvents.values());
            pendingEvents.clear();
            flushQueued = false;
        }
        batch.forEach(this::onJob);
        updateSummary();
    }

    private void onJob(ScanJob job) {
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).id() == job.id()) {
                Ui.replaceRow(table, rows, i, job);
                return;
            }
        }
        // remove() drops a job from the scheduler; a job the table no longer tracks is simply not re-added.
        if (scans.job(job.id()).isPresent()) {
            rows.add(job);
        }
    }

    private void updateSummary() {
        long running = rows.stream().filter(j -> j.state() == ScanJob.State.RUNNING).count();
        long queued = rows.stream().filter(j -> j.state() == ScanJob.State.QUEUED).count();
        long paused = rows.stream().filter(j -> j.state() == ScanJob.State.PAUSED).count();
        long findings = rows.stream().mapToLong(ScanJob::issues).sum();
        summary.setText(rows.size() + " job(s) · " + running + " running · " + queued + " queued · " + paused
                + " paused · " + findings + " finding(s)");
    }

    private void refreshButtons(Button pause, Button resume, Button cancel, Button remove) {
        ScanJob j = table.getSelectionModel().getSelectedItem();
        boolean active = j != null && (j.state() == ScanJob.State.RUNNING || j.state() == ScanJob.State.QUEUED);
        pause.setDisable(!active);
        resume.setDisable(j == null || j.state() != ScanJob.State.PAUSED);
        cancel.setDisable(j == null || j.state().terminal());
        remove.setDisable(j == null || !j.state().terminal());
    }

    private void withSelection(java.util.function.Consumer<ScanJob> action) {
        ScanJob j = table.getSelectionModel().getSelectedItem();
        if (j != null) {
            action.accept(j);
        }
    }

    private TableColumn<ScanJob, String> stateColumn() {
        TableColumn<ScanJob, String> c = new TableColumn<>("State");
        c.setPrefWidth(95);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(cd.getValue().state().name()));
        c.setCellFactory(x -> new TableCell<>() {
            @Override
            protected void updateItem(String s, boolean empty) {
                super.updateItem(s, empty);
                setText(empty ? null : s);
                getStyleClass().removeAll("status-ok", "status-warn", "status-err");
                if (!empty && stateStyle(s) != null) {
                    getStyleClass().add(stateStyle(s));
                }
            }
        });
        return c;
    }

    private TableColumn<ScanJob, ScanJob> progressColumn() {
        TableColumn<ScanJob, ScanJob> c = new TableColumn<>("Progress");
        c.setPrefWidth(160);
        c.setCellValueFactory(cd -> new javafx.beans.property.ReadOnlyObjectWrapper<>(cd.getValue()));
        c.setCellFactory(x -> new TableCell<>() {
            private final ProgressBar bar = new ProgressBar(0);
            private final Label label = new Label();
            private final VBox box = new VBox(2, bar, label);

            {
                bar.setMaxWidth(Double.MAX_VALUE);
                label.getStyleClass().add("hint-label");
                box.setFillWidth(true);
            }

            @Override
            protected void updateItem(ScanJob j, boolean empty) {
                super.updateItem(j, empty);
                if (empty || j == null) {
                    setGraphic(null);
                    return;
                }
                int total = Math.max(j.targetsTotal(), j.targetsDone());
                double frac = total == 0 ? 0 : (double) j.targetsDone() / total;
                bar.setProgress(j.state() == ScanJob.State.RUNNING && total == 0 ? ProgressBar.INDETERMINATE_PROGRESS : frac);
                String unit = j.kind() == ScanJob.Kind.CRAWL ? " pages" : " targets";
                label.setText(j.targetsDone() + (total > 0 ? "/" + total : "") + unit);
                setGraphic(box);
            }
        });
        return c;
    }

    /** Style class, not a colour: each theme has its own that can be read on its background. */
    private static String stateStyle(String state) {
        return switch (ScanJob.State.valueOf(state)) {
            case RUNNING -> "status-ok";
            case PAUSED -> "status-warn";
            case FAILED, CANCELLED -> "status-err";
            case QUEUED, DONE -> null;
        };
    }

    private static String elapsed(ScanJob j) {
        if (j.startedMillis() == 0) {
            return "";
        }
        long end = j.finishedMillis() > 0 ? j.finishedMillis() : System.currentTimeMillis();
        Duration d = Duration.ofMillis(Math.max(0, end - j.startedMillis()));
        long s = d.getSeconds();
        return s < 60 ? s + "s" : (s / 60) + "m " + (s % 60) + "s";
    }

    private static TableColumn<ScanJob, String> col(String title, double width, Function<ScanJob, String> f) {
        TableColumn<ScanJob, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setMinWidth(Region.USE_PREF_SIZE);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    // ---- "Scan this" entry point used by History / Site Map ----

    /**
     * Asks for a profile (and confirms an aggressive one), then queues an active scan of {@code entries}. Scope
     * and confirmation errors are shown as a warning, the same way Active scan always reported them.
     */
    void promptAndScan(List<Entry> entries) {
        if (entries == null || entries.isEmpty()) {
            Ui.showAlert(Alert.AlertType.WARNING, "Select at least one request to scan.");
            return;
        }
        ComboBox<ScanProfile> picker = new ComboBox<>(FXCollections.observableArrayList(ScanProfile.BUILT_IN));
        picker.getSelectionModel().select(ScanProfile.SAFE_ACTIVE);
        Alert dialog = Ui.alert(Alert.AlertType.CONFIRMATION,
                "Queue an active scan of " + entries.size() + " request(s). Pick a profile:", ButtonType.OK, ButtonType.CANCEL);
        Label detail = new Label(ScanProfile.SAFE_ACTIVE.summary());
        detail.getStyleClass().add("hint-label");
        picker.getSelectionModel().selectedItemProperty().addListener((o, was, is) ->
                detail.setText(is == null ? "" : is.summary() + (is.requiresConfirmation() ? "  ⚠ needs confirmation" : "")));
        CheckBox customChecks = new CheckBox("Also run the enabled custom checks (Analysis → Checks)");
        customChecks.setTooltip(new Tooltip("Passive checks read the stored response. Active checks send requests of "
                + "their own: only those marked safe, on GET/HEAD, within this job's rate and request budget."));
        dialog.getDialogPane().setContent(new VBox(8, Ui.labeled("Profile", picker), detail, customChecks));
        Ui.styleDialog(dialog);
        if (dialog.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
            return;
        }
        ScanProfile profile = picker.getValue().withCustomChecks(customChecks.isSelected());
        boolean confirmed = !profile.requiresConfirmation() || confirmAggressive(profile);
        if (profile.requiresConfirmation() && !confirmed) {
            return;
        }
        Optional<String> name = askName();
        if (name.isEmpty()) {
            return;     // cancelled; an empty name with OK is an answer and gets the default name
        }
        try {
            scans.submitScan(name.get(), profile, entries, confirmed)
                    .whenComplete((job, err) -> Platform.runLater(() -> {
                        if (err != null) {
                            Throwable c = err.getCause() != null ? err.getCause() : err;
                            Ui.showAlert(Alert.AlertType.WARNING, Ui.message(c));
                        } else {
                            Object group = getTabPane().getProperties().get("group");
                            MainApp.focus(group instanceof Tab g ? g.getTabPane() : getTabPane(), this);
                        }
                    }));
        } catch (RuntimeException ex) {
            Ui.showAlert(Alert.AlertType.WARNING, ex.getMessage());
        }
    }

    private boolean confirmAggressive(ScanProfile profile) {
        Alert a = Ui.alert(Alert.AlertType.WARNING,
                "The " + profile.name() + " profile can change data on the target (it replays POST/PUT/PATCH and probes "
                        + "every insertion point). Only run it against systems you are allowed to modify.\n\nStart it?",
                ButtonType.YES, ButtonType.NO);
        return a.showAndWait().orElse(ButtonType.NO) == ButtonType.YES;
    }

    private static Optional<String> askName() {
        TextInputDialog d = new TextInputDialog();
        d.setHeaderText(null);
        d.setTitle("Scan job");
        d.setContentText("Name (optional):");
        Ui.styleDialog(d);
        return d.showAndWait();
    }
}
