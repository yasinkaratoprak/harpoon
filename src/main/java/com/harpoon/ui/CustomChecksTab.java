package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.check.CheckEngine;
import com.harpoon.core.check.CheckStore;
import com.harpoon.core.check.HCheck;
import com.harpoon.core.check.Matcher;
import javafx.application.Platform;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Lists the custom {@code .hcheck.json} checks (bundled plus the user's {@code checks/} folders), lets the user enable
 * or disable each one, validates/reloads them with precise error messages, and runs the enabled checks against the
 * History rows the user has selected, with results landing in Issues.
 *
 * <p>Passive checks read a selected request's stored response, so running them sends no traffic. Active checks re-send
 * requests, so they run only for hosts in scope and only when a sender is available. A run happens on a worker thread,
 * shows its progress, and can be stopped. Anything that could change state (a check not marked safe, or re-sending a
 * request that is not GET/HEAD) needs the labelled opt-in and is otherwise skipped with the reason shown.
 */
public final class CustomChecksTab extends Tab {

    private final CheckStore store;
    private final ObservableList<CheckStore.Loaded> rows = FXCollections.observableArrayList();
    private final TextArea status = new TextArea();
    private final Supplier<CheckEngine.Oob> oob;
    private final CheckBox allowUnsafe =
            new CheckBox("Allow state-changing runs (checks not marked safe; non-GET/HEAD requests)");
    private final Button stop = new Button("Stop");
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private volatile Thread worker;

    public CustomChecksTab(CheckStore store, Supplier<List<Entry>> selection, Consumer<List<Issue>> issueSink,
                           RequestSender upstream, Scope scope) {
        this(store, selection, issueSink, upstream, scope, null);
    }

    /** {@code oob} supplies the running out-of-band listener for {{oob}} checks, or null when none is running. */
    public CustomChecksTab(CheckStore store, Supplier<List<Entry>> selection, Consumer<List<Issue>> issueSink,
                           RequestSender upstream, Scope scope, Supplier<CheckEngine.Oob> oob) {
        super("Checks");
        setClosable(false);
        this.store = store;
        this.oob = oob;

        TableView<CheckStore.Loaded> table = new TableView<>(rows);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(new Label("No custom checks. Drop *.hcheck.json into the project's checks/ folder."));
        table.getColumns().add(enabledColumn());
        table.getColumns().add(textColumn("Check", 200, CheckStore.Loaded::displayName));
        table.getColumns().add(textColumn("Type", 70, l -> l.ok() ? l.check().type().name().toLowerCase(java.util.Locale.ROOT) : "—"));
        table.getColumns().add(textColumn("Severity", 80,
                l -> l.ok() ? l.check().severity().label() : "—"));
        table.getColumns().add(textColumn("Safe", 60, l -> !l.ok() ? "—" : l.check().safe() ? "yes" : "NO"));
        table.getColumns().add(textColumn("Source", 80, CheckStore.Loaded::origin));
        table.getColumns().add(textColumn("Status", 260,
                l -> !l.ok() ? l.error() : l.note().isEmpty() ? "ok" : "ok — " + l.note()));

        Button validate = new Button("Validate / reload");
        validate.setOnAction(a -> validateAndReload(validate));
        Button run = new Button("Run enabled checks on selected History");
        run.setOnAction(a -> run(selection, issueSink, upstream, scope, run));
        stop.setDisable(true);
        stop.setOnAction(a -> stopRun());
        allowUnsafe.setTooltip(new Tooltip("Off by default. When on, active checks that are not marked \"safe\" run, "
                + "and active checks also re-send POST/PUT/DELETE requests, which repeats their effect on the target."));
        FlowPane toolbar = new FlowPane(8, 6, validate, run, stop, allowUnsafe);
        toolbar.setPadding(new Insets(6));

        status.setEditable(false);
        status.setWrapText(true);
        status.setPrefRowCount(5);
        status.setMinHeight(Region.USE_PREF_SIZE);
        status.setText("Bundled checks plus any *.hcheck.json in the project's checks/ and ~/.harpoon/checks/.");

        VBox bottom = new VBox(4, new Label("Validation / run output"), status);
        bottom.setPadding(new Insets(6));

        BorderPane root = new BorderPane(table);
        root.setTop(toolbar);
        root.setBottom(bottom);
        setContent(root);
        refresh();
    }

    private TableColumn<CheckStore.Loaded, Boolean> enabledColumn() {
        TableColumn<CheckStore.Loaded, Boolean> on = new TableColumn<>("On");
        on.setPrefWidth(44);
        on.setSortable(false);
        on.setCellValueFactory(cd -> new SimpleBooleanProperty(store.isEnabled(cd.getValue().id())));
        on.setCellFactory(col -> new TableCell<>() {
            private final CheckBox box = new CheckBox();

            {
                box.setOnAction(e -> {
                    CheckStore.Loaded l = currentRow();
                    if (l != null && l.ok()) {
                        store.setEnabled(l.id(), box.isSelected());
                    }
                });
            }

            private CheckStore.Loaded currentRow() {
                return getTableRow() == null ? null : getTableRow().getItem();
            }

            @Override
            protected void updateItem(Boolean value, boolean empty) {
                super.updateItem(value, empty);
                CheckStore.Loaded l = empty ? null : currentRow();
                if (l == null) {
                    setGraphic(null);
                    return;
                }
                box.setDisable(!l.ok());
                box.setSelected(l.ok() && store.isEnabled(l.id()));
                setGraphic(box);
            }
        });
        return on;
    }

    private static TableColumn<CheckStore.Loaded, String> textColumn(String title, double width,
            java.util.function.Function<CheckStore.Loaded, String> value) {
        TableColumn<CheckStore.Loaded, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new SimpleStringProperty(value.apply(cd.getValue())));
        return c;
    }

    private void refresh() {
        rows.setAll(store.all());
    }

    /** Re-reads the check folders on a worker thread (it is file I/O), then shows the result. */
    private void validateAndReload(Button validate) {
        validate.setDisable(true);
        status.setText("Reloading…");
        Thread t = new Thread(() -> {
            String failure = null;
            try {
                store.reload();
            } catch (Throwable e) {
                failure = "Reload failed: " + e;
            }
            String failed = failure;
            Platform.runLater(() -> {
                validate.setDisable(false);
                refresh();
                if (failed != null) {
                    status.setText(failed);
                    return;
                }
                List<CheckStore.Loaded> all = store.all();
                long errors = all.stream().filter(l -> !l.ok()).count();
                StringBuilder sb = new StringBuilder(all.size() + " check(s) loaded, " + errors + " with errors.\n");
                for (CheckStore.Loaded l : all) {
                    if (!l.ok()) {
                        sb.append("✗ ").append(l.error()).append('\n');
                    } else if (!l.note().isEmpty()) {
                        sb.append("! ").append(l.check().id()).append(" (").append(l.source()).append(") ")
                                .append(l.note()).append('\n');
                    }
                }
                status.setText(sb.toString().strip());
            });
        }, "custom-checks-reload");
        t.setDaemon(true);
        t.start();
    }

    /** Asks the running check run to stop: the flag ends it at the next request, the interrupt ends a wait. */
    private void stopRun() {
        cancelled.set(true);
        Thread t = worker;
        if (t != null) {
            t.interrupt();
        }
        stop.setDisable(true);
    }

    private void run(Supplier<List<Entry>> selection, Consumer<List<Issue>> issueSink, RequestSender upstream,
                     Scope scope, Button run) {
        List<Entry> selected = selection == null ? List.of() : selection.get();
        if (selected.isEmpty()) {
            status.setText("Select one or more History rows first.");
            return;
        }
        List<HCheck> checks = store.enabled();
        boolean unsafeOk = allowUnsafe.isSelected();
        run.setDisable(true);
        stop.setDisable(false);
        cancelled.set(false);
        status.setText("Running " + checks.size() + " check(s) on " + selected.size() + " request(s)…");
        Thread t = new Thread(() -> {
            List<Issue> found = new ArrayList<>();
            Map<String, Integer> notes = new LinkedHashMap<>();   // why something did not run, with a count
            int requests = 0;
            String failure = null;
            try {
                CheckEngine engine = new CheckEngine(oob);
                outer:
                for (Entry partial : selected) {
                    Entry entry;
                    try {
                        entry = FullEntries.fullNow(partial);   // History rows are previews; checks read the whole exchange
                    } catch (RuntimeException e) {
                        Throwable why = e.getCause() == null ? e : e.getCause();
                        notes.merge("request skipped, its full message cannot be read (" + why.getMessage() + ")", 1, Integer::sum);
                        continue;
                    }
                    for (HCheck check : checks) {
                        if (cancelled.get()) {
                            break outer;
                        }
                        try {
                            if (check.type() == HCheck.Type.PASSIVE) {
                                CheckEngine.runPassive(check, entry).ifPresent(found::add);
                            } else if (upstream == null || scope == null || !scope.contains(entry.host())) {
                                notes.merge("active check skipped: host out of scope or no sender", 1, Integer::sum);
                            } else {
                                int sentBefore = requests;
                                progress("Running " + check.id() + " on " + entry.host() + "… (" + sentBefore
                                        + " request(s) sent so far)");
                                CheckEngine.ActiveRun r = engine.run(check, entry,
                                        wire -> upstream.send(entry.host(), entry.port(), entry.tls(), wire),
                                        unsafeOk, cancelled::get);
                                found.addAll(r.issues());
                                requests += r.requests();
                                if (r.skipped() != null) {
                                    notes.merge(check.id() + ": " + r.skipped(), 1, Integer::sum);
                                }
                            }
                        } catch (Matcher.MatchAbortedException e) {
                            notes.merge(check.id() + ": " + e.getMessage(), 1, Integer::sum);
                        } catch (RuntimeException | StackOverflowError e) {
                            notes.merge(check.id() + ": failed (" + e + ")", 1, Integer::sum);
                        }
                    }
                }
            } catch (Throwable e) {
                failure = "Run failed: " + e;
            } finally {
                Thread.interrupted();   // a Stop leaves the flag set; this thread is done with it
                int sent = requests;
                String failed = failure;
                boolean stopped = cancelled.get();
                Platform.runLater(() -> {
                    worker = null;
                    run.setDisable(false);
                    stop.setDisable(true);
                    if (!found.isEmpty() && issueSink != null) {
                        issueSink.accept(found);
                    }
                    StringBuilder note = new StringBuilder(stopped ? "Stopped. " : "")
                            .append(found.size()).append(" finding(s) from ").append(checks.size())
                            .append(" check(s) on ").append(selected.size()).append(" request(s); ")
                            .append(sent).append(" request(s) sent.");
                    notes.forEach((why, n) -> note.append("\n• ").append(why).append(n > 1 ? " (×" + n + ")" : ""));
                    if (failed != null) {
                        note.append('\n').append(failed);
                    }
                    status.setText(note.toString());
                });
            }
        }, "custom-checks-run");
        t.setDaemon(true);
        worker = t;
        t.start();
    }

    private void progress(String text) {
        Platform.runLater(() -> {
            if (worker != null) {
                status.setText(text);
            }
        });
    }
}
