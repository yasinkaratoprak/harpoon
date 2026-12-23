package com.harpoon.ui;

import com.harpoon.archive.ProjectArchiver;
import com.harpoon.browser.BrowserStateInspector;
import com.harpoon.browser.BrowserStateInspector.Area;
import com.harpoon.browser.BrowserStateInspector.Cookie;
import com.harpoon.browser.CdpClient;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Browser → Cookies &amp; storage of one attached tab. The tab and its origin are always named above the tables;
 * nothing changes in the page until an action button is clicked, and every edit is refused if the tab has meanwhile
 * moved to another origin. Values are masked unless "Show values" is ticked.
 */
final class BrowserStatePane extends VBox {

    /** An attached tab: its CDP session and the label BrowserTab shows. */
    record Attached(String sessionId, String label) {
        @Override public String toString() { return label; }
    }

    record StorageRow(Area area, String key, String value) { }

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Supplier<CdpClient> client;
    private final Path projectDir;
    final ComboBox<Attached> tabs = new ComboBox<>();
    private final Label target = new Label("No tab inspected yet: attach to a tab, pick it here and click Refresh.");
    private final Label status = new Label();
    private final CheckBox showValues = new CheckBox("Show values");
    final TableView<Cookie> cookies = new TableView<>();
    final TableView<StorageRow> storage = new TableView<>();
    private final TextField cName = new TextField(), cValue = new TextField(), cDomain = new TextField(), cPath = new TextField("/");
    private final CheckBox cSecure = new CheckBox("Secure"), cHttpOnly = new CheckBox("HttpOnly");
    private final ComboBox<String> cSameSite = new ComboBox<>(FXCollections.observableArrayList("", "Lax", "Strict", "None"));
    private final ComboBox<Area> sArea = new ComboBox<>(FXCollections.observableArrayList(Area.values()));
    private final TextField sKey = new TextField(), sValue = new TextField();
    /** Shown in place of the value fields while values are masked. */
    private final PasswordField cMasked = new PasswordField(), sMasked = new PasswordField();
    private volatile BrowserStateInspector.State state;
    /** Counts reads and tab changes, so that a late answer is not shown for another tab. */
    private int reads;

    BrowserStatePane(Supplier<CdpClient> client, ObservableList<Attached> attached, Path projectDir) {
        super(6);
        this.client = client;
        this.projectDir = projectDir;
        tabs.setItems(attached);
        tabs.setPromptText("Attached tab");
        attached.addListener((javafx.collections.ListChangeListener<Attached>) ch -> {
            if (tabs.getValue() == null || !attached.contains(tabs.getValue())) tabs.setValue(attached.isEmpty() ? null : attached.getLast());
        });
        tabs.valueProperty().addListener((o, a, b) -> {
            state = null;
            reads++;
            status.setText("");
            for (TextField f : List.of(cName, cValue, cDomain, sKey, sValue)) f.clear();     // they hold values of the other tab
            cPath.setText("/");
            showState();
        });
        maskWith(cValue, cMasked);
        maskWith(sValue, sMasked);
        Button refresh = new Button("Refresh");
        refresh.setOnAction(e -> refresh());
        showValues.selectedProperty().addListener((o, a, b) -> { cookies.refresh(); storage.refresh(); });
        target.getStyleClass().add("status-warn");
        target.setWrapText(true);
        status.setWrapText(true);

        cookies.getColumns().addAll(List.of(column("Name", 110, Cookie::name), column("Value", 120, c -> shown(c.value())),
                column("Domain", 130, Cookie::domain), column("Path", 60, Cookie::path),
                column("Expires", 130, c -> c.session() ? "Session" : TIME.format(Instant.ofEpochSecond((long) c.expires())) + " "
                        + DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond((long) c.expires()))),
                column("Flags", 120, c -> (c.secure() ? "Secure " : "") + (c.httpOnly() ? "HttpOnly " : "") + (c.sameSite().isEmpty() ? "" : "SameSite=" + c.sameSite()))));
        cookies.setPlaceholder(Ui.placeholder("No cookies for this tab's URL."));
        cookies.setPrefHeight(150);
        cookies.getSelectionModel().selectedItemProperty().addListener((o, a, c) -> {
            if (c == null) return;
            cName.setText(c.name()); cValue.setText(c.value()); cDomain.setText(c.domain()); cPath.setText(c.path());
            cSecure.setSelected(c.secure()); cHttpOnly.setSelected(c.httpOnly()); cSameSite.setValue(c.sameSite());
        });
        TableColumn<StorageRow, String> areaCol = new TableColumn<>("Area");
        areaCol.setCellValueFactory(r -> new ReadOnlyStringWrapper(r.getValue().area() == Area.LOCAL ? "local" : "session"));
        TableColumn<StorageRow, String> keyCol = new TableColumn<>("Key");
        keyCol.setCellValueFactory(r -> new ReadOnlyStringWrapper(r.getValue().key()));
        keyCol.setPrefWidth(160);
        TableColumn<StorageRow, String> valueCol = new TableColumn<>("Value");
        valueCol.setCellValueFactory(r -> new ReadOnlyStringWrapper(shown(r.getValue().value())));
        valueCol.setPrefWidth(220);
        storage.getColumns().addAll(List.of(areaCol, keyCol, valueCol));
        storage.setPlaceholder(Ui.placeholder("No local or session storage for this origin."));
        storage.setPrefHeight(150);
        storage.getSelectionModel().selectedItemProperty().addListener((o, a, r) -> {
            if (r == null) return;
            sArea.setValue(r.area()); sKey.setText(r.key()); sValue.setText(r.value());
        });

        cName.setPromptText("name"); cValue.setPromptText("value"); cDomain.setPromptText("domain (blank = host-only)");
        cSameSite.setValue("");
        Button saveCookie = new Button("Save cookie"), deleteCookie = new Button("Delete cookie");
        saveCookie.setOnAction(e -> edit("Cookie saved", (i, origin) -> i.setCookie(origin, formCookie())));
        deleteCookie.setOnAction(e -> edit("Cookie deleted", (i, origin) -> i.deleteCookie(origin, formCookie())));
        sArea.setValue(Area.LOCAL);
        sKey.setPromptText("key"); sValue.setPromptText("value");
        Button setItem = new Button("Set item"), removeItem = new Button("Remove item"), clearArea = new Button("Clear area…");
        setItem.setOnAction(e -> edit("Item set", (i, origin) -> i.setItem(origin, sArea.getValue(), sKey.getText(), sValue.getText())));
        removeItem.setOnAction(e -> edit("Item removed", (i, origin) -> i.removeItem(origin, sArea.getValue(), sKey.getText())));
        clearArea.setOnAction(e -> {
            var s = state;
            if (s == null) { status.setText("Refresh first."); return; }
            Area area = sArea.getValue();
            var confirm = Ui.alert(javafx.scene.control.Alert.AlertType.CONFIRMATION, "Clear all " + (area == Area.LOCAL
                    ? "local" : "session") + " storage of " + s.origin() + "?", ButtonType.OK, ButtonType.CANCEL);
            confirm.setHeaderText(null);
            if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
            // A read may have ended behind the question: only the origin that was named in it may be cleared.
            if (state == null || !state.origin().equals(s.origin())) {
                status.setText("Not cleared: the tab is no longer on " + s.origin() + ".");
                return;
            }
            edit("Storage cleared", (i, origin) -> i.clear(origin, area));
        });
        Button export = new Button("Export snapshot…"), importSnapshot = new Button("Import snapshot…");
        export.setOnAction(e -> exportSnapshot());
        importSnapshot.setOnAction(e -> importSnapshot());
        for (Region r : new Region[] {refresh, showValues, saveCookie, deleteCookie, setItem, removeItem, clearArea, export, importSnapshot,
                cSecure, cHttpOnly, cSameSite, sArea, tabs}) {
            r.setMinWidth(Region.USE_PREF_SIZE);
        }
        Label title = new Label("Cookies & storage of an attached tab (live, same origin)");
        title.setWrapText(true);
        getChildren().addAll(
                title,
                new FlowPane(8, 6, Ui.labeled("Tab:", tabs), refresh, showValues),
                target,
                cookies,
                new FlowPane(6, 6, cName, cValue, cMasked, cDomain, cPath, cSecure, cHttpOnly, cSameSite, saveCookie, deleteCookie),
                storage,
                new FlowPane(6, 6, sArea, sKey, sValue, sMasked, setItem, removeItem, clearArea),
                new FlowPane(8, 6, export, importSnapshot),
                Ui.hint("Harpoon changes the page only when you click an action, and refuses when the tab has moved to "
                        + "another origin since the last refresh. Snapshots hold session secrets: they are encrypted with "
                        + "your password, saved under " + ProjectArchiver.SENSITIVE_DIR + "/ and left out of unencrypted "
                        + "project exports."),
                status);
        setPadding(new javafx.geometry.Insets(8));
    }

    private void maskWith(TextField plain, PasswordField masked) {
        masked.textProperty().bindBidirectional(plain.textProperty());
        masked.promptTextProperty().bind(plain.promptTextProperty());
        plain.visibleProperty().bind(showValues.selectedProperty());
        masked.visibleProperty().bind(showValues.selectedProperty().not());
        plain.managedProperty().bind(plain.visibleProperty());
        masked.managedProperty().bind(masked.visibleProperty());
    }

    private String shown(String v) {
        return showValues.isSelected() ? v : CookieJarTab.mask(v);
    }

    private Cookie formCookie() {
        return new Cookie(cName.getText().strip(), cValue.getText(), cDomain.getText().strip(), cPath.getText().strip(), -1,
                cSecure.isSelected(), cHttpOnly.isSelected(), cSameSite.getValue());
    }

    private static <T> TableColumn<T, String> column(String title, double width, Function<T, String> value) {
        TableColumn<T, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cell -> new ReadOnlyStringWrapper(value.apply(cell.getValue())));
        return c;
    }

    private Optional<BrowserStateInspector> inspector() {
        CdpClient c = client.get();
        Attached a = tabs.getValue();
        if (c == null || !c.isOpen() || a == null) {
            status.setText("Attach to a tab first (Connect, List tabs, Attach), then pick it here.");
            return Optional.empty();
        }
        return Optional.of(new BrowserStateInspector(c, a.sessionId()));
    }

    CompletableFuture<Void> refresh() {
        var inspector = inspector();
        if (inspector.isEmpty()) return CompletableFuture.completedFuture(null);
        status.setText("Reading…");
        int read = ++reads;
        return inspector.get().read().handle((s, error) -> {
            Platform.runLater(() -> {
                if (read != reads) return;
                if (error != null) { status.setText("Could not read the tab: " + rootMessage(error)); return; }
                state = s;
                showState();
                status.setText(s.cookies().size() + " cookie(s), " + s.local().size() + " local and " + s.session().size()
                        + " session item(s)." + (s.storageError() == null ? "" : " " + s.storageError()));
            });
            return null;
        });
    }

    private void showState() {
        var s = state;
        Attached a = tabs.getValue();
        if (s == null) {
            target.setText(a == null ? "No tab inspected yet: attach to a tab, pick it here and click Refresh."
                    : "Tab " + a.label() + ": not read yet, click Refresh.");
            cookies.getItems().clear();
            storage.getItems().clear();
            return;
        }
        target.setText("Editing tab " + (a == null ? "?" : a.label()) + " · origin " + s.origin() + " · read at " + TIME.format(s.readAt()));
        cookies.getItems().setAll(s.cookies());
        storage.getItems().setAll(s.local().stream().map(i -> new StorageRow(Area.LOCAL, i.key(), i.value())).toList());
        storage.getItems().addAll(s.session().stream().map(i -> new StorageRow(Area.SESSION, i.key(), i.value())).toList());
    }

    interface Edit {
        CompletableFuture<?> run(BrowserStateInspector inspector, String origin);
    }

    /** Every edit names the origin it was meant for; the inspector refuses when the tab has moved. */
    void edit(String done, Edit action) {
        var s = state;
        var inspector = inspector();
        if (inspector.isEmpty()) return;
        if (s == null) { status.setText("Refresh first, so you can see which origin you are editing."); return; }
        CompletableFuture<?> f;
        try {
            f = action.run(inspector.get(), s.origin());
        } catch (RuntimeException ex) {
            status.setText(ex.getMessage());
            return;
        }
        f.whenComplete((v, error) -> Platform.runLater(() -> {
            if (error != null) status.setText("Not changed: " + rootMessage(error));
            else { status.setText(done + " on " + s.origin() + "."); refresh(); }
        }));
    }

    private void exportSnapshot() {
        var s = state;
        if (s == null) { status.setText("Refresh first: the snapshot is what the tables show."); return; }
        Optional<char[]> password = askPassword("Export snapshot", true);
        if (password.isEmpty()) return;
        FileChooser chooser = chooser("Save browser state snapshot");
        chooser.setInitialFileName(safeName(s.origin()) + BrowserStateInspector.SNAPSHOT_EXTENSION);
        File file = chooser.showSaveDialog(getScene() == null ? null : getScene().getWindow());
        if (file == null) { Arrays.fill(password.get(), '\0'); return; }
        Thread.ofVirtual().name("browser-state-export").start(() -> {
            try {
                byte[] sealed = BrowserStateInspector.seal(BrowserStateInspector.Snapshot.of(s), password.get());
                Files.write(file.toPath(), sealed);
                Platform.runLater(() -> status.setText("Encrypted snapshot of " + s.origin() + " saved: " + file.getName()));
            } catch (Exception ex) {
                Platform.runLater(() -> status.setText("Snapshot not saved: " + Ui.message(ex)));
            } finally {
                Arrays.fill(password.get(), '\0');
            }
        });
    }

    private void importSnapshot() {
        var s = state;
        var inspector = inspector();
        if (inspector.isEmpty()) return;
        if (s == null) { status.setText("Open the snapshot's origin in this tab, then Refresh before importing."); return; }
        FileChooser chooser = chooser("Import browser state snapshot");
        File file = chooser.showOpenDialog(getScene() == null ? null : getScene().getWindow());
        if (file == null) return;
        Optional<char[]> password = askPassword("Import snapshot", false);
        if (password.isEmpty()) return;
        Thread.ofVirtual().name("browser-state-import").start(() -> {
            try {
                var snapshot = BrowserStateInspector.open(Files.readAllBytes(file.toPath()), password.get());
                int n = inspector.get().apply(snapshot, s.origin()).get(60, java.util.concurrent.TimeUnit.SECONDS);
                Platform.runLater(() -> { status.setText("Reapplied " + n + " cookie(s) and item(s) to " + s.origin() + "."); refresh(); });
            } catch (Exception ex) {
                Platform.runLater(() -> status.setText("Snapshot not applied: " + rootMessage(ex)));
            } finally {
                Arrays.fill(password.get(), '\0');
            }
        });
    }

    private FileChooser chooser(String title) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(title);
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Harpoon browser state (sensitive)", "*" + BrowserStateInspector.SNAPSHOT_EXTENSION));
        if (projectDir != null) {
            Path dir = projectDir.resolve(ProjectArchiver.SENSITIVE_DIR);
            try { Files.createDirectories(dir); chooser.setInitialDirectory(dir.toFile()); } catch (Exception ignored) { }
        }
        return chooser;
    }

    private static Optional<char[]> askPassword(String title, boolean confirm) {
        Dialog<char[]> d = Ui.styleDialog(new Dialog<>());
        d.setTitle(title);
        d.setHeaderText("This snapshot contains session secrets (cookies and storage)." + (confirm ? " Choose a password of at least 8 characters." : ""));
        PasswordField first = new PasswordField(), second = new PasswordField();
        first.setPromptText("Password");
        second.setPromptText("Repeat password");
        d.getDialogPane().setContent(confirm ? new VBox(8, first, second) : new VBox(8, first));
        d.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        d.getDialogPane().lookupButton(ButtonType.OK).disableProperty().bind(confirm
                ? first.textProperty().length().lessThan(8).or(first.textProperty().isNotEqualTo(second.textProperty()))
                : first.textProperty().isEmpty());
        d.setResultConverter(b -> b == ButtonType.OK ? first.getText().toCharArray() : null);
        return d.showAndWait();
    }

    private static String safeName(String origin) {
        return origin.replaceAll("^[a-z]+://", "").replaceAll("[^A-Za-z0-9.-]", "_");
    }

    private static String rootMessage(Throwable t) {
        while ((t instanceof java.util.concurrent.CompletionException || t instanceof java.util.concurrent.ExecutionException) && t.getCause() != null) t = t.getCause();
        return t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
    }
}
