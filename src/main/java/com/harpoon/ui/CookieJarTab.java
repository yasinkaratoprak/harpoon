package com.harpoon.ui;

import com.harpoon.core.CookieJar;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.Tab;
import javafx.scene.control.TextField;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeTableColumn;
import javafx.scene.control.TreeTableView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Config → Cookie jar: cookies observed in recorded responses, grouped by domain, with an editor. The jar only
 * reaches a request through Requester's opt-in "Apply cookie jar"; values are masked here unless shown on purpose.
 */
final class CookieJarTab extends Tab {

    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    private final CookieJar jar;
    private final TreeTableView<CookieJar.Cookie> tree = new TreeTableView<>();
    private final TextField search = new TextField();
    private final CheckBox showValues = new CheckBox("Show values");
    private final Label status = new Label();
    private final TextField name = new TextField(), value = new TextField(), domain = new TextField(), path = new TextField(),
            expires = new TextField();
    private final CheckBox hostOnly = new CheckBox("Host-only"), secure = new CheckBox("Secure"), httpOnly = new CheckBox("HttpOnly");
    private final ComboBox<CookieJar.SameSite> sameSite = new ComboBox<>();
    private final AtomicBoolean pending = new AtomicBoolean();
    /** Set while {@link #refresh} rebuilds the tree: the selection it restores is not a choice of the user. */
    private boolean refreshing;
    /** The form as {@link #edit} filled it, to tell whether the user has changed it since. */
    private List<Object> loadedForm = List.of();

    CookieJarTab(CookieJar jar) {
        super("Cookie jar");
        setClosable(false);
        this.jar = jar;

        TreeTableColumn<CookieJar.Cookie, String> nameCol = column("Name / domain", 230, c -> c == null ? "" : c.name());
        TreeTableColumn<CookieJar.Cookie, String> valueCol = column("Value", 220,
                c -> c == null ? "" : showValues.isSelected() ? c.value() : mask(c.value()));
        TreeTableColumn<CookieJar.Cookie, String> pathCol = column("Path", 110, c -> c == null ? "" : c.path());
        TreeTableColumn<CookieJar.Cookie, String> expiresCol = column("Expires", 200, c -> c == null ? "" : expiry(c, System.currentTimeMillis()));
        TreeTableColumn<CookieJar.Cookie, String> flagsCol = column("Flags", 220, c -> c == null ? "" : flags(c));
        nameCol.setCellValueFactory(cell -> {
            TreeItem<CookieJar.Cookie> item = cell.getValue();
            if (item.getValue() == null) return new ReadOnlyStringWrapper(String.valueOf(item.getGraphic() == null ? "" : ((Label) item.getGraphic()).getText()));
            return new ReadOnlyStringWrapper(item.getValue().name());
        });
        tree.getColumns().addAll(List.of(nameCol, valueCol, pathCol, expiresCol, flagsCol));
        tree.setShowRoot(false);
        tree.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        tree.setPlaceholder(Ui.placeholder("No cookies yet. Set-Cookie headers of recorded responses appear here."));
        tree.getSelectionModel().selectedItemProperty().addListener((o, a, b) -> {
            if (!refreshing) edit(b == null ? null : b.getValue());
        });

        search.setPromptText("Filter by domain or name…");
        search.setPrefColumnCount(18);
        search.textProperty().addListener((o, a, b) -> refresh());
        showValues.selectedProperty().addListener((o, a, b) -> tree.refresh());
        Button clearExpired = new Button("Clear expired");
        clearExpired.setOnAction(e -> status.setText("Removed " + jar.clearExpired(System.currentTimeMillis()) + " expired cookie(s)."));
        Button delete = new Button("Delete selected");
        delete.setOnAction(e -> deleteSelected());

        name.setPromptText("name"); value.setPromptText("value"); domain.setPromptText("example.com");
        path.setPromptText("/"); expires.setPromptText("blank = session, 2026-12-31 or +7d");
        expires.setPrefColumnCount(16);
        sameSite.getItems().addAll(CookieJar.SameSite.values());
        sameSite.setValue(CookieJar.SameSite.DEFAULT);
        sameSite.setConverter(new javafx.util.StringConverter<>() {
            @Override public String toString(CookieJar.SameSite s) { return s == null ? "" : "SameSite: " + s.label(); }
            @Override public CookieJar.SameSite fromString(String s) { return null; }
        });
        hostOnly.setSelected(true);
        Button save = new Button("Add / update");
        save.setOnAction(e -> saveForm());
        Button blank = new Button("New");
        blank.setOnAction(e -> { tree.getSelectionModel().clearSelection(); edit(null); });

        for (Region r : new Region[] {clearExpired, delete, save, blank, showValues, hostOnly, secure, httpOnly, sameSite}) {
            r.setMinWidth(Region.USE_PREF_SIZE);
        }
        FlowPane bar = new FlowPane(8, 6, search, showValues, clearExpired, delete);
        bar.setPadding(new Insets(6));
        FlowPane form = new FlowPane(8, 6, name, value, domain, path, expires, hostOnly, secure, httpOnly, sameSite, save, blank);
        status.setWrapText(true);
        VBox bottom = new VBox(6, Ui.hint("Observed from recorded responses (RFC 6265bis rules). Requester adds jar cookies only "
                + "when its \"Apply cookie jar\" option is ticked; proxy traffic is never changed."), form, status);
        bottom.setPadding(new Insets(6));
        BorderPane root = new BorderPane(tree);
        root.setTop(bar);
        root.setBottom(bottom);
        setContent(root);

        jar.onChange(() -> {
            if (pending.compareAndSet(false, true)) Platform.runLater(() -> { pending.set(false); refresh(); });
        });
        refresh();
    }

    private TreeTableColumn<CookieJar.Cookie, String> column(String title, double width, java.util.function.Function<CookieJar.Cookie, String> text) {
        TreeTableColumn<CookieJar.Cookie, String> col = new TreeTableColumn<>(title);
        col.setPrefWidth(width);
        col.setCellValueFactory(cell -> new ReadOnlyStringWrapper(text.apply(cell.getValue().getValue())));
        return col;
    }

    /** Runs for every Set-Cookie that is recorded, so it leaves selection, collapsed domains and the form alone. */
    void refresh() {
        TreeItem<CookieJar.Cookie> focused = tree.getSelectionModel().getSelectedItem();
        CookieJar.Cookie edited = focused == null ? null : focused.getValue();
        Set<Object> selected = new HashSet<>();
        for (var item : tree.getSelectionModel().getSelectedItems()) {
            if (item != null) selected.add(id(item));
        }
        Set<Object> collapsed = new HashSet<>();
        if (tree.getRoot() != null) {
            for (var group : tree.getRoot().getChildren()) {
                if (!group.isExpanded()) collapsed.add(id(group));
            }
        }
        String q = search.getText() == null ? "" : search.getText().strip().toLowerCase(Locale.ROOT);
        Map<String, TreeItem<CookieJar.Cookie>> groups = new LinkedHashMap<>();
        int shown = 0;
        for (CookieJar.Cookie c : jar.all()) {
            if (!q.isEmpty() && !c.domain().contains(q) && !c.name().toLowerCase(Locale.ROOT).contains(q)) continue;
            TreeItem<CookieJar.Cookie> group = groups.computeIfAbsent(c.domain(), d -> {
                TreeItem<CookieJar.Cookie> g = new TreeItem<>(null, new Label(d));
                g.setExpanded(!collapsed.contains(d));
                return g;
            });
            group.getChildren().add(new TreeItem<>(c));
            shown++;
        }
        groups.forEach((d, g) -> ((Label) g.getGraphic()).setText(d + "  (" + g.getChildren().size() + ")"));
        TreeItem<CookieJar.Cookie> root = new TreeItem<>();
        root.getChildren().addAll(groups.values());
        TreeItem<CookieJar.Cookie> focusedNow = null;
        refreshing = true;
        try {
            tree.setRoot(root);
            tree.getSelectionModel().clearSelection();
            for (var group : root.getChildren()) {
                if (selected.contains(id(group))) tree.getSelectionModel().select(group);
                for (var item : group.getChildren()) {
                    if (!group.isExpanded() || !selected.contains(id(item))) continue;
                    if (edited != null && id(item).equals(edited.key())) focusedNow = item;
                    else tree.getSelectionModel().select(item);
                }
            }
            if (focusedNow != null) tree.getSelectionModel().select(focusedNow);
        } finally {
            refreshing = false;
        }
        if (edited != null && focusedNow == null) edit(null);
        else if (focusedNow != null && loadedForm.equals(form())) edit(focusedNow.getValue());
        status.setText(shown + " cookie(s) in " + groups.size() + " domain(s).");
    }

    /** What stays the same when the tree is rebuilt: the key of a cookie, the domain of a group. */
    private static Object id(TreeItem<CookieJar.Cookie> item) {
        return item.getValue() != null ? item.getValue().key() : item.getChildren().getFirst().getValue().domain();
    }

    private List<Object> form() {
        return Arrays.asList(name.getText(), value.getText(), domain.getText(), path.getText(), expires.getText(),
                hostOnly.isSelected(), secure.isSelected(), httpOnly.isSelected(), sameSite.getValue());
    }

    private void edit(CookieJar.Cookie c) {
        name.setText(c == null ? "" : c.name());
        value.setText(c == null ? "" : c.value());
        domain.setText(c == null ? "" : c.domain());
        path.setText(c == null ? "/" : c.path());
        expires.setText(c == null || !c.persistent() ? "" : WHEN.format(Instant.ofEpochMilli(Math.max(0, c.expiresAt()))).replace(" UTC", ""));
        hostOnly.setSelected(c == null || c.hostOnly());
        secure.setSelected(c != null && c.secure());
        httpOnly.setSelected(c != null && c.httpOnly());
        sameSite.setValue(c == null ? CookieJar.SameSite.DEFAULT : c.sameSite());
        loadedForm = form();
    }

    void saveForm() {
        try {
            long now = System.currentTimeMillis();
            Long expiry = parseExpiry(expires.getText(), now);
            var c = new CookieJar.Cookie(name.getText().strip(), value.getText(), domain.getText().strip(), hostOnly.isSelected(),
                    path.getText().strip(), expiry == null ? Long.MAX_VALUE : expiry, expiry != null, secure.isSelected(),
                    httpOnly.isSelected(), sameSite.getValue(), now);
            var selected = tree.getSelectionModel().getSelectedItem();
            jar.put(c);
            // Editing the name, domain, flag or path of a selected cookie replaces it rather than adding a copy.
            if (selected != null && selected.getValue() != null && !selected.getValue().key().equals(c.key())) jar.delete(selected.getValue());
            status.setText("Saved " + (c.name().isEmpty() ? "(nameless)" : c.name()) + " for " + c.domain() + c.path() + ".");
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    private void deleteSelected() {
        List<CookieJar.Cookie> picked = new ArrayList<>();
        for (var item : tree.getSelectionModel().getSelectedItems()) {
            if (item == null) continue;
            if (item.getValue() != null) picked.add(item.getValue());
            else item.getChildren().forEach(child -> picked.add(child.getValue()));
        }
        if (picked.isEmpty()) { status.setText("Select cookies or a domain to delete."); return; }
        picked.forEach(jar::delete);
        status.setText("Deleted " + picked.size() + " cookie(s).");
    }

    /** blank → session; "+7d", "+12h" or "+30m" → relative; "2026-12-31" or "2026-12-31 10:00" (UTC) → absolute. */
    static Long parseExpiry(String text, long now) {
        String s = text == null ? "" : text.strip();
        if (s.isEmpty()) return null;
        var rel = java.util.regex.Pattern.compile("\\+(\\d{1,6})([dhm])").matcher(s);
        if (rel.matches()) {
            long n = Long.parseLong(rel.group(1));
            Duration d = switch (rel.group(2)) { case "d" -> Duration.ofDays(n); case "h" -> Duration.ofHours(n); default -> Duration.ofMinutes(n); };
            return now + d.toMillis();
        }
        try {
            if (s.matches("\\d{4}-\\d{2}-\\d{2}")) return LocalDate.parse(s).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
            if (s.matches("\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}")) return java.time.LocalDateTime.parse(s.replace(' ', 'T')).toInstant(ZoneOffset.UTC).toEpochMilli();
            return Instant.parse(s).toEpochMilli();
        } catch (java.time.DateTimeException e) {
            throw new IllegalArgumentException("Expiry: leave blank for a session cookie, or use 2026-12-31, 2026-12-31 10:00 or +7d");
        }
    }

    static String expiry(CookieJar.Cookie c, long now) {
        if (!c.persistent()) return "Session";
        if (c.expired(now)) return "Expired";
        Duration left = Duration.ofMillis(c.expiresAt() - now);
        String in = left.toDays() > 0 ? left.toDays() + " d" : left.toHours() > 0 ? left.toHours() + " h" : Math.max(1, left.toMinutes()) + " min";
        return "in " + in + " (" + WHEN.format(Instant.ofEpochMilli(c.expiresAt())) + ")";
    }

    private static String flags(CookieJar.Cookie c) {
        List<String> f = new ArrayList<>();
        if (c.hostOnly()) f.add("host-only");
        if (c.secure()) f.add("Secure");
        if (c.httpOnly()) f.add("HttpOnly");
        if (c.sameSite() != CookieJar.SameSite.DEFAULT) f.add("SameSite=" + c.sameSite().label());
        return String.join(", ", f);
    }

    static String mask(String v) {
        if (v.isEmpty()) return "";
        return v.length() <= 4 ? "••••" : v.substring(0, 2) + "••••" + " (" + v.length() + " chars)";
    }
}
