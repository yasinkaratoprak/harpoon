package com.harpoon.ui;

import com.harpoon.core.AccessControlChecker;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Identity;
import com.harpoon.core.RawHttp;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Yetki matrisi (IDOR/BOLA) testi arayüzü: bir taban isteği, "Kullanıcı B", "Kimliksiz" gibi
 * farklı kimliklerin header/cookie'leriyle tekrar gönderip hangi kimliklerin de başarılı yanıt
 * aldığını gösterir. Gerçek test mantığı {@link AccessControlChecker}'dadır; bu sınıf yalnızca
 * arayüzdür.
 */
final class AccessControlTab extends Tab {

    private final Engine engine;
    private final TextField host = new TextField();
    private final TextField port = new TextField();
    private final CheckBox tls = new CheckBox("HTTPS");
    private final TextArea baseline = Ui.mono(true);
    private final VBox identityList = new VBox(6);
    private final List<IdentityRow> rows = new ArrayList<>();
    private final Button test = new Button("Run test");
    private final Label status = new Label();
    private final ObservableList<AccessControlChecker.IdentityResult> results = FXCollections.observableArrayList();
    private final javafx.collections.transformation.FilteredList<AccessControlChecker.IdentityResult> shownResults =
            new javafx.collections.transformation.FilteredList<>(results);
    private final CheckBox suspiciousOnly = new CheckBox("Show suspicious only");
    private final TableView<AccessControlChecker.IdentityResult> table = new TableView<>();
    /** Baseline'ın geldiği History kaydı (0 = yok); kapsam kapısının denetim kaydına yazılır. */
    private long sourceEntryId;
    private final BodyPane reqDetail = new BodyPane(false);
    private final BodyPane resDetail = new BodyPane(false);
    private Charset charset = StandardCharsets.UTF_8;

    AccessControlTab(Engine engine) {
        super("Access Control");
        this.engine = engine;
        setClosable(false);

        host.setPromptText("host");
        host.setPrefColumnCount(20);
        port.setPromptText("port");
        port.setPrefColumnCount(5);

        rows.add(new IdentityRow("User B", ""));
        rows.add(new IdentityRow("Unauthenticated", ""));
        identityList.getChildren().addAll(rows);

        Button addIdentity = new Button("Add identity");
        addIdentity.setOnAction(a -> {
            IdentityRow row = new IdentityRow("", "");
            rows.add(row);
            identityList.getChildren().add(row);
        });

        test.getStyleClass().add("button-primary");
        test.setOnAction(a -> runTest());

        buildTable();

        HBox topBar = new HBox(8, new Label("Host:"), host, new Label("Port:"), port, tls);
        topBar.setPadding(new Insets(6));
        topBar.setAlignment(Pos.CENTER_LEFT);

        VBox baselineBox = new VBox(2, new Label("Baseline request"), baseline);
        VBox.setVgrow(baseline, Priority.ALWAYS);
        baselineBox.setPadding(new Insets(4));

        HBox identityBar = new HBox(8, addIdentity);
        identityBar.setAlignment(Pos.CENTER_LEFT);
        VBox identityBox = new VBox(6, new Label("Identities"), identityList, identityBar);
        identityBox.setPadding(new Insets(4));

        SplitPane topSplit = new SplitPane(baselineBox, identityBox);
        topSplit.setOrientation(Orientation.HORIZONTAL);
        topSplit.setDividerPositions(0.5);

        suspiciousOnly.selectedProperty().addListener((o, was, now) ->
                shownResults.setPredicate(now ? r -> r.suspiciousAccess() : r -> true));
        FlowPane testBar = new FlowPane(8, 6, test, status, suspiciousOnly);
        testBar.setPadding(new Insets(6));
        testBar.setAlignment(Pos.CENTER_LEFT);
        testBar.setRowValignment(VPos.CENTER);

        VBox tableBox = new VBox(2, testBar, table);
        VBox.setVgrow(table, Priority.ALWAYS);

        SplitPane detailSplit = new SplitPane(Ui.titled("Request", reqDetail), Ui.titled("Response", resDetail));
        SplitPane bottomSplit = new SplitPane(tableBox, detailSplit);
        bottomSplit.setDividerPositions(0.45);

        SplitPane mainSplit = new SplitPane(topSplit, bottomSplit);
        mainSplit.setOrientation(Orientation.VERTICAL);
        mainSplit.setDividerPositions(0.42);

        BorderPane root = new BorderPane(mainSplit);
        root.setTop(topBar);
        setContent(root);
    }

    /** Dışarıdan (ör. Geçmiş'te sağ tık) baseline isteği doldurmak için. */
    public void setBaseline(Entry e) {
        sourceEntryId = e.id();
        var view = RawHttp.toView(e.request(), false);
        charset = view.bodyCharset();
        baseline.setText(view.text());
        host.setText(e.host());
        port.setText(Integer.toString(e.port()));
        tls.setSelected(e.tls());
    }

    private void runTest() {
        int p;
        try {
            p = Integer.parseInt(port.getText().trim());
        } catch (NumberFormatException ex) {
            status.setText("Invalid port");
            return;
        }
        String h = host.getText().trim();
        if (h.isEmpty()) {
            status.setText("Host cannot be empty");
            return;
        }
        byte[] requestWire;
        try {
            requestWire = RawHttp.fromView(baseline.getText(), charset);
        } catch (RuntimeException ex) {
            status.setText("Failed to parse baseline request: " + ex.getMessage());
            return;
        }
        String[] firstLine = RawHttp.firstLine(requestWire).split(" ", 3);
        String method = firstLine.length > 0 ? firstLine[0] : "";
        String path = firstLine.length > 1 ? firstLine[1] : "";
        Entry baselineEntry = new Entry(0, System.currentTimeMillis(), tls.isSelected(), h, p,
                method, path, 0, requestWire, null, 0);

        List<Identity> identities = new ArrayList<>();
        for (IdentityRow row : rows) {
            String name = row.name().trim();
            if (!name.isEmpty()) {
                identities.add(new Identity(name, row.headerBlock()));
            }
        }
        if (identities.isEmpty()) {
            status.setText("Add at least one identity (at least one row with a non-empty name field is required)");
            return;
        }

        test.setDisable(true);
        status.setText("Testing…");
        results.clear();
        reqDetail.clear();
        resDetail.clear();
        AccessControlChecker checker = new AccessControlChecker(com.harpoon.core.ScopeGuard.tagEntry(sourceEntryId,
                engine.senderFor(com.harpoon.core.ScopeGuard.Source.ACCESS_CHECK)), engine.scope);
        checker.check(baselineEntry, identities).whenComplete((report, err) -> Platform.runLater(() -> {
            test.setDisable(false);
            if (err != null) {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                status.setText("Failed");
                Ui.showAlert(Alert.AlertType.ERROR, cause.getMessage());
                return;
            }
            results.setAll(report.perIdentity());
            if (!shownResults.isEmpty()) {
                table.getSelectionModel().selectFirst();
            }
            status.setText("Baseline: " + report.baselineStatus() + " / " + report.baselineLength() + " bytes — "
                    + report.perIdentity().size() + " identities tested");
        }));
    }

    private void buildTable() {
        table.getColumns().add(column("Identity", 140, AccessControlChecker.IdentityResult::identityName));
        table.getColumns().add(Ui.numeric(column("Status", 70,
                r -> r.status() == 0 ? "-" : Integer.toString(r.status()))));
        table.getColumns().add(Ui.numeric(column("Size", 80, r -> Integer.toString(r.length()))));

        TableColumn<AccessControlChecker.IdentityResult, AccessControlChecker.IdentityResult> suspiciousCol =
                new TableColumn<>("Suspicious");
        suspiciousCol.setPrefWidth(90);
        suspiciousCol.setCellValueFactory(cd -> new ReadOnlyObjectWrapper<>(cd.getValue()));
        suspiciousCol.setCellFactory(c -> new TableCell<>() {
            @Override
            protected void updateItem(AccessControlChecker.IdentityResult item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("cell-suspicious-yes", "cell-suspicious-review", "cell-suspicious-no");
                if (empty || item == null) {
                    setText(null);
                } else if (item.suspiciousAccess()) {
                    setText("yes");
                    getStyleClass().add("cell-suspicious-yes");
                } else if (isInconclusive(item)) {
                    setText("review");
                    getStyleClass().add("cell-suspicious-review");
                } else {
                    setText("no");
                    getStyleClass().add("cell-suspicious-no");
                }
            }
        });
        table.getColumns().add(suspiciousCol);

        table.getColumns().add(column("Note", 320, AccessControlChecker.IdentityResult::note));
        Ui.sortable(table, shownResults);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No access control test results yet. Click Run test."));
        table.getSelectionModel().selectedItemProperty().addListener((o, old, r) -> showDetail(r));

        // Satır arka planını da önem/belirsizlik durumuna göre CSS sınıfıyla renklendir (:selected ezilmez).
        table.setRowFactory(t -> new TableRow<>() {
            @Override
            protected void updateItem(AccessControlChecker.IdentityResult item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("row-high", "row-low");
                if (!empty && item != null) {
                    if (item.suspiciousAccess()) {
                        getStyleClass().add("row-high");
                    } else if (isInconclusive(item)) {
                        getStyleClass().add("row-low");
                    }
                }
            }
        });
    }

    private void showDetail(AccessControlChecker.IdentityResult r) {
        if (r == null) {
            reqDetail.clear();
            resDetail.clear();
            return;
        }
        if (r.request() == null) {
            reqDetail.clear();
        } else {
            var rv = RawHttp.toView(r.request(), false);
            reqDetail.showHeadAndBody(rv.text(), rv.bodyCharset());
        }
        if (r.response() == null) {
            resDetail.showPlain("(" + (r.note() != null ? r.note() : "no response received") + ")");
        } else {
            var resView = RawHttp.toView(r.response(), true);
            resDetail.showView(resView);
        }
    }

    private static boolean isInconclusive(AccessControlChecker.IdentityResult item) {
        String note = item.note();
        return note != null && (note.startsWith("Inconclusive") || note.startsWith("Request failed"));
    }

    private static TableColumn<AccessControlChecker.IdentityResult, String> column(
            String title, double width, Function<AccessControlChecker.IdentityResult, String> f) {
        TableColumn<AccessControlChecker.IdentityResult, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    /** Tek bir kimlik satırı: isim alanı + ham header bloğu + kaldır butonu. */
    private final class IdentityRow extends HBox {
        private final TextField nameField = new TextField();
        private final TextArea headerArea = Ui.mono(true);

        IdentityRow(String name, String headerBlock) {
            super(6);
            nameField.setText(name);
            nameField.setPromptText("identity name");
            nameField.setPrefColumnCount(14);
            headerArea.setPrefRowCount(3);
            headerArea.setPrefColumnCount(42);
            headerArea.setMinWidth(0);      // gives way to the Remove button in a narrow window
            headerArea.setPromptText("Cookie: session=...\nAuthorization: Bearer ...");
            headerArea.setText(headerBlock);
            Button remove = new Button("Remove");
            remove.setMinWidth(Region.USE_PREF_SIZE);
            remove.setOnAction(a -> {
                rows.remove(this);
                identityList.getChildren().remove(this);
            });
            setAlignment(Pos.CENTER_LEFT);
            VBox headers = new VBox(2, new Label("Headers"), headerArea);
            headers.setMinWidth(0);
            HBox.setHgrow(headers, Priority.ALWAYS);
            getChildren().addAll(new VBox(2, new Label("Name"), nameField), headers, remove);
        }

        String name() {
            return nameField.getText() == null ? "" : nameField.getText();
        }

        String headerBlock() {
            return headerArea.getText() == null ? "" : headerArea.getText();
        }
    }
}
