package com.harpoon.ui;

import com.harpoon.core.HttpParts;
import com.harpoon.core.HttpParts.NameValue;
import com.harpoon.core.RawHttp;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Insets;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TitledPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.function.Function;

/** Bir HTTP isteğini bileşenlerine ayırıp katlanabilir tablolarda gösterir. */
final class InspectorTab extends Tab {

    private final Label summary = new Label();
    private final TableView<NameValue> headers = table("No HTTP headers");
    private final TableView<NameValue> query = table("No query parameters in URL");
    private final TableView<NameValue> cookies = table("No Cookie header present");
    private final TableView<NameValue> form = table("No form/body parameters");
    private final BodyPane body = new BodyPane(false);

    private final TitledPane headersPane;
    private final TitledPane queryPane;
    private final TitledPane cookiesPane;
    private final TitledPane formPane;
    private final TitledPane bodyPane;

    InspectorTab() {
        super("Inspector");
        setClosable(false);

        headersPane = collapsible("Headers (0)", headers);
        queryPane = collapsible("Query Parameters (0)", query);
        cookiesPane = collapsible("Cookies (0)", cookies);
        formPane = collapsible("Body Parameters (0)", form);
        bodyPane = collapsibleBody("Body (raw)", body);
        // Henüz istek yüklenmediyse boş bölümler kapalı başlar (yüklenince de boş olanlar kapanıyor).
        for (TitledPane pane : new TitledPane[] {headersPane, queryPane, cookiesPane, formPane, bodyPane}) {
            pane.setExpanded(false);
        }

        summary.setText("No request loaded. Right-click a request in HTTP History and choose 'Send to Inspector'.");
        summary.setPadding(new Insets(6));
        VBox sections = new VBox(6, headersPane, queryPane, cookiesPane, formPane, bodyPane);
        sections.setPadding(new Insets(6));

        ScrollPane scroll = new ScrollPane(sections);
        scroll.setFitToWidth(true);
        VBox root = new VBox(summary, scroll);
        VBox.setVgrow(scroll, Priority.ALWAYS);
        setContent(root);
    }

    /** Bir istek wire'ını yükler ve tabloları doldurur (FX thread'inde çağrılmalıdır). */
    void setRequest(byte[] wire) {
        HttpParts.Parsed p = HttpParts.parseRequest(wire);
        summary.setText("Method: " + p.method() + "   Path: " + p.path() + "   Version: " + p.version());
        headers.getItems().setAll(p.headers());
        query.getItems().setAll(p.query());
        cookies.getItems().setAll(p.cookies());
        form.getItems().setAll(p.form());

        updateSection(headersPane, "Headers", headers);
        updateSection(queryPane, "Query Parameters", query);
        updateSection(cookiesPane, "Cookies", cookies);
        updateSection(formPane, "Body Parameters", form);

        var v = RawHttp.toView(wire, false);
        int sep = v.text().indexOf("\n\n");
        String head = sep < 0 ? v.text() : v.text().substring(0, sep);
        int bodyLen = v.bodyBytes() == null ? 0 : v.bodyBytes().length;
        bodyPane.setText("Body (" + bodyLen + " bytes)");
        bodyPane.setExpanded(bodyLen > 0);
        body.showBodyOnly(v.bodyBytes(), v.bodyCharset(), head);
    }

    private static void updateSection(TitledPane pane, String baseTitle, TableView<NameValue> table) {
        int count = table.getItems().size();
        pane.setText(baseTitle + " (" + count + ")");
        pane.setExpanded(count > 0);
        double height = count == 0 ? 72 : Math.min(220, 32 + count * 26.0);
        table.setPrefHeight(height);
    }

    private static TableView<NameValue> table(String placeholder) {
        TableView<NameValue> t = new TableView<>();
        t.getColumns().add(column("Name", 220, NameValue::name));
        t.getColumns().add(column("Value", 520, NameValue::value));
        t.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        t.setPlaceholder(Ui.placeholder(placeholder));
        t.setPrefHeight(120);
        return t;
    }

    private static TableColumn<NameValue, String> column(String title, double width, Function<NameValue, String> f) {
        TableColumn<NameValue, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }

    private static TitledPane collapsible(String title, TableView<NameValue> table) {
        TitledPane tp = new TitledPane(title, table);
        tp.setAnimated(false);
        tp.setExpanded(true);
        return tp;
    }

    private static TitledPane collapsibleBody(String title, BodyPane pane) {
        var container = pane.container();
        container.setPrefHeight(180);
        VBox box = new VBox(4, pane.modeBar(), container);
        box.setPadding(new Insets(4));
        TitledPane tp = new TitledPane(title, box);
        tp.setAnimated(false);
        tp.setExpanded(true);
        return tp;
    }
}
