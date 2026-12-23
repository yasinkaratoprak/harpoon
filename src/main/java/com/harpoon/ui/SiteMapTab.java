package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Scope;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Proxy'den geçen trafiği host ve yol segmentlerine göre ağaçta toplayan hedef haritası.
 * Aynı yola tekrar istek gelirse düğüm yeniden kullanılır ve en son kayıtla güncellenir.
 */
final class SiteMapTab extends Tab {

    /** Ağaç düğümü: çocuklarını addan hızlı bulmak için tutar, bu yola ait en son kaydı taşır. */
    private static final class Node extends TreeItem<String> {
        final Map<String, Node> kids = new HashMap<>();
        Entry entry;

        Node(String name) {
            super(name);
        }

        /** Çocuğu bulur; yoksa alfabetik sırayı koruyarak ekler. */
        Node child(String name) {
            Node n = kids.get(name);
            if (n != null) {
                return n;
            }
            n = new Node(name);
            kids.put(name, n);
            List<TreeItem<String>> list = getChildren();
            int lo = 0;
            int hi = list.size();
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (list.get(mid).getValue().compareToIgnoreCase(name) < 0) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            list.add(lo, n);
            return n;
        }
    }

    private final Node root = new Node("");
    private final TreeView<String> tree = new TreeView<>(root);
    private final BodyPane request = new BodyPane(false);
    private final BodyPane response = new BodyPane(false);

    SiteMapTab(Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<Entry> onActiveScan, Consumer<Entry> sendToNotebook,
               Scope scope, Runnable onScopeChanged) {
        this(sendToRequester, sendToFuzzer, onActiveScan, sendToNotebook, scope, onScopeChanged, null);
    }

    /** @param tags etiket/yer imi deposu; {@code null} ise bağlam menüsünde etiket öğeleri yer almaz */
    SiteMapTab(Consumer<Entry> sendToRequester, Consumer<Entry> sendToFuzzer,
               Consumer<Entry> onActiveScan, Consumer<Entry> sendToNotebook,
               Scope scope, Runnable onScopeChanged, com.harpoon.core.TagStore tags) {
        super("Site Map");
        setClosable(false);

        root.setExpanded(true);
        tree.setShowRoot(false);

        // Yalnızca kaydı olan düğümlerde (tam istek yolu) menü etkin olsun.
        SendToMenu.Builder menu = SendToMenu.forEntry(tree, this::selectedEntry)
                .entry(SendToMenu.Destination.REQUESTER, sendToRequester)
                .entry(SendToMenu.Destination.FUZZER, sendToFuzzer)
                .entry(SendToMenu.Destination.ACTIVE_SCAN, onActiveScan)
                .entry(SendToMenu.Destination.NOTEBOOK, sendToNotebook)
                .separator()
                .entry(SendToMenu.Destination.ADD_TO_SCOPE, e -> {
                    scope.add(e.host());
                    onScopeChanged.run();
                })
                .separator()
                .copyUrl().copyAs()
                .disableWithoutSelection();
        if (tags != null) {
            List<javafx.scene.control.MenuItem> tagItems = TagEditor.menuItems(tags, () -> {
                Entry e = selectedEntry();
                return e == null ? null : com.harpoon.core.TagStore.history(e.id());
            }, () -> {
                Entry e = selectedEntry();
                return e == null ? "" : e.method() + " " + e.host() + e.path();
            }, tree);
            menu.separator().custom(tagItems.get(0)).custom(tagItems.get(1));
        }
        menu.custom(HarDialogs.exportItem(tree, "Export as HAR (selected)…", () -> {
            Entry selected = selectedEntry();
            return selected == null ? null : () -> List.of(FullEntries.fullNow(selected));
        }));
        tree.setContextMenu(menu.build());
        tree.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (ev.isControlDown() || ev.isMetaDown()) {
                Entry sel = selectedEntry();
                if (sel == null) {
                    return;
                }
                if (ev.getCode() == KeyCode.R) {
                    sendToRequester.accept(sel);
                    ev.consume();
                } else if (ev.getCode() == KeyCode.I) {
                    sendToFuzzer.accept(sel);
                    ev.consume();
                }
            }
        });
        tree.getSelectionModel().selectedItemProperty().addListener((o, old, item) -> show(item));

        Button clear = new Button("Clear");
        clear.setOnAction(a -> clearMap());
        HBox bar = new HBox(8, clear);
        bar.setPadding(new Insets(6));
        bar.setAlignment(Pos.CENTER_LEFT);

        SplitPane detail = new SplitPane(Ui.titled("Request", request), Ui.titled("Response", response));
        SplitPane main = new SplitPane(Ui.withPlaceholder(tree, "No hosts yet. Recorded and crawled requests appear here by host and path."), detail);
        main.setDividerPositions(0.3);

        BorderPane layout = new BorderPane(main);
        layout.setTop(bar);
        setContent(layout);
    }

    /** Yeni trafik geldikçe çağrılır (FX thread'inde). Kaydı ilgili host/yol düğümüne yerleştirir. */
    void add(Entry e) { add(e, false); }
    /** Importing never enters History, scanners or Scope; method leaves make unseen endpoints explicit. */
    void addImported(Entry e) { add(e, true); }
    private void add(Entry e, boolean imported) {
        boolean defaultPort = e.port() == (e.tls() ? 443 : 80);
        String hostLabel = (e.tls() ? "🔒 " : "") + e.host() + (defaultPort ? "" : ":" + e.port());
        boolean newHost = !root.kids.containsKey(hostLabel);
        Node node = root.child(hostLabel);
        if (newHost) {      // later requests leave a host the user collapsed as it is
            node.setExpanded(true);
        }

        String path = e.path() == null ? "" : e.path();
        String query = null;
        int q = path.indexOf('?');
        if (q >= 0) {
            query = path.substring(q);
            path = path.substring(0, q);
        }
        int hash = path.indexOf('#');
        if (hash >= 0) {
            path = path.substring(0, hash);
        }

        String[] raw = path.split("/");
        int count = 0;
        String[] segs = new String[raw.length];
        for (String s : raw) {
            if (!s.isEmpty()) {
                segs[count++] = s;
            }
        }
        if (count == 0) {
            // Kök yolu: sorgu yoksa host düğümünün kendisi, varsa "/?..." yaprağı.
            if (query != null) {
                node = node.child("/" + query);
            }
        } else {
            for (int i = 0; i < count; i++) {
                String name = segs[i];
                if (i == count - 1 && query != null) {
                    name += query;
                } else if (i == count - 1 && path.endsWith("/")) {
                    name += "/";
                }
                node = node.child(name);
            }
        }
        String importedKey = e.method() + " [imported, not seen]";
        if (imported && node.entry != null && !node.entry.imported() && node.entry.method().equals(e.method())) return;
        if (imported) { Node leaf = node.child(importedKey); leaf.entry = e; return; }
        Node unseen = node.kids.remove(importedKey);
        if (unseen != null) node.getChildren().remove(unseen);
        if (node.entry != null && !node.entry.imported() && node.entry.id() > e.id()) {
            return;     // a reopened project is loaded newest first: the latest exchange stays on the node
        }
        node.entry = e;

        // Şu an seçili düğüm güncellendiyse ayrıntıları tazele.
        if (tree.getSelectionModel().getSelectedItem() == node) {
            show(node);
        }
    }

    /** Ağacı ve ayrıntı alanlarını boşaltır. */
    void clearMap() {
        tree.getSelectionModel().clearSelection();
        root.kids.clear();
        root.getChildren().clear();
        request.clear();
        response.clear();
    }

    private Entry selectedEntry() {
        TreeItem<String> item = tree.getSelectionModel().getSelectedItem();
        return item instanceof Node n ? n.entry : null;
    }

    private void show(TreeItem<String> item) {
        Entry e = item instanceof Node n ? n.entry : null;
        if (e == null) {
            request.clear();
            response.clear();
            return;
        }
        var rv = RawHttp.toView(e.request(), false);
        request.showHeadAndBody(rv.text(), rv.bodyCharset());
        if (e.imported()) {
            response.showPlain("(Imported OpenAPI template — not seen in traffic; no request sent.)");
        } else if (e.response() == null) {
            response.showPlain("(no response received)");
        } else {
            var resV = RawHttp.toView(e.response(), true);
            response.showView(resV);
        }
        FullEntries.showStored(e, () -> selectedEntry() == e, full -> {
            var fullReq = RawHttp.toView(full.request(), false);
            request.showHeadAndBody(fullReq.text(), fullReq.bodyCharset());
            if (!full.imported() && full.response() != null) {
                response.showView(RawHttp.toView(full.response(), true));
            }
        });
    }
}
