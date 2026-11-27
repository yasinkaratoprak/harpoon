package com.harpoon.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.JsonTree;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuButton;
import javafx.scene.control.MenuItem;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeTableColumn;
import javafx.scene.control.TreeTableView;
import javafx.scene.control.cell.TextFieldTreeTableCell;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.util.StringConverter;

import java.util.Iterator;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The JSON mode of {@link BodyPane}: the body as a tree of keys, values and types, with inline value editing,
 * add / remove, change type and "copy JSON pointer". Edits go through {@link JsonTree} (copy on write, key order
 * kept) and are reported as the new body text; nothing is rewritten until the user actually edits.
 */
final class JsonTreePane extends BorderPane {

    /** Larger documents show a message instead of building a huge tree on the FX thread. */
    static final int MAX_NODES = 50_000;

    record Item(String pointer, String key, JsonNode node) {
    }

    private final TreeTableView<Item> tree = new TreeTableView<>();
    private final Label status = new Label();
    private final Button add = new Button("Add");
    private final Button remove = new Button("Remove");
    private final MenuButton changeType = new MenuButton("Type");
    private final Button copyPointer = new Button("Copy pointer");
    private JsonNode root;
    private boolean indented;
    private boolean editable;
    private Consumer<String> onChange = s -> { };

    JsonTreePane() {
        tree.setShowRoot(true);
        tree.setEditable(true);
        tree.setColumnResizePolicy(TreeTableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        tree.setPlaceholder(Ui.placeholder("This body is not valid JSON."));

        TreeTableColumn<Item, String> keyCol = new TreeTableColumn<>("Key");
        keyCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getValue().key()));
        keyCol.setPrefWidth(220);
        keyCol.setSortable(false);
        TreeTableColumn<Item, String> valueCol = new TreeTableColumn<>("Value");
        valueCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(valueText(c.getValue().getValue().node())));
        valueCol.setCellFactory(col -> new TextFieldTreeTableCell<>(new StringConverter<>() {
            @Override
            public String toString(String s) {
                return s;
            }

            @Override
            public String fromString(String s) {
                return s;
            }
        }) {
            @Override
            public void startEdit() {
                TreeItem<Item> ti = getTableRow() == null ? null : getTableRow().getTreeItem();
                if (editable && ti != null && !ti.getValue().node().isContainerNode()) {
                    super.startEdit();
                }
            }
        });
        valueCol.setOnEditCommit(e -> commitValue(e.getRowValue().getValue().pointer(), e.getNewValue()));
        valueCol.setSortable(false);
        valueCol.setEditable(true);
        TreeTableColumn<Item, String> typeCol = new TreeTableColumn<>("Type");
        typeCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(
                JsonTree.kind(c.getValue().getValue().node()).name().toLowerCase()));
        typeCol.setPrefWidth(90);
        typeCol.setMinWidth(Region.USE_PREF_SIZE);
        typeCol.setSortable(false);
        tree.getColumns().add(keyCol);
        tree.getColumns().add(valueCol);
        tree.getColumns().add(typeCol);

        add.setOnAction(a -> promptAdd());
        remove.setOnAction(a -> removeSelected());
        copyPointer.setOnAction(a -> copySelectedPointer());
        for (JsonTree.Kind k : JsonTree.Kind.values()) {
            MenuItem mi = new MenuItem(k.name().toLowerCase());
            mi.setOnAction(a -> changeSelectedType(k));
            changeType.getItems().add(mi);
        }
        MenuItem copyItem = new MenuItem("Copy JSON pointer");
        copyItem.setOnAction(a -> copySelectedPointer());
        tree.setContextMenu(new ContextMenu(copyItem));
        for (Region r : new Region[] {add, remove, changeType, copyPointer}) {
            r.setMinWidth(Region.USE_PREF_SIZE);
        }
        status.setWrapText(true);
        status.getStyleClass().add("hint-label");
        FlowPane bar = new FlowPane(6, 4, add, remove, changeType, copyPointer, status);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(4, 0, 4, 0));
        setTop(bar);
        setCenter(tree);
        tree.getSelectionModel().selectedItemProperty().addListener((o, was, now) -> updateButtons());
        updateButtons();
    }

    /**
     * Shows {@code bodyText} as a tree. {@code onChange} receives the new body text after each edit; it is never
     * called for a read-only pane.
     *
     * @return false when the text is not valid JSON (or too big for the tree); the pane then shows a message
     */
    boolean show(String bodyText, boolean editable, Consumer<String> onChange) {
        this.editable = editable;
        this.onChange = onChange == null ? s -> { } : onChange;
        try {
            root = JsonTree.parse(bodyText);
        } catch (RuntimeException e) {
            root = null;
            tree.setRoot(null);
            status.setText("Invalid JSON: nothing to show as a tree.");
            updateButtons();
            return false;
        }
        if (count(root, MAX_NODES + 1) > MAX_NODES) {
            root = null;
            tree.setRoot(null);
            status.setText("Too large for the tree view (over " + MAX_NODES + " nodes); use Raw or Pretty.");
            updateButtons();
            return false;
        }
        indented = JsonTree.looksIndented(bodyText);
        status.setText(editable ? "Double-click a value to edit it." : "Read-only view.");
        rebuild(null);
        return true;
    }

    private static int count(JsonNode n, int limit) {
        int total = 1;
        if (n.isContainerNode()) {
            for (JsonNode c : n) {
                total += count(c, limit - total);
                if (total > limit) {
                    return total;
                }
            }
        }
        return total;
    }

    private static String valueText(JsonNode n) {
        if (n.isObject()) {
            return "{" + n.size() + "}";
        }
        if (n.isArray()) {
            return "[" + n.size() + "]";
        }
        return n.isTextual() ? n.asText() : n.toString();
    }

    private void rebuild(String selectPointer) {
        TreeItem<Item> top = build(new Item("", "(root)", root), 0);
        tree.setRoot(top);
        if (selectPointer != null) {
            TreeItem<Item> hit = find(top, selectPointer);
            if (hit != null) {
                for (TreeItem<Item> p = hit.getParent(); p != null; p = p.getParent()) {
                    p.setExpanded(true);
                }
                tree.getSelectionModel().select(hit);
            }
        }
        updateButtons();
    }

    private TreeItem<Item> build(Item item, int depth) {
        TreeItem<Item> ti = new TreeItem<>(item);
        ti.setExpanded(depth < 2);
        JsonNode n = item.node();
        if (n.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> it = n.properties().iterator(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> f = it.next();
                ti.getChildren().add(build(new Item(JsonTree.child(item.pointer(), f.getKey()), f.getKey(), f.getValue()), depth + 1));
            }
        } else if (n.isArray()) {
            for (int i = 0; i < n.size(); i++) {
                ti.getChildren().add(build(new Item(JsonTree.child(item.pointer(), Integer.toString(i)),
                        "[" + i + "]", n.get(i)), depth + 1));
            }
        }
        return ti;
    }

    private static TreeItem<Item> find(TreeItem<Item> node, String pointer) {
        if (node.getValue().pointer().equals(pointer)) {
            return node;
        }
        for (TreeItem<Item> c : node.getChildren()) {
            TreeItem<Item> hit = find(c, pointer);
            if (hit != null) {
                return hit;
            }
        }
        return null;
    }

    private Item selected() {
        TreeItem<Item> ti = tree.getSelectionModel().getSelectedItem();
        return ti == null ? null : ti.getValue();
    }

    private void updateButtons() {
        Item sel = selected();
        boolean container = sel != null && sel.node().isContainerNode();
        add.setDisable(!editable || !container);
        remove.setDisable(!editable || sel == null || sel.pointer().isEmpty());
        changeType.setDisable(!editable || sel == null);
        copyPointer.setDisable(sel == null);
    }

    /** Takes the edited document as the new state, reports it as body text and redraws the tree. */
    private void applyEdit(JsonNode newRoot, String keepSelected) {
        root = newRoot;
        onChange.accept(JsonTree.serialize(root, indented));
        rebuild(keepSelected);
    }

    private void promptAdd() {
        Item sel = selected();
        if (sel == null || !editable) {
            return;
        }
        try {
            if (sel.node().isArray()) {
                int index = sel.node().size();
                applyEdit(JsonTree.addElement(root, sel.pointer(), JsonTree.defaultFor(JsonTree.Kind.STRING)),
                        JsonTree.child(sel.pointer(), Integer.toString(index)));
            } else if (sel.node().isObject()) {
                TextInputDialog dialog = Ui.styleDialog(new TextInputDialog());
                dialog.setTitle("Add key");
                dialog.setHeaderText(null);
                dialog.setContentText("Key:");
                dialog.showAndWait().ifPresent(key -> {
                    try {
                        applyEdit(JsonTree.addMember(root, sel.pointer(), key, JsonTree.defaultFor(JsonTree.Kind.STRING)),
                                JsonTree.child(sel.pointer(), key));
                    } catch (IllegalArgumentException e) {
                        status.setText(e.getMessage());
                    }
                });
            }
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
        }
    }

    private void removeSelected() {
        Item sel = selected();
        if (sel == null || !editable || sel.pointer().isEmpty()) {
            return;
        }
        try {
            String parent = sel.pointer().substring(0, sel.pointer().lastIndexOf('/'));
            applyEdit(JsonTree.remove(root, sel.pointer()), parent);
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
        }
    }

    private void changeSelectedType(JsonTree.Kind kind) {
        Item sel = selected();
        if (sel == null || !editable) {
            return;
        }
        applyEdit(JsonTree.replace(root, sel.pointer(), JsonTree.defaultFor(kind)), sel.pointer());
    }

    private void copySelectedPointer() {
        Item sel = selected();
        if (sel != null) {
            Ui.copyToClipboard(sel.pointer().isEmpty() ? "" : sel.pointer());
            status.setText("Copied JSON pointer " + (sel.pointer().isEmpty() ? "(root: empty)" : sel.pointer()));
        }
    }

    /** What the value cell editor does on commit: sets the scalar at {@code pointer} from typed text. */
    void commitValue(String pointer, String text) {
        if (!editable || root == null) {
            return;
        }
        try {
            applyEdit(JsonTree.setScalar(root, pointer, text), pointer);
        } catch (IllegalArgumentException e) {
            status.setText(e.getMessage());
        }
    }

    /** Test hook: the document as the pane currently holds it. */
    JsonNode document() {
        return root;
    }

    TreeTableView<Item> table() {
        return tree;
    }
}
