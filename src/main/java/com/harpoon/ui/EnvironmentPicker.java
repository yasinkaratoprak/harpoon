package com.harpoon.ui;

import com.harpoon.core.EnvironmentStore;
import javafx.application.Platform;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.List;

/**
 * "Environment" dropdown plus a status line, shared by Requester and Fuzzer. Picking an environment is the
 * explicit step that turns {@code {{key}}} substitution on for that tab's next send; "(none)" sends the text
 * exactly as typed. The list follows the {@link EnvironmentStore}, so adding, renaming or deleting an
 * environment in the manager shows up here at once, without restarting anything.
 */
final class EnvironmentPicker {

    static final String NONE = "(none)";

    private final EnvironmentStore store;
    private final ComboBox<String> combo = new ComboBox<>();
    private final Label indicator = new Label();
    private final HBox box;

    EnvironmentPicker(EnvironmentStore store) {
        this.store = store;
        combo.setMinWidth(Region.USE_PREF_SIZE);
        combo.setTooltip(new Tooltip("Replace {{key}} with this environment's values when sending. "
                + "(none) sends the text exactly as typed."));
        indicator.setWrapText(true);
        indicator.getStyleClass().add("hint-label");
        indicator.setVisible(false);
        indicator.setManaged(false);
        refresh();
        combo.setValue(NONE);
        box = Ui.labeled("Environment:", combo);
        WeakReference<EnvironmentPicker> self = new WeakReference<>(this);
        store.onChange(() -> Platform.runLater(() -> {
            EnvironmentPicker picker = self.get();
            if (picker != null) {
                picker.refresh();
            }
        }));
    }

    /** The "Environment: [dropdown]" pair, for a FlowPane toolbar. */
    HBox control() {
        return box;
    }

    /** Status line (substituted keys, unresolved warning); hidden while empty. */
    Label indicator() {
        return indicator;
    }

    ComboBox<String> combo() {
        return combo;
    }

    /** Name of the chosen environment, or {@code null} for (none) or one that no longer exists. */
    String selected() {
        String v = combo.getValue();
        return v == null || NONE.equals(v) || store.get(v) == null ? null : v;
    }

    /** Shows what the last send substituted; unresolved keys get the warning style. */
    void show(EnvironmentStore.Applied applied) {
        String text = applied == null ? "" : applied.summary();
        indicator.setText(text);
        indicator.setVisible(!text.isEmpty());
        indicator.setManaged(!text.isEmpty());
        indicator.getStyleClass().remove("status-warn");
        if (applied != null && !applied.unresolved().isEmpty()) {
            indicator.getStyleClass().add("status-warn");
        }
    }

    void refresh() {
        String keep = combo.getValue();
        List<String> items = new ArrayList<>();
        items.add(NONE);
        items.addAll(store.names());
        combo.getItems().setAll(items);
        combo.setValue(keep != null && items.contains(keep) ? keep : NONE);
    }
}
