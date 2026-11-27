package com.harpoon.ui;

import com.harpoon.core.NetworkControls;
import javafx.application.Platform;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.Region;

/** Status bar label that is only visible while DNS overrides or shaping are on, so a tester does not forget them. */
final class NetworkIndicator extends Label {

    private final NetworkControls network;

    NetworkIndicator(NetworkControls network) {
        this.network = network;
        setMinWidth(Region.USE_PREF_SIZE);
        getStyleClass().add("status-warn");
        setTooltip(new Tooltip("Settings → Network. Applies to Harpoon's own outbound connections."));
        network.onChange(() -> {
            if (Platform.isFxApplicationThread()) refresh(); else Platform.runLater(this::refresh);
        });
        refresh();
    }

    void refresh() {
        String text = network.summary();
        setText(text.isEmpty() ? "" : "  ·  " + text);
        setVisible(!text.isEmpty());
        setManaged(!text.isEmpty());
    }
}
