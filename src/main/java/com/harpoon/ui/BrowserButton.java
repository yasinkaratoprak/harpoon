package com.harpoon.ui;

import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.Region;

import java.util.function.Consumer;

/** "Open browser" for the Traffic tabs: one click starts a browser that uses Harpoon's proxy and trusts its CA. */
final class BrowserButton extends Button {

    /** What the launcher reports while the browser starts; the button stays off until the next report. */
    static final String STARTING = "Opening the browser…";

    private final Label status = new Label();
    private Consumer<Consumer<String>> launcher;

    BrowserButton() {
        super("Open browser");
        setMinWidth(Region.USE_PREF_SIZE);
        setTooltip(new Tooltip("Opens a separate browser that already uses Harpoon's proxy and trusts its certificate.\n"
                + "It has its own temporary profile; your normal browser and system are not changed."));
        status.setWrapText(true);
        status.getStyleClass().add("hint-label");
        status.managedProperty().bind(status.visibleProperty());
        status.visibleProperty().bind(status.textProperty().isNotEmpty());
        setOnAction(e -> open());
        connect(null);
    }

    /** Without a launcher (some tests and tools build a tab alone) the button is not shown. */
    void connect(Consumer<Consumer<String>> launcher) {
        this.launcher = launcher;
        setVisible(launcher != null);
        setManaged(launcher != null);
    }

    /** The outcome of the last click; hidden while there is none. */
    Label status() {
        return status;
    }

    void open() {
        if (launcher != null) {
            launcher.accept(text -> {
                setDisable(STARTING.equals(text));
                status.setText(text);
            });
        }
    }
}
