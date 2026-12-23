package com.harpoon.ui;

import com.harpoon.core.*;
import javafx.animation.*;
import javafx.collections.FXCollections;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.Duration;

/** SSE preview updates in batches at 5 Hz and never interprets target data. */
final class LiveStreamsTab extends Tab {
    private final ListView<LiveStreams.Stream> streams = new ListView<>();
    private final BodyPane body = new BodyPane(false);
    private final Label status = new Label("Select a stream; SSE events appear as they arrive.");
    private final Timeline refresh;
    LiveStreamsTab(Engine engine) {
        super("Live responses"); setClosable(false);
        Button cancel = new Button("Cancel stream");
        cancel.setOnAction(e -> { var selected = streams.getSelectionModel().getSelectedItem(); if (selected != null) selected.cancel(); });
        streams.setPlaceholder(Ui.placeholder("No responses yet. Those passing through the proxy appear here while they arrive."));
        var split = new SplitPane(streams, Ui.titled("Live SSE events (last 64 KiB)", body)); split.setDividerPositions(.3);
        BorderPane root = new BorderPane(split); root.setTop(new FlowPane(8, 6, cancel, status)); setContent(root);
        refresh = new Timeline(new KeyFrame(Duration.millis(200), e -> refresh(engine.liveStreams)));
        refresh.setCycleCount(Animation.INDEFINITE);
        selectedProperty().addListener((o, old, selected) -> { if (selected) { refresh(engine.liveStreams); refresh.play(); } else refresh.stop(); });
        setOnClosed(e -> refresh.stop());
    }
    void refresh(LiveStreams registry) {
        var selected = streams.getSelectionModel().getSelectedItem();
        var snapshot = registry.snapshot();
        if (!streams.getItems().equals(snapshot)) { streams.setItems(FXCollections.observableArrayList(snapshot)); if (selected != null) streams.getSelectionModel().select(selected); }
        if (streams.getSelectionModel().getSelectedItem() == null && !snapshot.isEmpty()) streams.getSelectionModel().selectLast();
        var current = streams.getSelectionModel().getSelectedItem();
        if (current != null) {
            status.setText(current.status() + (current.sse() ? " · SSE" : " · response"));
            String value = current.preview(); if (!value.equals(body.rawText())) body.showPlain(value);
        }
    }
}
