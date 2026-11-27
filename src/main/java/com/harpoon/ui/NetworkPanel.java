package com.harpoon.ui;

import com.harpoon.core.NetworkControls;
import com.harpoon.core.NetworkShapingProfile;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.List;

/**
 * Settings → Network: hosts-file style DNS overrides and optional slow-network shaping for Harpoon's own
 * outbound connections. Both are saved in the project folder and shown in the status bar while active.
 */
final class NetworkPanel extends VBox {

    private final NetworkControls network;
    private final TableView<NetworkControls.HostOverride> table = new TableView<>();
    private final TextField host = new TextField(), address = new TextField();
    private final CheckBox shapingOn = new CheckBox("Simulate a slow network");
    private final TextField down = new TextField(), up = new TextField(), latency = new TextField(), jitter = new TextField();
    private final Label status = new Label();

    NetworkPanel(NetworkControls network) {
        super(8);
        this.network = network;
        status.setWrapText(true);

        TableColumn<NetworkControls.HostOverride, String> hostCol = new TableColumn<>("Host name");
        hostCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().host()));
        hostCol.setPrefWidth(260);
        TableColumn<NetworkControls.HostOverride, String> addrCol = new TableColumn<>("Connect to (IP)");
        addrCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().address()));
        addrCol.setPrefWidth(200);
        table.getColumns().add(hostCol);
        table.getColumns().add(addrCol);
        table.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        table.setPlaceholder(Ui.placeholder("No overrides: host names resolve through normal DNS."));
        table.setPrefHeight(150);
        table.getSelectionModel().selectedItemProperty().addListener((o, a, b) -> {
            if (b != null) { host.setText(b.host()); address.setText(b.address()); }
        });
        host.setPromptText("staging.example.com");
        address.setPromptText("10.0.0.5 or ::1");
        Button add = new Button("Add / replace");
        add.setOnAction(e -> addOverride());
        Button remove = new Button("Remove selected");
        remove.setOnAction(e -> removeSelected());

        shapingOn.setSelected(network.shaping().enabled());
        down.setPromptText("0 = no limit"); up.setPromptText("0 = no limit");
        latency.setPromptText("0"); jitter.setPromptText("0");
        for (TextField f : List.of(down, up, latency, jitter)) f.setPrefColumnCount(7);
        NetworkShapingProfile p = network.shaping();
        down.setText(Long.toString(p.readBytesPerSecond() / 1024));
        up.setText(Long.toString(p.writeBytesPerSecond() / 1024));
        latency.setText(Integer.toString(p.latencyMs()));
        jitter.setText(Integer.toString(p.jitterMs()));
        Button applyShaping = new Button("Apply shaping");
        applyShaping.setOnAction(e -> applyShaping());

        for (Region r : new Region[] {add, remove, applyShaping, shapingOn}) r.setMinWidth(Region.USE_PREF_SIZE);
        getChildren().addAll(
                new Label("Network (Harpoon's own outbound connections):"),
                Ui.hint("DNS overrides change only the IP address Harpoon connects to. The Host header, TLS SNI and the "
                        + "optional certificate name check keep the original host name. Overrides are not used while an "
                        + "upstream proxy is set: the proxy resolves names itself. Stored in " + NetworkControls.HOSTS_FILE + "."),
                table,
                new FlowPane(8, 6, host, address, add, remove),
                Ui.hint("Shaping caps bytes per second on each connection and delays every write; it never blocks the "
                        + "proxy. This is application-level simulation: no packet loss or reordering."),
                new FlowPane(8, 6, shapingOn, Ui.labeled("Download KiB/s:", down), Ui.labeled("Upload KiB/s:", up),
                        Ui.labeled("Latency ms:", latency), Ui.labeled("Jitter ± ms:", jitter), applyShaping),
                status);
        refreshTable();
    }

    private void refreshTable() {
        table.getItems().setAll(network.overrides());
    }

    void addOverride() {
        try {
            var o = new NetworkControls.HostOverride(host.getText(), address.getText());
            List<NetworkControls.HostOverride> list = new ArrayList<>(network.overrides());
            list.removeIf(x -> x.host().equals(o.host()));
            list.add(o);
            if (list.size() > NetworkControls.MAX_OVERRIDES) throw new IllegalArgumentException("At most " + NetworkControls.MAX_OVERRIDES + " overrides");
            network.apply(list);
            refreshTable();
            host.clear(); address.clear();
            save("DNS override saved: " + o.host() + " → " + o.address() + " (applies to new connections).");
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    private void removeSelected() {
        var selected = List.copyOf(table.getSelectionModel().getSelectedItems());
        if (selected.isEmpty()) { status.setText("Select overrides to remove."); return; }
        List<NetworkControls.HostOverride> list = new ArrayList<>(network.overrides());
        list.removeAll(selected);
        network.apply(list);
        refreshTable();
        save("Removed " + selected.size() + " override(s).");
    }

    void applyShaping() {
        try {
            long read = Math.multiplyExact(parse(down.getText()), 1024L);
            long write = Math.multiplyExact(parse(up.getText()), 1024L);
            var profile = new NetworkShapingProfile(shapingOn.isSelected(), read, write,
                    Math.toIntExact(parse(latency.getText())), Math.toIntExact(parse(jitter.getText())));
            network.setShaping(profile);
            save(profile.active() ? "Shaping on for new connections: " + profile.summary() + "." : "Shaping off.");
        } catch (IllegalArgumentException | ArithmeticException ex) {
            status.setText("Shaping: " + (ex.getMessage() == null ? "invalid value" : ex.getMessage()));
        }
    }

    private static long parse(String text) {
        String s = text == null ? "" : text.strip();
        if (s.isEmpty()) return 0;
        long v = Long.parseLong(s);
        if (v < 0) throw new IllegalArgumentException("values cannot be negative");
        return v;
    }

    private void save(String message) {
        status.setText(message);
        Thread.ofVirtual().name("network-settings").start(() -> {
            try {
                network.save();
            } catch (Exception ex) {
                Platform.runLater(() -> status.setText("Could not save network settings: " + ex.getMessage()));
            }
        });
    }
}
