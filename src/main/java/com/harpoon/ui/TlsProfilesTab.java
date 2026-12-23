package com.harpoon.ui;

import com.harpoon.core.*;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import java.util.*;

/** Explicit project settings. Keystore and secret I/O always runs on a virtual worker. */
final class TlsProfilesTab extends Tab {
    /** Saves and removals from every open TLS profiles tab run one at a time on the live profile list. */
    private static final Object CHANGES = new Object();
    TlsProfilesTab(Engine engine) {
        super("TLS profiles");
        var items = FXCollections.observableArrayList(engine.upstream.tlsContexts().profiles());
        ListView<TlsProfile> list = new ListView<>(items);
        list.setPlaceholder(Ui.placeholder("No TLS profiles yet. Fill in the form below and click Save profile."));
        list.setPrefHeight(120);
        list.setCellFactory(v -> new ListCell<>() {
            @Override protected void updateItem(TlsProfile item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.hostPattern()
                        + (engine.upstream.tlsContexts().unavailable(item.hostPattern()) == null ? "" : "  (unavailable)"));
            }
        });
        TextField host = new TextField(); host.setPromptText("api.example.test or *.example.test");
        ComboBox<String> protocol = new ComboBox<>(FXCollections.observableArrayList("Any", "TLSv1.2", "TLSv1.3"));
        protocol.setValue("Any");
        ComboBox<String> alpn = new ComboBox<>(FXCollections.observableArrayList("h2,http/1.1", "http/1.1,h2", "http/1.1", "h2"));
        alpn.setValue("h2,http/1.1");
        TextField sni = new TextField(), certificate = new TextField();
        certificate.setPromptText("PKCS#12 file path (optional)");
        PasswordField password = new PasswordField(); password.setPromptText("Blank keeps the saved password");
        CheckBox validate = new CheckBox("Validate target certificate and hostname (opt in)");
        Label status = new Label(); status.setWrapText(true);
        // Açılışta okunamayan dosya ya da kullanılamayan profiller görünür olsun (parola içermez).
        long broken = items.stream().filter(p -> engine.upstream.tlsContexts().unavailable(p.hostPattern()) != null).count();
        status.setText(engine.tlsProfiles.problem() != null ? engine.tlsProfiles.problem() : broken == 0 ? ""
                : broken + " profile(s) unavailable: connections they select are refused. Re-enter the password or fix the certificate path, or remove them.");
        list.getSelectionModel().selectedItemProperty().addListener((o, old, v) -> {
            if (v == null) return;
            host.setText(v.hostPattern()); protocol.setValue(v.protocol()); alpn.setValue(String.join(",", v.alpn()));
            sni.setText(v.sni()); certificate.setText(v.clientCertificate()); validate.setSelected(v.validateTarget()); password.clear();
            String reason = engine.upstream.tlsContexts().unavailable(v.hostPattern());
            if (reason != null) status.setText(reason);
        });
        Button save = new Button("Save profile"), remove = new Button("Remove selected"), fresh = new Button("New profile");
        fresh.setOnAction(e -> { list.getSelectionModel().clearSelection(); host.clear(); certificate.clear(); sni.clear(); password.clear(); validate.setSelected(false); });
        save.setOnAction(e -> {
            try {
                TlsProfile value = new TlsProfile(host.getText(), protocol.getValue(), List.of(alpn.getValue().split(",")),
                        sni.getText(), certificate.getText(), validate.isSelected());
                String pass = password.getText();
                save.setDisable(true); remove.setDisable(true); status.setText("Preparing TLS contexts…");
                Thread.ofVirtual().name("tls-profile-save").start(() -> {
                    try {
                        List<TlsProfile> next = saveProfile(engine, value, pass);
                        Platform.runLater(() -> { items.setAll(next); password.clear(); status.setText("Saved; applies to new connections."); });
                    } catch (Exception ex) { Platform.runLater(() -> status.setText(Ui.message(ex))); }
                    finally { Platform.runLater(() -> { save.setDisable(false); remove.setDisable(false); }); }
                });
            } catch (IllegalArgumentException ex) { status.setText(ex.getMessage()); }
        });
        remove.setOnAction(e -> {
            TlsProfile selected = list.getSelectionModel().getSelectedItem(); if (selected == null) return;
            save.setDisable(true); remove.setDisable(true);
            Thread.ofVirtual().name("tls-profile-remove").start(() -> {
                try {
                    List<TlsProfile> next = removeProfile(engine, selected.hostPattern());
                    Platform.runLater(() -> { items.setAll(next); status.setText("Removed."); });
                    try { engine.tlsProfiles.password(selected.hostPattern(), ""); }
                    catch (Exception ex) { Platform.runLater(() -> status.setText("Removed; the saved password could not be deleted: " + Ui.message(ex))); }
                } catch (Exception ex) { Platform.runLater(() -> status.setText(ex.getMessage() == null ? "Unable to remove TLS profile." : ex.getMessage())); }
                finally { Platform.runLater(() -> { save.setDisable(false); remove.setDisable(false); }); }
            });
        });
        VBox box = new VBox(8, new Label("Exact hosts take priority over wildcard profiles. Validation defaults to off."), list,
                Ui.labeled("Host pattern:", host), Ui.labeled("Protocol:", protocol), Ui.labeled("ALPN order:", alpn),
                Ui.labeled("SNI override:", sni), Ui.labeled("Client certificate:", certificate), Ui.labeled("PKCS#12 password:", password),
                validate, new FlowPane(8, 6, fresh, save, remove), status);
        box.setPadding(new javafx.geometry.Insets(12));
        ScrollPane scroll = new ScrollPane(box); scroll.setFitToWidth(true); setContent(scroll);
    }
    /**
     * Adds or replaces {@code value} in the live list (not this tab's snapshot: another open tab may have changed it).
     * Strict: every profile must load. The candidate password is checked with the contexts first and stored only when
     * that works, so a failed save leaves the stored secret as it was.
     */
    static List<TlsProfile> saveProfile(Engine engine, TlsProfile value, String password) throws Exception {
        synchronized (CHANGES) {
            List<TlsProfile> next = new ArrayList<>(engine.upstream.tlsContexts().profiles());
            next.removeIf(v -> v.hostPattern().equals(value.hostPattern())); next.add(value);
            engine.upstream.setTlsContexts(engine.tlsProfiles.save(next, value.hostPattern(), password));
            return next;
        }
    }
    /**
     * Removes the profile from the live list. This is the repair path for a profile that could not be loaded, so the
     * remaining ones are prepared leniently: another broken profile stays unavailable (its hosts still refused) instead
     * of blocking the removal.
     */
    static List<TlsProfile> removeProfile(Engine engine, String hostPattern) throws Exception {
        synchronized (CHANGES) {
            List<TlsProfile> next = new ArrayList<>(engine.upstream.tlsContexts().profiles());
            next.removeIf(v -> v.hostPattern().equals(hostPattern));
            TlsContexts contexts = new TlsContexts(); contexts.configureLeniently(next, engine.tlsProfiles);
            engine.tlsProfiles.save(next); engine.upstream.setTlsContexts(contexts);
            return next;
        }
    }
    static void open(Engine engine, Tab owner) {
        if (owner.getTabPane() == null) return;
        Tab tab = new TlsProfilesTab(engine); owner.getTabPane().getTabs().add(tab); owner.getTabPane().getSelectionModel().select(tab);
    }
    static void certificate(Engine engine, Tab owner, String host, int port) {
        if (owner.getTabPane() == null) return;
        TextArea text = new TextArea(engine.upstream.tlsContexts().certificate(host, port)); text.setEditable(false); text.setWrapText(true);
        Tab tab = new Tab("Target certificate", text); owner.getTabPane().getTabs().add(tab); owner.getTabPane().getSelectionModel().select(tab);
    }
}
