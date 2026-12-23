package com.harpoon.ui;

import com.harpoon.core.Jwk;
import com.harpoon.core.Jwt;
import com.harpoon.core.RawHttp;
import com.harpoon.core.RequestSender;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JWT (JSON Web Token) çalışma tezgahı: bir token'ı header/payload/signature parçalarına ayırıp
 * düzenlenebilir düz metin olarak gösterir, kullanıcı metni değiştirip HS256/384/512 ya da
 * "none" ile yeniden imzalayabilir (alg confusion testleri için), ve bir wordlist'e karşı zayıf
 * HMAC secret deneyebilir. Hesaplama YERELdir.
 *
 * <p>"Keys" bölümü JWK / JWKS ile RS, PS ve ES ailelerini (256/384/512) imzalar ve doğrular; anahtar kid ile
 * seçilir. JWKS bir URL'den yalnızca kullanıcı "Fetch once" dediğinde, host Kapsam'daysa ve bir kez getirilir
 * (token'a bakarak asla otomatik değil); yanıt yalnızca veridir. Notlar (alg none, RS→HS anahtar karışıklığı,
 * jku/x5u, gömülü jwk, bulunmayan kid) bilgilendiricidir: hiçbir şey otomatik denenmez ya da gönderilmez.
 *
 * <p>Header/payload düz metin olarak düzenlenir ve olduğu gibi imzalanır; geçersiz JSON yalnızca not olarak söylenir.
 */
final class JwtTab extends Tab {

    private static final Pattern ALG_PATTERN = Pattern.compile("\"alg\"\\s*:\\s*\"([^\"]+)\"");

    private final TextField tokenField = new TextField();
    private final Button decodeButton = new Button("Decode");

    private final TextArea headerArea = Ui.mono(true);
    private final TextArea payloadArea = Ui.mono(true);

    private final ComboBox<String> algCombo = new ComboBox<>(FXCollections.observableArrayList(Jwt.ALGORITHMS));
    private final TextField secretField = new TextField();
    private final Button verifyButton = new Button("Verify signature");
    private final Button noneButton = new Button("Try alg:none");
    private final Button reassembleButton = new Button("Re-sign / reassemble");
    private final Label verifyStatusLabel = new Label();
    private final TextField resultField = new TextField();

    private final TextArea wordlistArea = Ui.mono(true);
    private final Button crackButton = new Button("Try");
    private final Label crackResultLabel = new Label();

    // Anahtarlar (JWK / JWKS)
    private final TextArea keyArea = Ui.mono(true);
    private final ComboBox<String> kidCombo = new ComboBox<>();
    private final Label keyInfo = new Label();
    private final TextField jwksUrl = new TextField();
    private final Button fetchButton = new Button("Fetch once");
    private final Label notesLabel = new Label();
    private final TitledPane keysPane = new TitledPane();
    private List<Jwk> keys = List.of();

    /** Sends the one-off JWKS request ({@code null}: fetching is unavailable). */
    private final RequestSender fetcher;
    private final Predicate<String> inScope;
    private boolean decoding;

    JwtTab(Consumer<String> sendToDecoder) {
        this(sendToDecoder, null, h -> false);
    }

    /**
     * @param fetcher sender for "Fetch once" (the app passes a scope-guarded one); {@code null} disables fetching
     * @param inScope the JWKS host must be in Scope before anything is fetched
     */
    JwtTab(Consumer<String> sendToDecoder, RequestSender fetcher, Predicate<String> inScope) {
        super("JWT");
        this.fetcher = fetcher;
        this.inScope = inScope == null ? h -> false : inScope;
        setClosable(false);

        tokenField.setPromptText("Paste the token here (xxx.yyy.zzz)");
        HBox.setHgrow(tokenField, Priority.ALWAYS);
        decodeButton.setOnAction(a -> decodeToken());
        tokenField.setOnAction(a -> decodeToken());
        HBox tokenRow = new HBox(8, new Label("Token:"), tokenField, decodeButton);
        tokenRow.setAlignment(Pos.CENTER_LEFT);

        headerArea.setPrefRowCount(8);
        payloadArea.setPrefRowCount(8);

        Button headerToDecoder = new Button("Send header to Decoder");
        headerToDecoder.setOnAction(a -> sendToDecoder.accept(headerArea.getText()));
        Button payloadToDecoder = new Button("Send payload to Decoder");
        payloadToDecoder.setOnAction(a -> sendToDecoder.accept(payloadArea.getText()));

        VBox headerBox = new VBox(4, new Label("Header"), headerArea, headerToDecoder);
        VBox payloadBox = new VBox(4, new Label("Payload"), payloadArea, payloadToDecoder);
        VBox.setVgrow(headerArea, Priority.ALWAYS);
        VBox.setVgrow(payloadArea, Priority.ALWAYS);
        HBox.setHgrow(headerBox, Priority.ALWAYS);
        HBox.setHgrow(payloadBox, Priority.ALWAYS);
        HBox segmentsRow = new HBox(10, headerBox, payloadBox);
        VBox.setVgrow(segmentsRow, Priority.ALWAYS);

        algCombo.getSelectionModel().select("HS256");
        secretField.setPromptText("HMAC secret");
        HBox.setHgrow(secretField, Priority.ALWAYS);
        algCombo.valueProperty().addListener((obs, old, v) -> {
            secretField.setDisable(v == null || !v.startsWith("HS"));
            verifyStatusLabel.setText("");
            if (v != null && !decoding && !headerArea.getText().isEmpty()) {
                headerArea.setText(Jwt.rewriteHeaderAlg(headerArea.getText(), v));
            }
            if (v != null && !v.startsWith("HS") && !"none".equals(v)) {
                keysPane.setExpanded(true);
            }
            refreshNotes();
        });
        headerArea.textProperty().addListener((o, a, b) -> refreshNotes());
        payloadArea.textProperty().addListener((o, a, b) -> refreshNotes());
        verifyButton.setOnAction(a -> verifySignature());
        noneButton.setOnAction(a -> {
            algCombo.getSelectionModel().select("none");
            secretField.clear();
            verifyStatusLabel.setText("");
            headerArea.setText(Jwt.rewriteHeaderAlg(headerArea.getText(), "none"));
        });
        HBox algRow = new HBox(8, new Label("Algorithm:"), algCombo, new Label("Secret:"),
                secretField, verifyButton, noneButton, verifyStatusLabel);
        algRow.setAlignment(Pos.CENTER_LEFT);

        reassembleButton.getStyleClass().add("button-primary");
        reassembleButton.setOnAction(a -> reassemble());
        resultField.setEditable(false);
        resultField.setPromptText("Re-signed / reassembled JWT will appear here…");
        HBox.setHgrow(resultField, Priority.ALWAYS);
        Button copyResult = new Button("Copy token");
        copyResult.setOnAction(a -> {
            String t = resultField.getText();
            if (t != null && !t.isEmpty()) {
                Ui.copyToClipboard(t);
                verifyStatusLabel.setText("Copied to clipboard");
                verifyStatusLabel.getStyleClass().removeAll("status-ok", "status-err");
                verifyStatusLabel.getStyleClass().add("status-ok");
            }
        });
        Button useAsInput = new Button("Use as input");
        useAsInput.setOnAction(a -> {
            String t = resultField.getText();
            if (t != null && !t.isEmpty()) {
                tokenField.setText(t);
                decodeToken();
            }
        });
        HBox resultRow = new HBox(8, reassembleButton, resultField, copyResult, useAsInput);
        resultRow.setAlignment(Pos.CENTER_LEFT);

        wordlistArea.setPromptText("One secret candidate per line");
        wordlistArea.setPrefRowCount(6);
        crackButton.setOnAction(a -> crack());
        HBox crackBar = new HBox(8, crackButton, crackResultLabel);
        crackBar.setAlignment(Pos.CENTER_LEFT);
        VBox crackBox = new VBox(4, new Label("Try weak secrets"), wordlistArea, crackBar);

        keysPane.setText("Keys (JWK / JWKS) for RS, PS and ES algorithms");
        keysPane.setContent(buildKeysBox());
        keysPane.setExpanded(false);

        notesLabel.setWrapText(true);
        notesLabel.getStyleClass().add("hint-label");

        VBox root = new VBox(10, tokenRow, segmentsRow, algRow, notesLabel, keysPane, resultRow, new Separator(), crackBox);
        root.setPadding(new Insets(8));

        ScrollPane scroll = new ScrollPane(root);
        scroll.setFitToWidth(true);
        setContent(scroll);
    }

    private VBox buildKeysBox() {
        keyArea.setPromptText("Paste a JWK or a JWKS ({\"keys\": [...]}). A private JWK (with \"d\") can also sign.");
        keyArea.setPrefRowCount(5);
        Button load = new Button("Load keys");
        load.setOnAction(a -> loadKeys(keyArea.getText()));
        kidCombo.setPromptText("key");
        kidCombo.valueProperty().addListener((o, a, b) -> {
            Jwk k = selectedKey();
            keyInfo.setText(k == null ? "" : k.describe());
            refreshNotes();
        });
        jwksUrl.setPromptText("https://host/.well-known/jwks.json");
        jwksUrl.setPrefColumnCount(26);
        fetchButton.setOnAction(a -> fetchJwks());
        if (fetcher == null) {
            fetchButton.setDisable(true);
        }
        fetchButton.setTooltip(new Tooltip("Fetch the JWKS once, now. The host must be in Scope; nothing is fetched automatically."));
        FlowPane row = new FlowPane(8, 6, load, new Label("Key:"), kidCombo, keyInfo);
        row.setAlignment(Pos.CENTER_LEFT);
        FlowPane fetchRow = new FlowPane(8, 6, new Label("JWKS URL:"), jwksUrl, fetchButton);
        fetchRow.setAlignment(Pos.CENTER_LEFT);
        return new VBox(6, keyArea, row, fetchRow);
    }

    /** Parses the pasted JWK/JWKS; the key whose kid matches the token header is selected. */
    void loadKeys(String text) {
        try {
            keys = Jwk.parseSet(text);
        } catch (IllegalArgumentException e) {
            keys = List.of();
            kidCombo.getItems().clear();
            keyInfo.setText("");
            Ui.showAlert(Alert.AlertType.ERROR, "Could not read the keys: " + Ui.message(e));
            return;
        }
        List<String> labels = new ArrayList<>();
        for (int i = 0; i < keys.size(); i++) {
            labels.add(label(i, keys.get(i)));
        }
        kidCombo.getItems().setAll(labels);
        String kid = headerKid();
        int pick = 0;
        for (int i = 0; i < keys.size(); i++) {
            if (!kid.isEmpty() && kid.equals(keys.get(i).kid())) {
                pick = i;
            }
        }
        kidCombo.getSelectionModel().select(pick);
        refreshNotes();
    }

    private static String label(int i, Jwk k) {
        return k.kid().isEmpty() ? "#" + (i + 1) + " " + k.type() : k.kid();
    }

    Jwk selectedKey() {
        int i = kidCombo.getSelectionModel().getSelectedIndex();
        return i >= 0 && i < keys.size() ? keys.get(i) : null;
    }

    private String headerKid() {
        Matcher m = KID_PATTERN.matcher(headerArea.getText() == null ? "" : headerArea.getText());
        return m.find() ? m.group(1) : "";
    }

    private static final Pattern KID_PATTERN = Pattern.compile("\"kid\"\\s*:\\s*\"([^\"]*)\"");

    private void refreshNotes() {
        List<String> notes = new ArrayList<>();
        if (!headerArea.getText().isEmpty()) {
            notes.addAll(Jwt.notes(headerArea.getText(), algCombo.getValue(), selectedKey(), keys));
            String p = Jwt.jsonProblem(payloadArea.getText());
            if (p != null && !payloadArea.getText().isEmpty()) {
                notes.add("The payload is " + p + ".");
            }
        }
        notesLabel.setText(notes.isEmpty() ? "" : "ⓘ " + String.join("\nⓘ ", notes));
    }

    /** One user-initiated GET of the JWKS URL, off the FX thread; the host must be in Scope. */
    private void fetchJwks() {
        URI u;
        try {
            u = new URI(jwksUrl.getText().strip());
        } catch (Exception e) {
            Ui.showAlert(Alert.AlertType.WARNING, "Enter a valid http(s) URL.");
            return;
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (!(scheme.equals("http") || scheme.equals("https")) || u.getHost() == null) {
            Ui.showAlert(Alert.AlertType.WARNING, "Enter a valid http(s) URL.");
            return;
        }
        if (!inScope.test(u.getHost())) {
            Ui.showAlert(Alert.AlertType.WARNING, "Add " + u.getHost() + " to Scope before fetching its JWKS.");
            return;
        }
        if (u.getPort() == 0 || u.getPort() > 65535) {
            Ui.showAlert(Alert.AlertType.WARNING, "The port in the URL must be between 1 and 65535.");
            return;
        }
        boolean tls = scheme.equals("https");
        int port = u.getPort() == -1 ? (tls ? 443 : 80) : u.getPort();
        String target = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath())
                + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        String hostHeader = u.getHost() + (u.getPort() == -1 ? "" : ":" + port);
        byte[] req = ("GET " + target + " HTTP/1.1\r\nHost: " + hostHeader + "\r\nAccept: application/json\r\n"
                + "Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        fetchButton.setDisable(true);
        keyInfo.setText("Fetching…");
        fetcher.send(u.getHost(), port, tls, req).whenComplete((res, err) -> Platform.runLater(() -> {
            fetchButton.setDisable(false);
            if (err != null) {
                Throwable c = err.getCause() != null ? err.getCause() : err;
                keyInfo.setText("");
                Ui.showAlert(Alert.AlertType.WARNING, "Fetch failed: " + Ui.message(c));
                return;
            }
            String text = RawHttp.toView(res, true).text();
            int sep = text.indexOf("\n\n");
            String body = sep < 0 ? "" : text.substring(sep + 2);
            keyArea.setText(body);
            loadKeys(body);
        }));
    }

    private void decodeToken() {
        try {
            Jwt.Parts parts = Jwt.split(tokenField.getText().trim());
            String headerText = Jwt.decodeSegment(parts.headerB64());
            String payloadText = Jwt.decodeSegment(parts.payloadB64());
            decoding = true;        // selecting the algorithm below must not write it into the header that was just decoded
            headerArea.setText(headerText);
            payloadArea.setText(payloadText);

            Matcher m = ALG_PATTERN.matcher(headerText);
            String found = m.find() ? m.group(1) : null;
            if (found != null && algCombo.getItems().contains(found)) {
                algCombo.getSelectionModel().select(found);
            } else {
                algCombo.getSelectionModel().select("HS256");
            }
            // Token kid'i yüklü anahtar setinde varsa o anahtarı seç.
            String kid = headerKid();
            for (int i = 0; i < keys.size() && !kid.isEmpty(); i++) {
                if (kid.equals(keys.get(i).kid())) {
                    kidCombo.getSelectionModel().select(i);
                }
            }
            refreshNotes();
        } catch (IllegalArgumentException e) {
            Ui.showAlert(Alert.AlertType.ERROR, e.getMessage());
        } finally {
            decoding = false;
        }
    }

    private void reassemble() {
        try {
            String alg = algCombo.getValue();
            String updatedHeader = Jwt.rewriteHeaderAlg(headerArea.getText(), alg);
            headerArea.setText(updatedHeader);
            String token = usesSecretField(alg)
                    ? Jwt.assemble(updatedHeader, payloadArea.getText(), alg, secretField.getText())
                    : Jwt.sign(updatedHeader, payloadArea.getText(), alg, selectedKey());
            resultField.setText(token);
        } catch (IllegalArgumentException e) {
            Ui.showAlert(Alert.AlertType.ERROR, e.getMessage());
        }
    }

    private void verifySignature() {
        String token = tokenField.getText();
        String alg = algCombo.getValue();
        boolean valid;
        verifyStatusLabel.getStyleClass().removeAll("status-ok", "status-err");
        if (usesSecretField(alg)) {
            valid = Jwt.verifyHs(token, alg, secretField.getText());
        } else {
            try {
                valid = Jwt.verify(token, alg, selectedKey());
            } catch (IllegalArgumentException e) {
                verifyStatusLabel.setText(e.getMessage());
                verifyStatusLabel.getStyleClass().add("status-err");
                return;
            }
        }
        if (valid) {
            verifyStatusLabel.setText("Valid signature");
            verifyStatusLabel.getStyleClass().add("status-ok");
        } else {
            verifyStatusLabel.setText("Invalid signature");
            verifyStatusLabel.getStyleClass().add("status-err");
        }
    }

    /** HS* with text in the Secret field (or no oct key selected) keeps the original secret-string behaviour. */
    private boolean usesSecretField(String alg) {
        if (alg == null || !alg.startsWith("HS")) {
            return false;
        }
        Jwk k = selectedKey();
        return !secretField.getText().isEmpty() || k == null || k.type() != Jwk.Type.OCT;
    }

    /** Wordlist'i (büyük olabileceği için) arka plan thread'inde dener; UI thread'ini bloklamaz. */
    private void crack() {
        String token = tokenField.getText().trim();
        String algorithm = algCombo.getValue();
        List<String> wordlist = Arrays.asList(wordlistArea.getText().split("\\r?\\n", -1));
        boolean truncated = wordlist.size() > Jwt.MAX_WORDLIST_LINES;

        crackButton.setDisable(true);
        crackResultLabel.setText("Trying…");

        Task<String> task = new Task<>() {
            @Override
            protected String call() {
                return Jwt.crackHmacSecret(token, algorithm, wordlist);
            }
        };
        task.setOnSucceeded(e -> {
            crackButton.setDisable(false);
            String secret = task.getValue();
            if (secret != null) {
                crackResultLabel.setText("Found: " + secret);
            } else if (truncated) {
                crackResultLabel.setText("No match found (checked first " + Jwt.MAX_WORDLIST_LINES
                        + " of " + wordlist.size() + " lines)");
            } else {
                crackResultLabel.setText("No match found");
            }
        });
        task.setOnFailed(e -> {
            crackButton.setDisable(false);
            crackResultLabel.setText("");
            Throwable ex = task.getException();
            Ui.showAlert(Alert.AlertType.ERROR, ex != null ? Ui.message(ex) : "Unexpected error");
        });

        Thread worker = new Thread(task, "jwt-crack");
        worker.setDaemon(true);
        worker.start();
    }
}
