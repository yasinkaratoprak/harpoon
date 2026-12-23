package com.harpoon.ui;

import com.harpoon.core.HexDump;
import com.harpoon.core.JsonTree;
import com.harpoon.core.PrettyPrint;
import javafx.animation.PauseTransition;
import javafx.concurrent.Worker;
import javafx.geometry.Pos;
import javafx.geometry.VPos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Toggle;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.control.Tooltip;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.web.WebEngine;
import javafx.scene.web.WebView;
import javafx.util.Duration;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * İstek/yanıt gövdesini "Raw / Pretty / Hex / Render" seçenekleriyle gösteren küçük bir bileşen.
 * RequesterTab, HistoryTab ve InspectorTab arasında paylaşılır.
 *
 * <p>İki kullanım biçimi var: {@link #showHeadAndBody} başlıkla gövdeyi birlikte gösterir
 * (Requester/History, tek bir metin alanında tüm mesajı gösteriyor); {@link #showBodyOnly}
 * yalnızca gövdeyi gösterir (Inspector, başlıkları ayrı bir tabloda gösterdiği için).</p>
 *
 * <p>Düzenlenebilir bir panoda (ör. Requester'ın isteği) yalnızca Raw modunda yazı
 * değiştirilebilir; Pretty/Hex/Render'a geçince alan salt-okunur olur, Raw'a dönünce son ham
 * metin geri yüklenir ve kullanıcının Pretty/Hex/Render gösterirken yaptığı hiçbir düzenleme
 * kaybolmaz (çünkü o sırada alan zaten salt-okunur).</p>
 *
 * <p><b>Render güvenliği:</b> gösterilen gövde, hedef sunucunun (saldırgan kontrollü olabilecek)
 * yanıtıdır. {@code WebEngine.setJavaScriptEnabled(false)} ile gömülü script çalıştırılması
 * tamamen kapatılır. Ayrıca sayfanın tetikleyebileceği her türlü gezinme (bir bağlantıya tıklama,
 * meta-refresh vb.) ve yeni pencere/popup açma girişimi engellenir — yalnızca
 * {@link #loadHtml} ile başlatılan ilk yükleme kabul edilir, ondan sonraki her yükleme-işçisi
 * geçişi iptal edilir (bkz. constructor'daki {@code loadWorker} dinleyicisi).</p>
 */
final class BodyPane {

    private enum Mode { RAW, PRETTY, HEX, RENDER, JSON }

    private static final int MAX_HEX_PREVIEW_BYTES = 16 * 1024;
    private static final Pattern CONTENT_TYPE = Pattern.compile("(?im)^content-type:[ \\t]*([^\\r\\n]*)");
    private static final Pattern META_REFRESH =
            Pattern.compile("(?is)<meta\\b[^>]*http-equiv\\s*=\\s*[\"']?\\s*refresh\\b[^>]*>");
    private static final Pattern DANGEROUS_RENDER_TAGS =
            Pattern.compile("(?is)<(base|link|iframe|frame|frameset|object|embed|applet)\\b[^>]*>");
    private static final Pattern EXTERNAL_ATTR_URL =
            Pattern.compile("(?i)\\b(src|srcset|poster|background)\\s*=\\s*([\"']?)\\s*(?:https?:|ftp:|file:|//)[^\"'\\s>]*\\2");
    private static final Pattern EXTERNAL_CSS_URL =
            Pattern.compile("(?i)url\\s*\\(\\s*([\"']?)\\s*(?:https?:|ftp:|file:|//)[^)]*\\)");
    /** A URL attribute whose value hides its scheme behind character references ("&#104;ttp:", "&colon;"). */
    private static final Pattern ENCODED_ATTR_URL = Pattern.compile(
            "(?i)\\b(src|srcset|poster|background|(?:xlink:)?href)\\s*=\\s*([\"']?)[^\"'\\s>]*&(?:#|colon;|sol;|tab;|newline;)[^\"'\\s>]*\\2");
    private static final Pattern OPEN_TAG = Pattern.compile("(?s)<([A-Za-z][A-Za-z0-9:-]*)\\b[^>]*>");
    private static final Pattern EXTERNAL_HREF = Pattern.compile(
            "(?i)\\b((?:xlink:)?href)\\s*=\\s*([\"']?)\\s*(?:https?:|ftp:|file:|//)[^\"'\\s>]*\\2");
    private static final String RENDER_CSP =
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">";

    private final TextArea area;
    private final TextArea lineGutter;
    private final HBox editorBox;
    private final WebView webView = new WebView();
    private final StackPane container;
    /** Araç çubuğu: [mod düğmeleri + Wrap + #] ve [arama + imleç konumu] iki grup; dar panelde ikinci grup alt satıra sarılır. */
    private final FlowPane bar = new FlowPane(8, 4);
    private final HBox modeRow = new HBox(4);
    /** "Content-Encoding: br (decoded for display)": visible only when display decoding happened or failed. */
    private final Label encodingInfo = new Label();
    private final HBox findRow = new HBox(4);
    private final ToggleButton renderButton;
    private final ToggleButton jsonButton;
    private final JsonTreePane jsonPane = new JsonTreePane();
    private final ToggleButton wrapButton = new ToggleButton("Wrap");
    private final ToggleButton lineNumsButton = new ToggleButton("#");
    private final Label lineInfoLabel = new Label("Ln 1, Col 1");
    private final TextField searchField = new TextField();
    private final Label searchStatus = new Label();
    private final List<Integer> matchOffsets = new ArrayList<>();
    private int currentMatchIndex = -1;
    /** The text was edited since {@link #matchOffsets} was filled. */
    private boolean matchesOutdated;
    private final boolean editable;
    /** true: Raw/Pretty/Hex/Render/JSON are hidden (an editor whose text is not an HTTP message view). */
    private boolean viewModesHidden;

    private String rawText = "";
    private String head = "";
    private byte[] bodyBytes = new byte[0];
    private Charset charset = StandardCharsets.UTF_8;
    private boolean structured = true; // false: düz metin (hata/mesaj), biçim dönüşümü uygulanmaz
    private boolean bodyOnly; // true: showBodyOnly ile dolduruldu, ekranda başlık satırları yok
    private Mode mode = Mode.RAW;
    private boolean suppressListener;
    private Consumer<String> onRawEdited;
    /** Parses the body again once typing pauses, so the JSON and Render buttons follow the edited text. */
    private final PauseTransition editedBodyCheck = new PauseTransition(Duration.millis(200));

    // Render'ın gezinme engelleme mekanizması için: true iken loadWorker'ın RUNNING'e geçmesi
    // bizim kendi loadHtml() çağrımızdan kaynaklanıyor demektir; false iken (ör. kullanıcı
    // render edilen sayfadaki bir bağlantıya tıkladığında) bu bizim başlatmadığımız bir
    // gezinmedir ve iptal edilir.
    private boolean programmaticLoad;

    BodyPane(boolean editable) {
        this.editable = editable;
        area = Ui.mono(editable);
        lineGutter = Ui.mono(false);
        lineGutter.setFocusTraversable(false);
        lineGutter.setMouseTransparent(true);
        lineGutter.setPrefColumnCount(4);
        lineGutter.setMinWidth(48);
        lineGutter.setMaxWidth(58);
        lineGutter.getStyleClass().add("line-gutter");

        area.scrollTopProperty().addListener((obs, old, val) -> lineGutter.setScrollTop(val.doubleValue()));
        area.textProperty().addListener((obs, old, val) -> {
            matchesOutdated = true;
            updateLineNumbers(val);
            updateCaretInfo();
        });
        area.caretPositionProperty().addListener((obs, old, val) -> updateCaretInfo());

        HBox.setHgrow(area, Priority.ALWAYS);
        editorBox = new HBox(0, lineGutter, area);

        WebEngine engine = webView.getEngine();
        engine.setJavaScriptEnabled(false); // saldırgan kontrollü gövdede gömülü script çalışmasın
        engine.setCreatePopupHandler(features -> null); // yeni pencere/sekme (popup) açılışını tamamen reddet
        engine.getLoadWorker().stateProperty().addListener((obs, old, state) -> {
            if (state == Worker.State.RUNNING) {
                if (!programmaticLoad) {
                    // Bu bizim başlattığımız bir yükleme değil (bağlantı tıklaması, meta-refresh
                    // vb. bir gezinme girişimi) — iptal et, sayfa olduğu yerde kalsın.
                    engine.getLoadWorker().cancel();
                }
            } else if (state == Worker.State.SUCCEEDED || state == Worker.State.CANCELLED
                    || state == Worker.State.FAILED) {
                programmaticLoad = false;
            }
        });

        container = new StackPane(editorBox, webView, jsonPane);
        jsonPane.setVisible(false);
        jsonPane.setManaged(false);
        // Render modu seçilene kadar WebView gizli ve yer kaplamaz. Aksi halde boş bir BodyPane (ilk açılış,
        // henüz seçili satır yok) editörün üstünü beyaz bir WebView ile örter; koyu temada göze batar.
        webView.setVisible(false);
        webView.setManaged(false);

        ToggleGroup group = new ToggleGroup();
        ToggleButton renderToggle = null;
        ToggleButton jsonToggle = null;
        for (Mode m : Mode.values()) {
            ToggleButton b = new ToggleButton(label(m));
            b.setToggleGroup(group);
            b.setUserData(m);
            if (m == Mode.RAW) {
                b.setSelected(true);
            }
            if (m == Mode.RENDER) {
                renderToggle = b;
            }
            if (m == Mode.JSON) {
                jsonToggle = b;
            }
            modeRow.getChildren().add(b);
        }
        renderButton = renderToggle;
        jsonButton = jsonToggle;
        setRenderAvailable(false);
        setJsonAvailable(false);

        wrapButton.setTooltip(new Tooltip("Toggle word wrap"));
        wrapButton.selectedProperty().addListener((obs, old, wrap) -> {
            area.setWrapText(wrap);
            updateGutterVisibility();
        });

        lineNumsButton.setSelected(true);
        lineNumsButton.setTooltip(new Tooltip("Toggle line numbers"));
        lineNumsButton.selectedProperty().addListener((obs, old, show) -> updateGutterVisibility());
        updateLineNumbers("");

        lineInfoLabel.getStyleClass().add("hint-label");

        searchField.setPromptText("Find (Ctrl+F)…");
        Button prevMatch = new Button("◀");
        Button nextMatch = new Button("▶");
        prevMatch.setTooltip(new Tooltip("Previous match (Shift+Enter)"));
        nextMatch.setTooltip(new Tooltip("Next match (Enter)"));
        prevMatch.setOnAction(a -> stepMatch(-1));
        nextMatch.setOnAction(a -> stepMatch(1));
        searchField.textProperty().addListener((obs, old, q) -> recomputeMatches(true));
        searchField.addEventFilter(KeyEvent.KEY_PRESSED, e -> {
            if (e.getCode() == KeyCode.ENTER) {
                stepMatch(e.isShiftDown() ? -1 : 1);
                e.consume();
            } else if (e.getCode() == KeyCode.ESCAPE) {
                searchField.clear();
                area.requestFocus();
                e.consume();
            }
        });
        modeRow.getChildren().addAll(wrapButton, lineNumsButton);
        findRow.getChildren().addAll(searchField, prevMatch, nextMatch, searchStatus, lineInfoLabel);
        modeRow.setAlignment(Pos.CENTER_LEFT);
        findRow.setAlignment(Pos.CENTER_LEFT);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setRowValignment(VPos.CENTER);
        encodingInfo.getStyleClass().add("hint-label");
        encodingInfo.setVisible(false);
        encodingInfo.setManaged(false);
        bar.getChildren().addAll(modeRow, findRow, encodingInfo);
        bar.getStyleClass().add("body-pane-bar");

        // Düğme/etiket metinleri "…" olarak kesilmesin: sabit öğeler tercih edilen genişliklerinin altına inmez.
        // Sığmayan grup (arama) alt satıra sarılır; yalnızca arama alanı ve imleç etiketi gerekirse kısalır.
        for (HBox row : new HBox[] {modeRow, findRow}) {
            for (Node n : row.getChildren()) {
                if (n != searchField && n != lineInfoLabel && n instanceof Region r) {
                    r.setMinWidth(Region.USE_PREF_SIZE);
                }
            }
        }
        searchField.setPrefColumnCount(9);
        searchField.setMinWidth(60);
        lineInfoLabel.setMinWidth(0);
        lineInfoLabel.setTextOverrun(OverrunStyle.CLIP);

        container.addEventFilter(KeyEvent.KEY_PRESSED, e -> {
            if ((e.isControlDown() || e.isMetaDown()) && e.getCode() == KeyCode.F) {
                String sel = area.getSelectedText();
                if (sel != null && !sel.isEmpty() && !sel.contains("\n")) {
                    searchField.setText(sel);
                }
                searchField.requestFocus();
                searchField.selectAll();
                e.consume();
            }
        });

        group.selectedToggleProperty().addListener((obs, old, now) -> {
            if (now == null) {
                old.setSelected(true); // en az bir seçenek her zaman seçili kalsın
                return;
            }
            mode = (Mode) now.getUserData();
            render();
        });

        editedBodyCheck.setOnFinished(e -> updateRenderAvailability());
        if (editable) {
            area.textProperty().addListener((obs, old, now) -> {
                if (suppressListener || mode != Mode.RAW) {
                    return;
                }
                rawText = com.harpoon.core.EditedText.restore(rawText, now);
                splitRaw();
                editedBodyCheck.playFromStart();
                if (onRawEdited != null) {
                    onRawEdited.accept(rawText);
                }
            });
        }
    }

    private static String label(Mode m) {
        return switch (m) {
            case RAW -> "Raw";
            case PRETTY -> "Pretty";
            case HEX -> "Hex";
            case RENDER -> "Render";
            case JSON -> "JSON";
        };
    }

    private long spoolView;
    /** Bounded preview immediately; explicit disk reads and full-file saves are off the FX thread. */
    void spooled(com.harpoon.core.BodyStore store, com.harpoon.core.BodyStore.Ref reference) {
        long token = ++spoolView;
        bar.getChildren().removeIf(n -> "spool-action".equals(n.getId()));
        if (reference == null) return;
        Label size = new Label("Preview of " + reference.size() + " bytes"); size.setId("spool-action");
        Button load = new Button("Load full body"), save = new Button("Save raw message with secrets…");
        load.setId("spool-action"); save.setId("spool-action");
        save.setTooltip(new Tooltip("Writes exact captured bytes, including credentials and cookies. This is an explicit export with secrets."));
        load.setOnAction(e -> {
            load.setDisable(true); size.setText("Reading body…");
            Thread.ofVirtual().name("body-full-view").start(() -> {
                try (var input = store.open(reference)) {
                    byte[] bytes = input.readNBytes(8 * 1024 * 1024);
                    var view = com.harpoon.core.RawHttp.toView(bytes, true);
                    javafx.application.Platform.runLater(() -> {
                        if (token != spoolView) return;
                        showView(view);
                        size.setText(reference.size() > bytes.length ? "Display capped at 8 MiB; save to read the complete message" : "Full body loaded");
                    });
                } catch (java.io.IOException ex) { javafx.application.Platform.runLater(() -> { if (token == spoolView) size.setText("Unable to read body spool"); }); }
                finally { javafx.application.Platform.runLater(() -> load.setDisable(false)); }
            });
        });
        save.setOnAction(e -> {
            javafx.stage.FileChooser picker = new javafx.stage.FileChooser(); picker.setInitialFileName("response.http");
            java.io.File destination = picker.showSaveDialog(area.getScene() == null ? null : area.getScene().getWindow());
            if (destination == null) return;
            save.setDisable(true);
            Thread.ofVirtual().name("body-full-save").start(() -> {
                try { store.export(reference, destination.toPath()); javafx.application.Platform.runLater(() -> size.setText("Saved full message")); }
                catch (java.io.IOException ex) { javafx.application.Platform.runLater(() -> size.setText("Unable to save message")); }
                finally { javafx.application.Platform.runLater(() -> save.setDisable(false)); }
            });
        });
        bar.getChildren().addAll(size, load, save);
    }

    TextArea area() {
        return area;
    }

    /** Düzene eklenmesi gereken gerçek bileşen (Raw/Pretty/Hex metin alanı ile Render'ın WebView'ını barındırır). */
    StackPane container() {
        return container;
    }

    FlowPane modeBar() {
        return bar;
    }

    /**
     * Hides the Raw/Pretty/Hex/Render/JSON buttons (Wrap, line numbers and Find stay), for a pane that only ever
     * shows plain text, such as Requester's byte-exact raw editor.
     */
    void hideViewModes() {
        viewModesHidden = true;
        for (Node n : modeRow.getChildren()) {
            if (n instanceof ToggleButton t && t.getToggleGroup() != null) {
                t.setVisible(false);
                t.setManaged(false);
            }
        }
    }

    /** Raw modundayken (yalnızca düzenlenebilir panolarda) kullanıcı metni her değiştirdiğinde çağrılır. */
    void setOnRawEdited(Consumer<String> listener) {
        this.onRawEdited = listener;
    }

    /** Başlık+gövdeyi tek bir ham metin ("head\n\nbody") olarak gösterir; Pretty/Hex/Render yalnızca gövdeyi dönüştürür. */
    void showHeadAndBody(String fullRawText, Charset bodyCharset) {
        showEncoding(null);
        this.structured = true;
        this.bodyOnly = false;
        this.charset = bodyCharset;
        this.rawText = fullRawText == null ? "" : fullRawText;
        splitRaw();
        updateRenderAvailability();
        render();
    }

    /** Yalnızca gövdeyi gösterir (başlıklar başka yerde gösteriliyor). {@code headForDetection}
     *  içerik türünü (Content-Type) algılamak için kullanılır; ekrana yazılmaz. */
    void showBodyOnly(byte[] bodyBytes, Charset bodyCharset, String headForDetection) {
        this.structured = true;
        this.bodyOnly = true;
        this.charset = bodyCharset;
        this.bodyBytes = bodyBytes == null ? new byte[0] : bodyBytes;
        this.head = headForDetection == null ? "" : headForDetection;
        this.rawText = new String(this.bodyBytes, this.charset);
        updateRenderAvailability();
        render();
    }

    /** Biçim dönüşümü uygulanmayan düz bir metin gösterir (ör. "(no response received)", hata mesajı). */
    void showPlain(String text) {
        showEncoding(null);
        this.structured = false;
        this.bodyOnly = false;
        this.rawText = text == null ? "" : text;
        updateRenderAvailability();
        render();
    }

    void clear() {
        showPlain("");
    }

    /** Shows a display view and, when its body was decoded (or could not be), which Content-Encoding it had. */
    void showView(com.harpoon.core.RawHttp.View view) {
        showHeadAndBody(view.text(), view.bodyCharset());
        showEncoding(view.decoding());
    }

    String encodingNote() {
        return encodingInfo.isVisible() ? encodingInfo.getText() : null;
    }

    private void showEncoding(String note) {
        boolean on = note != null && !note.isEmpty();
        encodingInfo.setText(on ? note : "");
        encodingInfo.setVisible(on);
        encodingInfo.setManaged(on);
    }

    /** Raw modundaki gerçek (düzenlenmiş olabilecek) ham metni döner; gönderim/yeniden oluşturma için kullanılır. */
    String rawText() {
        return rawText;
    }

    private void splitRaw() {
        int sep = rawText.indexOf("\n\n");
        head = sep < 0 ? rawText : rawText.substring(0, sep);
        String bodyText = sep < 0 ? "" : rawText.substring(sep + 2);
        bodyBytes = bodyText.getBytes(charset);
    }

    /** Gövde HTML gibi görünmüyorsa "Render" seçeneğini gizler/devre dışı bırakır; o sırada seçiliyse Raw'a döner. */
    private void updateRenderAvailability() {
        boolean html = structured && PrettyPrint.looksLikeHtml(contentTypeOf(head), new String(bodyBytes, charset));
        setRenderAvailable(html);
        boolean json = structured && bodyBytes.length > 0 && JsonTree.isJson(new String(bodyBytes, charset));
        setJsonAvailable(json);
        if (!json && mode == Mode.JSON) {
            for (Toggle t : jsonButton.getToggleGroup().getToggles()) {
                if (t.getUserData() == Mode.RAW) {
                    t.setSelected(true);
                    break;
                }
            }
        }
        if (!html && mode == Mode.RENDER) {
            for (Toggle t : renderButton.getToggleGroup().getToggles()) {
                if (t.getUserData() == Mode.RAW) {
                    t.setSelected(true); // render() zaten listener üzerinden tetiklenecek
                    break;
                }
            }
        }
    }

    /** JSON stays visible so it can explain itself, but only a body that parses as JSON can be switched to it. */
    private void setJsonAvailable(boolean available) {
        jsonButton.setDisable(!available);
        jsonButton.setTooltip(new Tooltip(available ? "Edit the body as a JSON tree" : "The body is not valid JSON"));
    }

    private void setRenderAvailable(boolean available) {
        renderButton.setDisable(!available);
        renderButton.setVisible(available && !viewModesHidden);
        renderButton.setManaged(available && !viewModesHidden);
    }

    private void render() {
        boolean showWeb = structured && mode == Mode.RENDER;
        boolean showJson = structured && mode == Mode.JSON;
        editorBox.setVisible(!showWeb && !showJson);
        editorBox.setManaged(!showWeb && !showJson);
        webView.setVisible(showWeb);
        webView.setManaged(showWeb);
        jsonPane.setVisible(showJson);
        jsonPane.setManaged(showJson);

        if (showJson) {
            // Only edits rewrite the text; merely looking at the tree leaves rawText byte-identical.
            jsonPane.show(new String(bodyBytes, charset), editable, this::jsonBodyEdited);
            return;
        }

        if (showWeb) {
            loadHtml(new String(bodyBytes, charset));
            return;
        }

        boolean rawMode = mode == Mode.RAW || !structured;
        if (editable) {
            area.setEditable(mode == Mode.RAW);     // plain text too: the listener takes edits in Raw only
        }
        String text;
        if (!structured) {
            text = rawText;
        } else if (mode == Mode.RAW) {
            text = rawText;
        } else {
            String transformed = switch (mode) {
                case PRETTY -> PrettyPrint.pretty(contentTypeOf(head), new String(bodyBytes, charset));
                case HEX -> formatHexPreview(bodyBytes);
                case RAW, RENDER, JSON -> new String(bodyBytes, charset); // buraya düşmez (yukarıda ele alındı/erken döndü)
            };
            text = bodyOnly ? transformed : head + "\n\n" + transformed;
        }
        suppressListener = true;
        // Düzenlenebilir bir panonun Raw modunda Ui.clip uygulanmaz; aksi halde >400K karakterlik
        // bir mesajda tek bir tuşa basmak kırpılmış metni + "[... display truncated]" uyarısını
        // gerçek rawText'in üzerine yazıp mesajın kuyruğunu kalıcı olarak düşürürdü.
        area.setText(editable && rawMode ? text : Ui.clip(text));
        suppressListener = false;
        recomputeMatches(false);
    }

    /** A tree edit produced a new body: it becomes the raw text (and is reported like a typed edit). */
    private void jsonBodyEdited(String newBody) {
        if (bodyOnly) {
            bodyBytes = newBody.getBytes(charset);
            rawText = newBody;
            return;
        }
        rawText = head + "\n\n" + newBody;
        splitRaw();
        if (onRawEdited != null) {
            onRawEdited.accept(rawText);
        }
    }

    /** Test hook for the JSON mode. */
    JsonTreePane jsonPane() {
        return jsonPane;
    }

    private void updateGutterVisibility() {
        boolean visible = lineNumsButton.isSelected() && !wrapButton.isSelected();
        lineGutter.setVisible(visible);
        lineGutter.setManaged(visible);
    }

    private void updateLineNumbers(String text) {
        String s = text == null ? "" : text;
        int lines = 1;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') {
                lines++;
            }
        }
        int cap = Math.min(lines, 5000);
        StringBuilder sb = new StringBuilder(cap * 5);
        for (int i = 1; i <= cap; i++) {
            if (i > 1) {
                sb.append('\n');
            }
            sb.append(String.format("%4d", i));
        }
        lineGutter.setText(sb.toString());
        lineGutter.setScrollTop(area.getScrollTop());
    }

    private void updateCaretInfo() {
        String s = area.getText();
        if (s == null || s.isEmpty()) {
            lineInfoLabel.setText("Ln 1, Col 1");
            return;
        }
        int caret = Math.min(Math.max(0, area.getCaretPosition()), s.length());
        int line = 1;
        int lastNewline = -1;
        for (int i = 0; i < caret; i++) {
            if (s.charAt(i) == '\n') {
                line++;
                lastNewline = i;
            }
        }
        int col = caret - lastNewline;
        lineInfoLabel.setText("Ln " + line + ", Col " + col);
    }

    private void recomputeMatches(boolean selectFirst) {
        matchOffsets.clear();
        currentMatchIndex = -1;
        matchesOutdated = false;
        String q = searchField.getText();
        if (q == null || q.isEmpty()) {
            searchStatus.setText("");
            return;
        }
        String content = area.getText();
        if (content == null || content.isEmpty()) {
            searchStatus.setText("0/0");
            return;
        }
        String lowerContent = lower(content);
        String lowerQuery = lower(q);
        int idx = 0;
        while ((idx = lowerContent.indexOf(lowerQuery, idx)) >= 0) {
            matchOffsets.add(idx);
            idx += Math.max(1, lowerQuery.length());
        }
        if (matchOffsets.isEmpty()) {
            searchStatus.setText("0/0");
            return;
        }
        currentMatchIndex = 0;
        searchStatus.setText("1/" + matchOffsets.size());
        if (selectFirst) {
            highlightCurrentMatch(q.length());
        }
    }

    /** Lower case one character at a time: String.toLowerCase makes "İ" two characters, which moves every offset after it. */
    private static String lower(String s) {
        char[] chars = s.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            chars[i] = Character.toLowerCase(chars[i]);
        }
        return new String(chars);
    }

    private void stepMatch(int delta) {
        String q = searchField.getText();
        if (matchesOutdated) {      // the text was edited: search again and go on from the caret
            int caret = area.getSelection().getStart();
            recomputeMatches(false);
            if (matchOffsets.isEmpty()) {
                return;
            }
            int next = 0;
            while (next < matchOffsets.size() && matchOffsets.get(next) < caret) {
                next++;
            }
            currentMatchIndex = delta > 0 ? next - 1 : next;
        }
        if (q == null || q.isEmpty() || matchOffsets.isEmpty()) {
            return;
        }
        int n = matchOffsets.size();
        currentMatchIndex = ((currentMatchIndex + delta) % n + n) % n;
        searchStatus.setText((currentMatchIndex + 1) + "/" + n);
        highlightCurrentMatch(q.length());
    }

    private void highlightCurrentMatch(int queryLength) {
        if (currentMatchIndex < 0 || currentMatchIndex >= matchOffsets.size()) {
            return;
        }
        int start = matchOffsets.get(currentMatchIndex);
        int end = Math.min(area.getLength(), start + queryLength);
        area.selectRange(start, end);
    }

    private static String formatHexPreview(byte[] bytes) {
        if (bytes == null || bytes.length <= MAX_HEX_PREVIEW_BYTES) {
            return HexDump.hex(bytes);
        }
        return HexDump.hex(Arrays.copyOf(bytes, MAX_HEX_PREVIEW_BYTES))
                + "\n[... hex preview truncated at " + MAX_HEX_PREVIEW_BYTES + " of " + bytes.length + " bytes]";
    }

    /** WebView'a gövdeyi yükler; meta-refresh ve dış alt-kaynak isteklerini hem HTML temizliği hem de CSP ile engeller. */
    private void loadHtml(String html) {
        String safe = sanitizeHtmlForRender(html);
        programmaticLoad = true;
        webView.getEngine().loadContent(safe);
    }

    static String sanitizeHtmlForRender(String html) {
        if (html == null || html.isEmpty()) {
            return RENDER_CSP;
        }
        String safe = META_REFRESH.matcher(html).replaceAll("");
        safe = DANGEROUS_RENDER_TAGS.matcher(safe).replaceAll("");
        safe = EXTERNAL_ATTR_URL.matcher(safe).replaceAll("$1=\"\"");
        safe = ENCODED_ATTR_URL.matcher(safe).replaceAll("$1=\"\"");
        safe = EXTERNAL_CSS_URL.matcher(safe).replaceAll("url()");
        safe = stripResourceHrefs(safe);
        // The policy goes at offset 0, before anything the target wrote: a <meta> there lands in the implicit
        // <head> and always applies. Looking for the document's own <head> is not safe, because the first "<head"
        // can sit inside an HTML comment, and a policy written into a comment does nothing.
        return RENDER_CSP + safe;
    }

    /**
     * Blanks external {@code href} / {@code xlink:href} values on every element except plain links: on SVG
     * {@code <image>}, {@code <use>}, {@code <feImage>} and the like they are sub-resource loads, not navigation.
     * Links ({@code <a>}, {@code <area>}) keep theirs; clicking one is cancelled by the WebView's load guard.
     */
    private static String stripResourceHrefs(String html) {
        Matcher tags = OPEN_TAG.matcher(html);
        StringBuilder out = new StringBuilder(html.length());
        while (tags.find()) {
            String name = tags.group(1).toLowerCase(java.util.Locale.ROOT);
            String tag = tags.group();
            if (!name.equals("a") && !name.equals("area")) {
                tag = EXTERNAL_HREF.matcher(tag).replaceAll("$1=\"\"");
            }
            tags.appendReplacement(out, Matcher.quoteReplacement(tag));
        }
        tags.appendTail(out);
        return out.toString();
    }

    private static String contentTypeOf(String head) {
        Matcher m = CONTENT_TYPE.matcher(head);
        return m.find() ? m.group(1).trim() : "";
    }
}
