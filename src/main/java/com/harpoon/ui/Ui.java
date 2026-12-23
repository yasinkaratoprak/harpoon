package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.RawHttp;
import javafx.animation.PauseTransition;
import javafx.collections.ObservableList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Bounds;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextInputControl;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.Tooltip;
import javafx.scene.image.Image;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.shape.Circle;
import javafx.scene.text.Font;
import javafx.scene.text.TextAlignment;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/** Arayüz yardımcıları. */
final class Ui {
    private static final int MAX_CHARS = 400_000;

    private Ui() {
    }

    static TextArea mono(boolean editable) {
        return mono(new TextArea(), editable);
    }

    static TextArea mono(TextArea t, boolean editable) {
        Theme.ensureFontsLoaded();
        t.setEditable(editable);
        t.setWrapText(false);
        t.setFont(Font.font(Theme.monoFont(), Theme.fontSize()));
        t.getStyleClass().add("mono-area");
        return t;
    }

    /** Pencereye Harpoon uygulama ikonunu (/icon.png) yükler. */
    static void applyAppIcon(Stage stage) {
        if (stage == null) {
            return;
        }
        try (InputStream in = Ui.class.getResourceAsStream("/icon.png")) {
            if (in != null) {
                stage.getIcons().add(new Image(in));
            }
        } catch (Exception ignored) {
            // İkon yüklenemezse varsayılan pencere ikonuyla devam edilir
        }
    }

    /** Verilen metni sistem panosuna (Clipboard) kopyalar. */
    static void copyToClipboard(String text) {
        if (text == null) {
            return;
        }
        ClipboardContent content = new ClipboardContent();
        content.putString(text);
        Clipboard.getSystemClipboard().setContent(content);
    }

    /** Bir trafik kaydının tam URL'sini (http/https + host + port + path) üretir. */
    static String entryUrl(Entry e) {
        if (e == null) {
            return "";
        }
        String scheme = e.tls() ? "https" : "http";
        boolean defaultPort = (e.tls() && e.port() == 443) || (!e.tls() && e.port() == 80) || e.port() <= 0;
        String portPart = defaultPort ? "" : ":" + e.port();
        String path = e.path() == null || e.path().isEmpty() ? "/" : e.path();
        if (!path.startsWith("/") && !path.startsWith("http://") && !path.startsWith("https://")) {
            path = "/" + path;
        }
        if (path.startsWith("http://") || path.startsWith("https://")) {
            return path;
        }
        return scheme + "://" + e.host() + portPart + path;
    }

    /**
     * Kod üreticilerinin (cURL, Python, fetch, PowerShell) ortak istek görünümü: yöntem, tam URL,
     * Host/Content-Length dışındaki başlıklar ve ham gövde (gövde yoksa {@code null}).
     */
    record CodeRequest(String method, String url, List<HttpParts.NameValue> headers, byte[] body) {
    }

    /** Bir trafik kaydını kod üreticilerinin ortak {@link CodeRequest} görünümüne çevirir. */
    static CodeRequest codeRequest(Entry e) {
        String url = entryUrl(e);
        String fallbackMethod = e.method() == null || e.method().isEmpty() ? "GET" : e.method();
        if (e.request() == null || e.request().length == 0) {
            return new CodeRequest(fallbackMethod, url, List.of(), null);
        }
        HttpParts.Parsed parsed = HttpParts.parseRequest(e.request());
        String method = parsed.method() == null || parsed.method().isEmpty() ? fallbackMethod : parsed.method();
        List<HttpParts.NameValue> headers = new ArrayList<>();
        for (HttpParts.NameValue h : parsed.headers()) {
            String nameLower = h.name().toLowerCase(Locale.ROOT);
            if ("host".equals(nameLower) || "content-length".equals(nameLower)) {
                continue;
            }
            headers.add(new HttpParts.NameValue(headerText(h.name()), headerText(h.value())));
        }
        byte[] body = RawHttp.toView(e.request(), false).bodyBytes();
        return new CodeRequest(method, url, List.copyOf(headers), body == null || body.length == 0 ? null : body);
    }

    /** -g and --path-as-is: curl sends the URL as captured, without expanding [] and {} or resolving dot segments. */
    private static final String CURL = "curl -i -s -k -g --path-as-is ";

    /** Bir trafik kaydını terminalde çalıştırılabilir tek satırlık/çok satırlık cURL komutuna dönüştürür. */
    static String toCurl(Entry e) {
        if (e == null) {
            return "";
        }
        if (e.request() == null || e.request().length == 0) {
            return CURL + shellQuote(entryUrl(e));
        }
        CodeRequest r = codeRequest(e);
        StringBuilder sb = new StringBuilder();
        String text = r.body() == null ? null : bodyText(r.body());
        if (r.body() != null && text == null) {
            sb.append("# PLACEHOLDER: binary body (").append(r.body().length)
                    .append(" bytes) is not inlined; save it to body.bin first\n");
        }
        // curl reads -H '@name' as a file of headers and has no way to escape it. The name is not repeated in the
        // comment: a shell without interactive comments would run it.
        List<HttpParts.NameValue> headers = r.headers().stream().filter(h -> !h.name().startsWith("@")).toList();
        if (headers.size() < r.headers().size()) {
            sb.append("# NOTE: a header whose name starts with @ is left out, curl would read a file\n");
        }
        // With -X HEAD curl waits for a body that never comes; -I does not, but curl refuses it together with a body.
        boolean head = "HEAD".equals(r.method()) && r.body() == null;
        sb.append(CURL).append(head ? "-I" : "-X " + shellQuote(r.method()));
        sb.append(' ').append(shellQuote(r.url()));
        for (HttpParts.NameValue h : headers) {
            // "Name:" would remove the header; "Name;" is curl's form for an empty value.
            sb.append(" \\\n  -H ").append(shellQuote(h.value().isEmpty() ? h.name() + ";" : h.name() + ": " + h.value()));
        }
        if (r.body() != null) {
            if (headers.stream().noneMatch(h -> h.name().equalsIgnoreCase("Content-Type"))) {
                sb.append(" \\\n  -H 'Content-Type:'");   // the request had none: stops curl from adding its own
            }
            // --data-raw, because --data-binary reads a text that starts with '@' as a file name.
            sb.append(" \\\n  ").append(text == null ? "--data-binary @body.bin" : "--data-raw " + shellQuote(text));
        }
        return sb.toString();
    }

    /** Python (requests) çağrısı üretir. Gövde bayt bayt aynı kalır; {@code json=} kullanılmaz (yeniden seri hale getirmez). */
    static String toPython(Entry e) {
        if (e == null) {
            return "";
        }
        CodeRequest r = codeRequest(e);
        StringBuilder sb = new StringBuilder();
        sb.append("# Harpoon: Copy as Python (requests). Install with: pip install requests\n");
        sb.append("import requests\n\n");
        sb.append("url = ").append(pyString(r.url())).append('\n');
        List<HttpParts.NameValue> headers = mergeHeaders(r.headers());
        if (headers.isEmpty()) {
            sb.append("headers = {}\n");
        } else {
            sb.append("headers = {\n");
            for (HttpParts.NameValue h : headers) {
                sb.append("    ").append(pyString(h.name())).append(": ").append(pyString(h.value())).append(",\n");
            }
            sb.append("}\n");
        }
        sb.append("\nresponse = requests.request(\n");
        sb.append("    ").append(pyString(r.method())).append(", url, headers=headers,\n");
        if (r.body() != null) {
            String text = bodyText(r.body());
            if (text != null) {
                sb.append("    data=").append(pyString(text)).append(",\n");
            } else {
                sb.append("    data=open(\"body.bin\", \"rb\").read(),  # PLACEHOLDER: binary body (")
                        .append(r.body().length).append(" bytes) is not inlined; save it to body.bin first\n");
            }
        }
        sb.append("    verify=False,  # TLS is intentionally not verified (like curl -k)\n");
        sb.append("    timeout=30,\n)\n");
        sb.append("print(response.status_code)\n");
        sb.append("print(response.text)\n");
        return sb.toString();
    }

    /** JavaScript fetch çağrısı üretir (Node 18+ ESM veya tarayıcı konsolu). */
    static String toJavaScript(Entry e) {
        if (e == null) {
            return "";
        }
        CodeRequest r = codeRequest(e);
        StringBuilder sb = new StringBuilder();
        sb.append("// Harpoon: Copy as JavaScript (fetch). Save as .mjs for Node 18+ (top-level await),\n");
        sb.append("// or paste into browser devtools. For Node lab targets with untrusted TLS, run with\n");
        sb.append("// NODE_TLS_REJECT_UNAUTHORIZED=0 (fetch has no per-request -k switch).\n");
        sb.append("const url = ").append(jsString(r.url())).append(";\n");
        sb.append("const options = {\n");
        sb.append("  method: ").append(jsString(r.method())).append(",\n");
        List<HttpParts.NameValue> headers = mergeHeaders(r.headers());
        if (headers.isEmpty()) {
            sb.append("  headers: {},\n");
        } else {
            sb.append("  headers: {\n");
            for (HttpParts.NameValue h : headers) {
                sb.append("    ").append(jsString(h.name())).append(": ").append(jsString(h.value())).append(",\n");
            }
            sb.append("  },\n");
        }
        if (r.body() != null) {
            String text = bodyText(r.body());
            if (text != null) {
                sb.append("  body: ").append(jsString(text)).append(",\n");
            } else {
                sb.append("  body: undefined, // PLACEHOLDER: binary body (").append(r.body().length)
                        .append(" bytes) is not inlined; use a Uint8Array/Blob with the original bytes\n");
            }
            if ("GET".equalsIgnoreCase(r.method()) || "HEAD".equalsIgnoreCase(r.method())) {
                sb.append("  // Note: fetch rejects a body on GET/HEAD; remove it or change the method.\n");
            }
        }
        sb.append("};\n");
        sb.append("const response = await fetch(url, options);\n");
        sb.append("console.log(response.status);\n");
        sb.append("console.log(await response.text());\n");
        return sb.toString();
    }

    /** PowerShell Invoke-WebRequest çağrısı üretir. */
    static String toPowerShell(Entry e) {
        if (e == null) {
            return "";
        }
        CodeRequest r = codeRequest(e);
        StringBuilder sb = new StringBuilder();
        sb.append("# Harpoon: Copy as PowerShell (Invoke-WebRequest). Save as UTF-8 with BOM if you use a .ps1 file.\n");
        sb.append("# -SkipCertificateCheck needs PowerShell 7+; remove it on Windows PowerShell 5.1.\n");
        sb.append("$url = ").append(psString(r.url())).append('\n');
        List<HttpParts.NameValue> headers = mergeHeaders(r.headers());
        if (headers.isEmpty()) {
            sb.append("$headers = @{}\n");
        } else {
            sb.append("$headers = @{\n");
            for (HttpParts.NameValue h : headers) {
                sb.append("    ").append(psString(h.name())).append(" = ").append(psString(h.value())).append('\n');
            }
            sb.append("}\n");
        }
        sb.append("$response = Invoke-WebRequest -Uri $url -Method ").append(psString(r.method()))
                .append(" -Headers $headers");
        if (r.body() != null) {
            String text = bodyText(r.body());
            if (text != null) {
                sb.append(" -Body ").append(psString(text));
            } else {
                sb.append(" -Body ([System.IO.File]::ReadAllBytes('body.bin'))")
                        .append("  # PLACEHOLDER: binary body (").append(r.body().length)
                        .append(" bytes) is not inlined; save it to body.bin first");
            }
        }
        sb.append(" -UseBasicParsing -SkipCertificateCheck\n");
        sb.append("$response.StatusCode\n");
        sb.append("$response.Content\n");
        return sb.toString();
    }

    /** "Copy as…" menü öğeleri: cURL, Python, JavaScript, PowerShell. Seçili kaydı panoya kopyalar. */
    static List<MenuItem> copyAsItems(Node anchor, Supplier<Entry> selection) {
        List<MenuItem> items = new ArrayList<>();
        items.add(copyAsItem("Copy as cURL", "cURL", anchor, selection, Ui::toCurl));
        items.add(copyAsItem("Copy as Python (requests)", "Python", anchor, selection, Ui::toPython));
        items.add(copyAsItem("Copy as JavaScript (fetch)", "JavaScript", anchor, selection, Ui::toJavaScript));
        items.add(copyAsItem("Copy as PowerShell", "PowerShell", anchor, selection, Ui::toPowerShell));
        return items;
    }

    private static MenuItem copyAsItem(String label, String language, Node anchor, Supplier<Entry> selection,
                                       Function<Entry, String> generator) {
        MenuItem item = new MenuItem(label);
        item.setOnAction(a -> {
            Entry e = selection.get();
            if (e != null) {
                FullEntries.withFull(e, full -> {
                    copyToClipboard(generator.apply(full));
                    flash(anchor, "Copied as " + language);
                });
            }
        });
        return item;
    }

    /** Kısa, modal olmayan bir onay balonu gösterir (ör. "Copied as cURL"). */
    static void flash(Node anchor, String text) {
        if (anchor == null || anchor.getScene() == null) {
            return;
        }
        Bounds b = anchor.localToScreen(anchor.getBoundsInLocal());
        if (b == null) {
            return;
        }
        Tooltip tip = new Tooltip(text);
        tip.show(anchor, b.getMinX() + 16, b.getMinY() + 16);
        PauseTransition pause = new PauseTransition(Duration.millis(1200));
        pause.setOnFinished(ev -> tip.hide());
        pause.play();
    }

    // ---- kod üreticileri için yardımcılar ----

    /** Gövdeyi kesin UTF-8 olarak çözer; ikili (geçersiz UTF-8 veya NUL içeren) gövdede {@code null} döner. */
    private static String bodyText(byte[] body) {
        String text = strictUtf8(body);
        return text == null || text.indexOf('\0') >= 0 ? null : text;
    }

    /** Başlıkların ayrıştırıcıda ISO-8859-1 olarak okunan baytlarını, geçerli UTF-8 ise UTF-8 olarak geri çevirir. */
    private static String headerText(String latin1) {
        String utf8 = strictUtf8(latin1.getBytes(StandardCharsets.ISO_8859_1));
        return utf8 != null ? utf8 : latin1;
    }

    private static String strictUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
    }

    /** Aynı adlı başlıkları tek satırda birleştirir (Python/JS/PowerShell sözlükleri tekrar kabul etmez). */
    private static List<HttpParts.NameValue> mergeHeaders(List<HttpParts.NameValue> headers) {
        Map<String, String> names = new LinkedHashMap<>();
        Map<String, List<String>> values = new LinkedHashMap<>();
        for (HttpParts.NameValue h : headers) {
            String key = h.name().toLowerCase(Locale.ROOT);
            names.putIfAbsent(key, h.name());
            values.computeIfAbsent(key, k -> new ArrayList<>()).add(h.value());
        }
        List<HttpParts.NameValue> out = new ArrayList<>();
        for (Map.Entry<String, String> n : names.entrySet()) {
            String sep = "cookie".equals(n.getKey()) ? "; " : ", ";
            out.add(new HttpParts.NameValue(n.getValue(), String.join(sep, values.get(n.getKey()))));
        }
        return out;
    }

    /** Python str literal'i: \\ ve " kaçırılır, kontrol karakterleri ve ASCII dışı kod noktaları \\u / \\U ile yazılır. */
    static String pyString(String s) {
        StringBuilder sb = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            switch (cp) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (cp < 0x20 || cp > 0x7e) {
                        sb.append(cp <= 0xFFFF ? String.format("\\u%04x", cp) : String.format("\\U%08x", cp));
                    } else {
                        sb.appendCodePoint(cp);
                    }
                }
            }
        });
        return sb.append('"').toString();
    }

    /** JavaScript string literal'i: \\ ve " kaçırılır, kontrol ve ASCII dışı UTF-16 birimleri \\uXXXX ile yazılır. */
    static String jsString(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }

    /**
     * PowerShell tek tırnaklı string'i: içerideki ' ve PowerShell'in tek tırnak saydığı Unicode
     * tırnakları ({@code ‘ ’ ‚ ‛}) iki katına çıkarılır. Yeni satırlar olduğu gibi kalır.
     */
    static String psString(String s) {
        StringBuilder sb = new StringBuilder("'");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'' || c == '‘' || c == '’' || c == '‚' || c == '‛') {
                sb.append(c);
            }
            sb.append(c);
        }
        return sb.append('\'').toString();
    }

    private static String shellQuote(String s) {
        if (s == null) {
            return "''";
        }
        return "'" + s.replace("'", "'\\''") + "'";
    }

    /**
     * Bir alt sekmeye (ör. Requester veya Fuzzer sekmesi) çift tıklama veya sağ tık menüsüyle
     * yeniden adlandırma ("Rename tab…") özelliği kazandırır.
     */
    static void enableTabRename(Tab tab) {
        Label titleLabel = new Label(tab.getText());
        tab.setText(null);
        tab.setGraphic(titleLabel);

        Runnable promptRename = () -> {
            TextInputDialog dialog = styleDialog(new TextInputDialog(titleLabel.getText()));
            dialog.setTitle("Rename Tab");
            dialog.setHeaderText(null);
            dialog.setContentText("Tab name:");
            dialog.showAndWait().ifPresent(newName -> {
                String trimmed = newName.trim();
                if (!trimmed.isEmpty()) {
                    titleLabel.setText(trimmed);
                }
            });
        };

        titleLabel.setOnMouseClicked(e -> {
            if (e.getClickCount() == 2) {
                promptRename.run();
                e.consume();
            }
        });

        MenuItem renameItem = new MenuItem("Rename tab…");
        renameItem.setOnAction(a -> promptRename.run());
        ContextMenu menu = new ContextMenu(renameItem);
        if (tab.isClosable()) {
            MenuItem closeItem = new MenuItem("Close tab");
            closeItem.setOnAction(a -> {
                if (tab.getTabPane() != null) {
                    tab.getTabPane().getTabs().remove(tab);
                }
            });
            menu.getItems().add(closeItem);
        }
        tab.setContextMenu(menu);
    }

    /**
     * Runs {@code cleanup} when {@code tab} leaves its TabPane, however it was closed. {@code Tab.CLOSED_EVENT} is not
     * enough: JavaFX sends it only for the tab's own X button, and only when an {@code onClosed} handler is set; the
     * Ctrl/Cmd+W shortcut and the "Close tab" menu item remove the tab from the list directly.
     */
    static void onTabClosed(Tab tab, Runnable cleanup) {
        tab.tabPaneProperty().addListener((o, before, now) -> {
            if (before != null && now == null) {
                cleanup.run();
            }
        });
    }

    /** Verilen diyaloğa aktif Mızrak temasını (koyu/açık) uygular. */
    static <T extends Dialog<?>> T styleDialog(T dialog) {
        Theme.load().applyTo(dialog);
        return dialog;
    }

    /** The title of a tab; {@link #enableTabRename} moves it from the text into a label. */
    static String tabTitle(Tab tab) {
        return tab.getText() == null && tab.getGraphic() instanceof Label label ? label.getText() : tab.getText();
    }

    /**
     * A TCP port from a text field. A number that is no port has to be refused here: further down it is an unchecked
     * exception from the socket address, thrown where nobody expects one.
     *
     * @throws NumberFormatException when the text is not a number from 1 to 65535
     */
    static int port(String text) {
        int port = Integer.parseInt(text.trim());
        if (port < 1 || port > 65535) {
            throw new NumberFormatException("Port out of range (1-65535): " + port);
        }
        return port;
    }

    /** What to tell the user about a failure; exceptions such as ClosedChannelException carry no message of their own. */
    static String message(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? error.getClass().getSimpleName() : message;
    }

    /** Aktif Mızrak temasıyla stillendirilmiş bir Alert oluşturup gösterir. */
    static void showAlert(Alert.AlertType type, String message) {
        Alert alert = new Alert(type, message);
        Theme.load().applyTo(alert);
        alert.showAndWait();
    }

    /** Aktif Mızrak temasıyla stillendirilmiş bir Alert döndürür. */
    static Alert alert(Alert.AlertType type, String message, ButtonType... buttons) {
        Alert alert = buttons == null || buttons.length == 0
                ? new Alert(type, message)
                : new Alert(type, message, buttons);
        Theme.load().applyTo(alert);
        return alert;
    }

    /** Sekmelerdeki açıklama/ipucu satırları için soluk, temaya uyan bir etiket. */
    static Label hint(String text) {
        Label l = new Label(text);
        l.setWrapText(true);
        l.getStyleClass().add("hint-label");
        l.setMinHeight(Region.USE_PREF_SIZE);   // a VBox that runs out of height would cut it to one line with "…"
        return l;
    }

    /** The line above a stored list that says its changes are lost on close; hidden until {@link #showNotSaved}. */
    static Label notSavedNotice(String what, String file) {
        Label l = new Label("⚠ " + what + " are not being saved: " + file + " could not be read. The file was left as it is; "
                + "open the project again once it is readable.");
        l.setWrapText(true);
        l.getStyleClass().add("status-warn");
        showNotSaved(l, false);
        return l;
    }

    static void showNotSaved(Label notice, boolean show) {
        notice.setVisible(show);
        notice.setManaged(show);
    }

    /**
     * Tablo/liste boş-durum metni: uzun mesajlar dar bir kapta "…" ile kesilmesin diye sarılır ve ortalanır.
     */
    static Label placeholder(String text) {
        Label l = new Label(text);
        l.setWrapText(true);
        l.setTextAlignment(TextAlignment.CENTER);
        l.setAlignment(Pos.CENTER);
        l.setPadding(new Insets(12));
        return l;
    }

    /** {@code tree} (its root hidden) with {@code text} over it while it is empty; TreeView has no placeholder of its own. */
    static javafx.scene.layout.StackPane withPlaceholder(javafx.scene.control.TreeView<?> tree, String text) {
        Label label = placeholder(text);
        label.setMouseTransparent(true);
        label.visibleProperty().bind(javafx.beans.binding.Bindings.createBooleanBinding(
                () -> tree.getRoot() == null || tree.getExpandedItemCount() == 0, tree.rootProperty(), tree.expandedItemCountProperty()));
        return new javafx.scene.layout.StackPane(tree, label);
    }

    /** The placeholder of a filtered table: {@code none} while there is nothing at all, else that the filter hides it all. */
    static Label filteredPlaceholder(javafx.collections.ObservableList<?> all, String none) {
        Label label = placeholder(none);
        label.textProperty().bind(javafx.beans.binding.Bindings.when(javafx.beans.binding.Bindings.isEmpty(all))
                .then(none).otherwise("Nothing matches the filter. Change or clear it to see the rest."));
        return label;
    }

    /**
     * Etiket + denetim çifti. {@link javafx.scene.layout.FlowPane} içinde çift birlikte sarılır: etiket,
     * alanından ayrılıp önceki satırın sonunda yalnız kalmaz.
     */
    static HBox labeled(String text, javafx.scene.Node control) {
        Label label = new Label(text);
        label.setMinWidth(Region.USE_PREF_SIZE);
        HBox box = new HBox(6, label, control);
        box.setAlignment(Pos.CENTER_LEFT);
        return box;
    }

    /**
     * Başlık etiketi + {@link BodyPane} araç çubuğu + içerik (Request/Response panelleri için ortak düzen).
     * Başlık etiketi asla kesilmez; dar panelde esneyen tek öğe araç çubuğundaki arama alanıdır.
     */
    static VBox titled(String caption, BodyPane pane) {
        var container = pane.container();
        VBox.setVgrow(container, Priority.ALWAYS);
        Label label = new Label(caption);
        label.setMinWidth(Region.USE_PREF_SIZE);
        HBox head = new HBox(8, label, pane.modeBar());
        HBox.setHgrow(pane.modeBar(), Priority.ALWAYS);
        head.setAlignment(Pos.CENTER_LEFT);
        VBox box = new VBox(2, head, container);
        box.setPadding(new Insets(4));
        return box;
    }

    /** Sekme başlığında kategori rengini gösteren küçük nokta (ör. tab.setGraphic(Ui.dot("#58a6ff"))). */
    static Circle dot(String hexColor) {
        Circle c = new Circle(4);
        String cls = switch (hexColor.toLowerCase(Locale.ROOT)) {
            case "#58a6ff" -> "dot-blue";
            case "#f85149" -> "dot-red";
            case "#3fb950" -> "dot-green";
            case "#d6a622" -> "dot-amber";
            default -> "dot-gray";
        };
        c.getStyleClass().add(cls);
        return c;
    }

    /**
     * An editor for a stored text that can be stored again while the user types. A newer version of the same item
     * replaces only what the user has not touched: text typed since the last {@link #show} stays, with its caret.
     */
    static final class DraftText {
        private final TextInputControl field;
        private String loaded = "";

        DraftText(TextInputControl field) {
            this.field = field;
        }

        void show(String stored, boolean sameItem) {
            boolean edited = sameItem && !loaded.equals(field.getText());
            loaded = stored == null ? "" : stored;
            if (!edited && !loaded.equals(field.getText())) {
                field.setText(loaded);
                loaded = field.getText();       // the control drops characters it cannot show (for example CR)
            }
        }
    }

    /** Orders cell texts by numeric value; texts that are not a number ("-", "error", "") come before every number. */
    static final Comparator<String> NUMERIC = (a, b) -> {
        double x = number(a);
        double y = number(b);
        return Double.isNaN(x) && Double.isNaN(y) ? String.valueOf(a).compareTo(String.valueOf(b))
                : Double.isNaN(x) ? -1 : Double.isNaN(y) ? 1 : Double.compare(x, y);
    };

    private static double number(String s) {
        if (s == null || s.isEmpty() || !(Character.isDigit(s.charAt(0)) || s.charAt(0) == '-')) {
            return Double.NaN;
        }
        try {
            return Double.parseDouble(s);
        } catch (NumberFormatException e) {
            return Double.NaN;      // text such as "-" or "3 pages": sorted with the non-numbers
        }
    }

    /** Makes a text column that shows numbers sort by value ("90" before "1000"), not by character. */
    static <T> TableColumn<T, String> numeric(TableColumn<T, String> column) {
        column.setComparator(NUMERIC);
        return column;
    }

    /**
     * Shows {@code rows} in {@code table} through a {@link SortedList}: a click on a column header sorts the view and
     * new rows keep the order, while {@code rows} itself keeps its own order for code that addresses it by index.
     */
    static <T> void sortable(TableView<T> table, ObservableList<T> rows) {
        SortedList<T> sorted = new SortedList<>(rows);
        sorted.comparatorProperty().bind(table.comparatorProperty());
        table.setItems(sorted);
    }

    /**
     * Replaces one row of a table that shows {@code rows} (directly or {@link #sortable sorted}) and keeps the selected
     * row selected: for JavaFX the new object is another row, so it would drop the selection on every update.
     */
    static <T> void replaceRow(TableView<T> table, ObservableList<T> rows, int index, T row) {
        T selected = table.getSelectionModel().getSelectedItem();
        T keep = selected == rows.get(index) ? row : selected;
        rows.set(index, row);
        if (selected == null || table.getSelectionModel().getSelectedItem() == keep) {
            return;
        }
        for (int i = 0; i < table.getItems().size(); i++) {
            if (table.getItems().get(i) == keep) {
                table.getSelectionModel().clearAndSelect(i);
                return;
            }
        }
    }

    /** Çok büyük gövdeler arayüzü dondurmasın diye gösterimi keser. */
    static String clip(String text) {
        return text.length() <= MAX_CHARS ? text
                : text.substring(0, MAX_CHARS) + "\n\n[... " + (text.length() - MAX_CHARS) + " more characters, display truncated]";
    }

    /**
     * Varsayılan kopyala/kes/yapıştır/tümünü seç öğelerini koruyarak "Decoder'a gönder" ekler.
     * Seçili metin varsa onu, yoksa alanın tamamını gönderir.
     */
    static void attachDecoderMenu(TextArea area, Consumer<String> sendToDecoder) {
        MenuItem copy = new MenuItem("Copy");
        copy.setOnAction(e -> area.copy());
        MenuItem cut = new MenuItem("Cut");
        cut.setDisable(!area.isEditable());
        cut.setOnAction(e -> area.cut());
        MenuItem paste = new MenuItem("Paste");
        paste.setDisable(!area.isEditable());
        paste.setOnAction(e -> area.paste());
        MenuItem selectAll = new MenuItem("Select all");
        selectAll.setOnAction(e -> area.selectAll());
        MenuItem toDecoder = new MenuItem("Send to Decoder");
        toDecoder.setOnAction(e -> {
            String sel = area.getSelectedText();
            sendToDecoder.accept(sel == null || sel.isEmpty() ? area.getText() : sel);
        });
        area.setContextMenu(new ContextMenu(copy, cut, paste, selectAll, toDecoder));
    }
}
