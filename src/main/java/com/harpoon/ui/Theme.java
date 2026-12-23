package com.harpoon.ui;

import javafx.scene.Scene;
import javafx.scene.control.Dialog;
import javafx.scene.text.Font;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.prefs.Preferences;

/** Arayüz teması ve tipografi (yazı tipi / boyutu) yönetimi; seçimler Preferences ile kalıcıdır. */
enum Theme {
    DARK("Dark", "/harpoon-dark.css"),
    LIGHT("Light", "/harpoon-light.css");

    private static final Preferences PREFS = Preferences.userRoot().node("com/harpoon");
    private static final String KEY = "theme";
    private static final String UI_FONT_KEY = "uiFontFamily";
    private static final String MONO_FONT_KEY = "monoFontFamily";
    private static final String FONT_SIZE_KEY = "baseFontSize";
    private static final String SMOOTHING_KEY = "fontSmoothing";

    static final String DEFAULT_UI_FONT = "Inter";
    static final String DEFAULT_MONO_FONT = "JetBrains Mono";
    static final int DEFAULT_FONT_SIZE = 13;
    static final String DEFAULT_SMOOTHING = "auto";

    private static final boolean IS_MAC = System.getProperty("os.name", "")
            .toLowerCase(java.util.Locale.ROOT).contains("mac");

    private static final AtomicBoolean FONTS_LOADED = new AtomicBoolean(false);
    private static final List<String> BUNDLED_FONTS = List.of(
            "/fonts/Inter-Regular.ttf",
            "/fonts/Inter-Medium.ttf",
            "/fonts/Inter-SemiBold.ttf",
            "/fonts/Inter-Bold.ttf",
            "/fonts/JetBrainsMono-Regular.ttf",
            "/fonts/JetBrainsMono-Bold.ttf"
    );

    private final String label;
    private final String resource;

    Theme(String label, String resource) {
        this.label = label;
        this.resource = resource;
    }

    String label() {
        return label;
    }

    /** Paketlenmiş Inter (Regular, Medium, SemiBold, Bold) ve JetBrains Mono TTF fontlarını JavaFX'e yükler. */
    static void ensureFontsLoaded() {
        if (!FONTS_LOADED.compareAndSet(false, true)) {
            return;
        }
        for (String path : BUNDLED_FONTS) {
            try (InputStream in = Theme.class.getResourceAsStream(path)) {
                if (in != null) {
                    Font.loadFont(in, 13);
                }
            } catch (Exception ignored) {
                // Yüklenemezse işletim sistemi fontlarına düşülür
            }
        }
    }

    static String uiFont() {
        String saved = PREFS.get(UI_FONT_KEY, DEFAULT_UI_FONT);
        if ("IBM Plex Sans".equalsIgnoreCase(saved)) {
            return DEFAULT_UI_FONT;
        }
        return saved;
    }

    static String monoFont() {
        return PREFS.get(MONO_FONT_KEY, DEFAULT_MONO_FONT);
    }

    static int fontSize() {
        return PREFS.getInt(FONT_SIZE_KEY, DEFAULT_FONT_SIZE);
    }

    static String fontSmoothing() {
        return PREFS.get(SMOOTHING_KEY, DEFAULT_SMOOTHING);
    }

    /**
     * İşletim sistemine ve kullanıcı tercihine göre en uygun yumuşatma modunu belirler:
     * - macOS Retina: Grayscale ('gray') alt-piksel saçılmasını önler.
     * - Windows & Linux: Subpixel ('lcd') ClearType ve FreeType ile standart monitörlerde jilet gibi netlik sağlar.
     */
    static String resolvedSmoothing() {
        String s = fontSmoothing();
        if ("gray".equalsIgnoreCase(s)) {
            return "gray";
        }
        if ("lcd".equalsIgnoreCase(s)) {
            return "lcd";
        }
        return IS_MAC ? "gray" : "lcd";
    }

    static void saveTypography(String uiFont, String monoFont, int fontSize, String smoothing) {
        try {
            if (uiFont != null && !uiFont.isBlank()) {
                PREFS.put(UI_FONT_KEY, uiFont);
            }
            if (monoFont != null && !monoFont.isBlank()) {
                PREFS.put(MONO_FONT_KEY, monoFont);
            }
            if (fontSize >= 10 && fontSize <= 24) {
                PREFS.putInt(FONT_SIZE_KEY, fontSize);
            }
            if (smoothing != null && !smoothing.isBlank()) {
                PREFS.put(SMOOTHING_KEY, smoothing);
            }
        } catch (RuntimeException ignored) {
        }
    }

    /** Kullanıcının seçtiği yazı tipi ve boyutunu tekil JavaFX CSS kuralları olarak data-URI biçiminde üretir. */
    private static String typographyStylesheetDataUri() {
        String ui = uiFont().replace("\"", "");
        String mono = monoFont().replace("\"", "");
        int size = fontSize();
        int innerTabSize = Math.max(11, size - 1);
        String smoothing = resolvedSmoothing();
        String css = ".root { -fx-font-family: \"" + ui + "\"; -fx-font-size: " + size + "px; }\n"
                + ".text { -fx-font-smoothing-type: " + smoothing + "; }\n"
                + ".inner-tabs > .tab-header-area > .headers-region > .tab .tab-label { -fx-font-size: " + innerTabSize + "px; }\n"
                + ".mono-area, .mono-area .content, .mono-label { -fx-font-family: \"" + mono + "\"; -fx-font-size: " + size + "px; }\n";
        return "data:text/css;base64,"
                + Base64.getEncoder().encodeToString(css.getBytes(StandardCharsets.UTF_8));
    }

    /** Sahnedeki stil sayfasını bu temayla ve aktif tipografi ayarlarıyla değiştirir. */
    void applyTo(Scene scene) {
        ensureFontsLoaded();
        scene.getStylesheets().clear();
        var url = Theme.class.getResource(resource);
        if (url != null) {
            scene.getStylesheets().add(url.toExternalForm());
        }
        scene.getStylesheets().add(typographyStylesheetDataUri());
    }

    /** The focused window, else the most recently opened one; {@code null} before the first window is shown. */
    private static javafx.stage.Window activeWindow() {
        javafx.stage.Window last = null;
        for (javafx.stage.Window w : javafx.stage.Window.getWindows()) {
            if (w instanceof javafx.stage.Stage && w.isShowing()) {     // not a menu or tooltip, which closes again
                if (w.isFocused()) {
                    return w;
                }
                last = w;
            }
        }
        return last;
    }

    /** Bir diyalog penceresine (Alert, TextInputDialog vb.) bu temanın stil sayfasını uygular. */
    void applyTo(Dialog<?> dialog) {
        if (dialog == null || dialog.getDialogPane() == null) {
            return;
        }
        // Without an owner a modal dialog can open behind the window it blocks. A caller may still set another one.
        if (dialog.getOwner() == null && !dialog.isShowing()) {
            javafx.stage.Window owner = activeWindow();
            if (owner != null) {
                dialog.initOwner(owner);
            }
        }
        ensureFontsLoaded();
        dialog.getDialogPane().getStylesheets().clear();
        var url = Theme.class.getResource(resource);
        if (url != null) {
            dialog.getDialogPane().getStylesheets().add(url.toExternalForm());
        }
        dialog.getDialogPane().getStylesheets().add(typographyStylesheetDataUri());
    }

    void save() {
        try {
            PREFS.put(KEY, name());
        } catch (RuntimeException ignored) {
            // kalıcılık kritik değil
        }
    }

    static Theme load() {
        ensureFontsLoaded();
        try {
            return valueOf(com.harpoon.core.LegacyNames.enumConstant(Theme.class, PREFS.get(KEY, DARK.name())));
        } catch (RuntimeException e) {
            return DARK;
        }
    }
}
