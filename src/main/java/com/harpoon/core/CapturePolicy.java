package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Proxy'den geçen HTTP kayıtlarından hangilerinin History'ye yazılacağı (proje başına, anında geçerli).
 * Varsayılan bugünkü davranıştır: her şey kaydedilir. "Yalnızca kapsam içi" modunda kapsam dışı kayıtlar
 * History'ye yazılmaz; trafik tarayıcıya yine normal akar ve TLS/CONNECT el sıkışmaları etkilenmez. Bu bir
 * ENGELLEME ya da denetim mekanizması değildir, yalnızca bir kayıt kapısıdır.
 *
 * <p>Ayar proje klasöründeki tek satırlık {@code capture.txt} dosyasında ({@code mode=ALL} ya da
 * {@code mode=IN_SCOPE_ONLY}) tutulur; dosya yoksa ya da okunamıyorsa {@link Mode#ALL} geçerlidir.
 */
public final class CapturePolicy {

    /** Kayıt modu. */
    public enum Mode {
        ALL("Record all traffic"),
        IN_SCOPE_ONLY("Record in-scope traffic only");

        private final String label;

        Mode(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    private static final String KEY = "mode=";

    private final Path file;
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private volatile Mode mode = Mode.ALL;

    /** Dosyaya bağlı olmayan, bellek içi bir politika ({@link Mode#ALL} ile başlar). */
    public CapturePolicy() {
        this(null);
    }

    private CapturePolicy(Path file) {
        this.file = file;
    }

    /** Dosyadan yükler; dosya yoksa, okunamıyorsa ya da değer tanınmıyorsa {@link Mode#ALL}. */
    public static CapturePolicy loadOrCreate(Path file) {
        CapturePolicy policy = new CapturePolicy(file);
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    String l = line.strip();
                    if (l.startsWith(KEY)) {
                        policy.mode = parse(l.substring(KEY.length()).strip());
                        break;
                    }
                }
            } catch (IOException e) {
                // okunamadı, varsayılan (tümünü kaydet) kalır
            }
        }
        return policy;
    }

    public Mode mode() {
        return mode;
    }

    /** Modu değiştirir (anında etkili; yeniden başlatma gerekmez), dosyaya yazar ve kancaları çağırır. */
    public void setMode(Mode newMode) {
        Mode m = newMode == null ? Mode.ALL : newMode;
        if (m == mode) {
            return;
        }
        mode = m;
        save();
        hooks.forEach(Runnable::run);
    }

    /** Mod değişince çağrılacak kancayı ekler (kapsam değişikliği bunu tetiklemez). */
    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    /** Bu hosta ait HTTP kaydı History'ye yazılmalı mı? "Hepsi" modunda her zaman; aksi halde yalnızca kapsam içiyse. */
    public boolean shouldRecord(String host, Scope scope) {
        return mode == Mode.ALL || (scope != null && scope.contains(host));
    }

    private static Mode parse(String value) {
        try {
            return Mode.valueOf(value);
        } catch (IllegalArgumentException e) {
            return Mode.ALL;
        }
    }

    private synchronized void save() {
        if (file == null) {
            return;
        }
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            TextLines.write(file, List.of(KEY + mode.name()));
        } catch (IOException e) {
            // the in-memory state stays authoritative
            org.slf4j.LoggerFactory.getLogger(CapturePolicy.class).warn("Could not save {}", file, e);
        }
    }
}
