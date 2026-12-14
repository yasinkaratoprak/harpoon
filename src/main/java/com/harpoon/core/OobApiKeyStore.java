package com.harpoon.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Uzak (VPS'teki) OOB koleksiyoncusunun API anahtarını, {@link UpstreamProxySecretStore} ile
 * birebir aynı yaklaşımla saklar: uygulamanın global veri klasöründe, sahibine özel izinli düz
 * bir dosyada ({@code java.util.prefs.Preferences} içinde DEĞİL — bu proje o hatayı upstream
 * proxy parolasında zaten yaşadı, bkz. git geçmişi "Store upstream proxy password in a
 * permission-protected file, not Preferences").
 */
public final class OobApiKeyStore {

    private static final System.Logger LOG = System.getLogger(OobApiKeyStore.class.getName());

    private static final String FILE_NAME = "oob-api-key.pass";

    private OobApiKeyStore() {
    }

    /** Anahtar dosyasının yolu. */
    public static Path file(Path globalDir) {
        return globalDir.resolve(FILE_NAME);
    }

    /** Kaydedilmiş anahtarı okur; dosya yoksa ya da okunamıyorsa boş string döner (anahtar yok anlamına gelir). */
    public static synchronized String load(Path globalDir) {
        Path f = file(globalDir);
        try {
            if (!Files.isRegularFile(f)) {
                return "";
            }
            restrictToOwner(f);
            return Files.readString(f, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }

    /**
     * Anahtarı dosyaya yazar ve desteklenen (POSIX) dosya sistemlerinde yalnızca sahibine
     * okuma/yazma izni verir. Anahtar boşsa dosyayı siler; izinli boş bir dosya bırakmaz.
     */
    public static synchronized void save(Path globalDir, String apiKey) {
        Path f = file(globalDir);
        try {
            if (apiKey == null || apiKey.isEmpty()) {
                Files.deleteIfExists(f);
                return;
            }
            CertAuthority.writePrivate(f, apiKey.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException ex) {
            // Keeping the key on disk is not critical; a disk error must not stop the app.
            LOG.log(System.Logger.Level.WARNING, "Could not save the OOB API key", ex);
        }
    }

    /** Dosyayı yalnızca sahibine okuma/yazma (600) ile sınırlar; POSIX desteklenmiyorsa (Windows) sessizce atlar. */
    private static void restrictToOwner(Path f) {
        PosixFileAttributeView view = Files.getFileAttributeView(f, PosixFileAttributeView.class);
        if (view == null) {
            return;
        }
        try {
            view.setPermissions(PosixFilePermissions.fromString("rw-------"));
        } catch (IOException ignored) {
            // İzin ayarlanamadı; dosya yine de yazılmış durumda, sessizce devam et.
        }
    }
}
