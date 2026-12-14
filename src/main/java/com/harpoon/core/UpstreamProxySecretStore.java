package com.harpoon.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Upstream (zincirleme) proxy parolasını {@code java.util.prefs.Preferences} yerine,
 * uygulamanın global veri klasöründe (bkz. {@link Engine#defaultDataDir()}) sahibine özel
 * izinli düz bir dosyada saklar.
 *
 * <p>{@code Preferences} platforma göre Windows kayıt defterine veya düz bir dotfile'a yazar;
 * her iki durumda da izinler uygulamanın kontrolü dışındadır ve parola açık metin kalır.
 * Burada güvenlik sınırı şifreleme değil, {@code CertAuthority}'nin {@code ca.pass} için
 * kullandığı aynı yaklaşımla, dosya sistemi izinleridir (POSIX destekleniyorsa 600).
 */
public final class UpstreamProxySecretStore {

    private static final System.Logger LOG = System.getLogger(UpstreamProxySecretStore.class.getName());

    private static final String FILE_NAME = "upstream-proxy.pass";

    private UpstreamProxySecretStore() {
    }

    /** Parola dosyasının yolu. */
    public static Path file(Path globalDir) {
        return globalDir.resolve(FILE_NAME);
    }

    /** Kaydedilmiş parolayı okur; dosya yoksa ya da okunamıyorsa boş string döner (parola yok anlamına gelir). */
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
     * Parolayı dosyaya yazar ve desteklenen (POSIX) dosya sistemlerinde yalnızca sahibine
     * okuma/yazma izni verir. Parola boşsa (parola yok durumu) dosyayı siler; izinli boş bir
     * dosya bırakmaz.
     */
    public static synchronized void save(Path globalDir, String password) {
        Path f = file(globalDir);
        try {
            if (password == null || password.isEmpty()) {
                Files.deleteIfExists(f);
                return;
            }
            CertAuthority.writePrivate(f, password.getBytes( java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException ex) {
            // Keeping the password on disk is not critical; a disk error must not stop the app.
            LOG.log(System.Logger.Level.WARNING, "Could not save the upstream proxy password", ex);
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
