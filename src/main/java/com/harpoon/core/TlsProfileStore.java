package com.harpoon.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

/** Project settings and owner-only global secrets; called on a worker thread. */
public final class TlsProfileStore implements TlsContexts.Passwords {
    public static final String FILE_NAME = "tls-profiles.json";
    /** An unreadable {@value #FILE_NAME} is copied here before the first save replaces it. */
    public static final String INVALID_COPY = FILE_NAME + ".invalid";
    private final Path file, secrets;
    /** Why the profiles file could not be read at startup ({@code null}: it could); never contains a secret. */
    private volatile String problem;
    public TlsProfileStore(Path project, Path global) throws Exception {
        file = project.resolve(FILE_NAME);
        String key = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(project.toAbsolutePath().normalize().toString().getBytes(StandardCharsets.UTF_8)));
        secrets = global.resolve("tls-secrets").resolve(key);
    }
    public List<TlsProfile> load() throws Exception {
        if (!Files.exists(file)) return List.of();
        if (Files.size(file) > Json.MAX_BYTES) throw new IllegalArgumentException("TLS profiles exceed size limit");
        return List.of(Json.parse(Files.readAllBytes(file), TlsProfile[].class));
    }
    /**
     * Startup: an unreadable file means no profiles (see {@link #problem()}); the file itself is left exactly as it is
     * until a save, which first copies it to {@value #INVALID_COPY}.
     */
    public List<TlsProfile> loadLeniently() {
        try {
            return load();
        } catch (Exception ex) {
            // İleti dosya içeriğinden parça taşıyabilir: yalnızca sınıf adı.
            problem = FILE_NAME + " could not be read (" + ex.getClass().getSimpleName() + "); started without TLS profiles. "
                    + "The file is kept and copied to " + INVALID_COPY + " before the next save.";
            return List.of();
        }
    }
    public String problem() { return problem; }
    public void save(List<TlsProfile> profiles) throws Exception {
        if (problem != null && Files.exists(file)) {
            Files.copy(file, file.resolveSibling(INVALID_COPY), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        Path temp = Files.createTempFile(file.getParent(), "tls-profiles-", ".tmp");
        try {
            Files.writeString(temp, Json.writePretty(profiles));
            Files.move(temp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            problem = null;
        } finally { Files.deleteIfExists(temp); }
    }
    /**
     * Saves {@code profiles} with {@code password} as the new secret of {@code pattern} (blank keeps the stored one).
     * The contexts are prepared with the candidate password first and only then is anything written, so a save that
     * fails (wrong password, unreadable keystore ...) leaves the stored secret and profiles exactly as they were.
     */
    public TlsContexts save(List<TlsProfile> profiles, String pattern, String password) throws Exception {
        boolean replace = password != null && !password.isEmpty();
        TlsContexts contexts = new TlsContexts();
        contexts.configure(profiles, p -> replace && p.equals(pattern) ? password : password(p));
        if (replace) password(pattern, password);
        save(profiles);
        return contexts;
    }
    private Path secret(String pattern) throws Exception {
        return secrets.resolve(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(pattern.getBytes(StandardCharsets.UTF_8))) + ".pass");
    }
    @Override
    public String password(String pattern) throws Exception {
        Path f = secret(pattern);
        if (!Files.exists(f)) return "";
        CertAuthority.restrictToOwner(f);
        return Files.readString(f);
    }
    public void password(String pattern, String password) throws Exception {
        Path f = secret(pattern);
        if (password == null || password.isEmpty()) Files.deleteIfExists(f);
        else {
            // tls-secrets ve proje alt klasörü yalnızca sahibine açık (700) oluşturulur.
            CertAuthority.createPrivateDir(secrets.getParent());
            CertAuthority.createPrivateDir(secrets);
            CertAuthority.writePrivate(f, password.getBytes(StandardCharsets.UTF_8));
        }
    }
}
