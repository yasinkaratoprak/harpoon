package com.harpoon.core;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.util.NetUtil;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.IDN;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Kök CA'yı diskte saklar ve HTTPS dinleme için her host adına anında yaprak sertifika üretir.
 * Kullanıcı yalnızca {@link #exportPem(Path)} ile verilen kök sertifikayı tarayıcısına güvendirir.
 *
 * <p>Anahtar deposu ({@code ca.p12}) kurulum başına bir kez üretilen rastgele bir parola ile
 * korunur; parola aynı klasördeki {@code ca.pass} dosyasında tutulur. Asıl güvenlik sınırı
 * parolanın gizliliği değil, her iki dosyaya da uygulanan <b>sadece sahibi okur</b> (600) izinleridir
 * — SSH özel anahtarlarıyla aynı güven modeli. Rastgele parolanın tek görevi, deponun herkese
 * açık depodaki sabit bir parola ile açılmasını engellemektir.</p>
 *
 * <p>Yeni bir kök {@value #ROOT_VALIDITY_DAYS} gün geçerlidir ve yalnızca yaprak imzalar (path length 0); yapraklar
 * kökten uzun yaşamaz. {@link #regenerate} kökü sahibinin isteğiyle yeniler; önceki dosyalar {@code .bak} olarak
 * kalır. Bu CA yalnızca proxy'nin yaprak sertifikaları içindir: JVM'in güven deposuna asla eklenmez.</p>
 */
public final class CertAuthority {

    /** Eski sürümlerin sabit (ve açık kaynakta yayımlanmış) parolası; yalnızca tek seferlik göç için. */
    private static final char[] LEGACY_PASSWORD = "harpoon".toCharArray();
    private static final String ALIAS = "harpoon-ca";
    private static final String STORE_FILE = "ca.p12";
    private static final String PASS_FILE = "ca.pass";
    private static final int MAX_CACHED_CONTEXTS = 2048;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Dosya izinleri: yalnızca sahibi okur/yazar (600). */
    private static final Set<PosixFilePermission> OWNER_FILE = PosixFilePermissions.fromString("rw-------");
    /** Klasör izinleri: yalnızca sahibi okur/yazar/girer (700). */
    private static final Set<PosixFilePermission> OWNER_DIR = PosixFilePermissions.fromString("rwx------");
    /** Windows'ta POSIX izin modeli yoktur; orada kullanıcı profili klasörünün kendi ACL'lerine güvenilir. */
    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    /** Yeni bir kök bu kadar gün geçerlidir: sızmış bir {@code ca.p12} en fazla bu süre işe yarar. */
    static final int ROOT_VALIDITY_DAYS = 730;
    /** Yaprak sertifikalar en fazla bu kadar gün geçerlidir (ve hiçbir zaman kökten uzun değil). */
    private static final int LEAF_VALIDITY_DAYS = 300;
    /** Kökün bitişine bu kadar gün kala Ayarlar yeniden üretmeyi önerir. */
    public static final int EXPIRY_WARNING_DAYS = 30;
    /** "Regenerate CA" sonrası önceki dosyalar bu son ekle, bir sonraki yeniden üretime kadar saklanır. */
    static final String BACKUP_SUFFIX = ".bak";
    private static final long DAY_MS = 24L * 3600_000;

    /**
     * Kullanımdaki kök: sertifikası, anahtarı, yaprakların anahtar çifti ve o köke ait yaprak bağlamları hep
     * birlikte değişir. Bir bağlantı tek bir {@code Root} okur; yeniden üretim yeni bir {@code Root} koyar.
     */
    private record Root(X509Certificate cert, PrivateKey key, KeyPair leafKeys, Map<String, SslContext> contexts) {
        static Root of(X509Certificate cert, PrivateKey key) throws Exception {
            return new Root(cert, key, newKeyPair(), new ConcurrentHashMap<>());
        }
    }

    /** Ayarlar için kök hakkında her şey. {@code problems} boş değilse yeniden üretim önerilir. */
    public record Info(String sha256Fingerprint, java.time.Instant validFrom, java.time.Instant expires,
                       boolean pathLengthLimited, java.util.List<String> problems) {
        public Info {
            problems = java.util.List.copyOf(problems);
        }

        public boolean regenerateRecommended() {
            return !problems.isEmpty();
        }
    }

    private final Path dir;
    private volatile Root root;

    private CertAuthority(Path dir, X509Certificate caCert, PrivateKey caKey) throws Exception {
        this.dir = dir;
        this.root = Root.of(caCert, caKey);
    }

    public static synchronized CertAuthority loadOrCreate(Path dir) throws Exception {
        createPrivateDir(dir);
        return locked(dir, () -> loadOrCreateLocked(dir));
    }

    /** {@code body}'yi {@code .ca.lock} dosya kilidiyle çalıştırır (aynı klasörü kullanan başka bir Harpoon süreci için). */
    private static <T> T locked(Path dir, java.util.concurrent.Callable<T> body) throws Exception {
        Path lockPath = dir.resolve(".ca.lock");
        FileChannel lockChannel = null;
        FileLock fileLock = null;
        try {
            try {
                lockChannel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                fileLock = lockChannel.lock();
            } catch (IOException | OverlappingFileLockException | UnsupportedOperationException ignored) {
                // Dosya kilidi desteklenmeyen dosya sistemlerinde JVM-içi synchronized korumasıyla devam et.
            }
            return body.call();
        } finally {
            if (fileLock != null) {
                try {
                    fileLock.release();
                } catch (IOException ignored) {
                }
            }
            if (lockChannel != null) {
                try {
                    lockChannel.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static CertAuthority loadOrCreateLocked(Path dir) throws Exception {
        Path store = dir.resolve(STORE_FILE);
        Path passFile = dir.resolve(PASS_FILE);
        KeyStore ks = KeyStore.getInstance("PKCS12");

        if (Files.exists(store)) {
            if (Files.size(store) == 0) {
                throw new IOException("CA keystore at " + store.toAbsolutePath()
                        + " is empty/corrupted (0 bytes); restore from backup or delete ca.p12 and ca.pass to regenerate.");
            }
            if (Files.exists(passFile) && Files.size(passFile) > 0) {
                // Olağan yol: parola dosyadan okunur.
                char[] pw = Files.readString(passFile, StandardCharsets.UTF_8).strip().toCharArray();
                boolean loadedWithPassFile = false;
                try (InputStream in = Files.newInputStream(store)) {
                    ks.load(in, pw);
                    loadedWithPassFile = true;
                } catch (Exception firstErr) {
                    char[] backupPw = interruptedRegeneration(store, dir.resolve(PASS_FILE + BACKUP_SUFFIX));
                    if (backupPw != null) {
                        // "Regenerate CA" yeni ca.pass'i yazdıktan sonra, ca.p12'yi değiştirmeden kesilmiş: ca.p12
                        // hâlâ eski kök ve yedeklenen eski parolayla açılıyor. Eski parola geri konur; yeniden
                        // üretim hiç olmamış sayılır (sahibi tekrar deneyebilir).
                        writePrivate(passFile, new String(backupPw).getBytes(StandardCharsets.UTF_8));
                        pw = backupPw;
                        try (InputStream in = Files.newInputStream(store)) {
                            ks.load(in, pw);
                        }
                        loadedWithPassFile = true;
                    } else {
                        // Önceki bir göç (migration) ca.pass yazıldıktan sonra ama ca.p12 atomik olarak
                        // değiştirilmeden önce kesildiyse (ör. disk doluluğu / süreç sonlanması), ca.p12
                        // hâlâ eski LEGACY_PASSWORD ile açılabilir durumda olabilir. Öyleyse göçü tamamla;
                        // değilse asıl hatayı dosya yoluyla birlikte fırlat.
                        try (InputStream legacyIn = Files.newInputStream(store)) {
                            ks.load(legacyIn, LEGACY_PASSWORD);
                        } catch (Exception ignored) {
                            throw new IOException("Failed to load CA keystore at " + store.toAbsolutePath()
                                    + " (delete ca.p12 and ca.pass to regenerate): " + firstErr.getMessage(), firstErr);
                        }
                    }
                }
                if (loadedWithPassFile) {
                    // Eski kurulumlardan kalmış gevşek izinleri de burada sıkılaştır.
                    restrict(store, OWNER_FILE);
                    restrict(passFile, OWNER_FILE);
                    return new CertAuthority(dir, (X509Certificate) ks.getCertificate(ALIAS),
                            (PrivateKey) ks.getKey(ALIAS, pw));
                }
                // Yarım kalmış göç kurtarıldı: aşağıdaki göç bloğuna düşüp yeni parolayla tamamla.
            } else {
                // Göç: ca.pass yok (veya boş), demek ki depo eski sabit parola ile yazılmış.
                try (InputStream in = Files.newInputStream(store)) {
                    ks.load(in, LEGACY_PASSWORD);
                } catch (Exception e) {
                    throw new IOException("Failed to load CA keystore at " + store.toAbsolutePath()
                            + " (missing or empty " + passFile.getFileName()
                            + "; restore ca.pass or delete ca.p12 to regenerate): " + e.getMessage(), e);
                }
            }
            X509Certificate cert = (X509Certificate) ks.getCertificate(ALIAS);
            PrivateKey key = (PrivateKey) ks.getKey(ALIAS, LEGACY_PASSWORD);
            Certificate[] chain = ks.getCertificateChain(ALIAS);
            // Anahtar malzemesi aynı kalır; depo yalnızca yeni rastgele parola ile yeniden sarılır.
            // ÖNCE ca.pass atomik olarak yazılır, SONRA ca.p12 atomik olarak değiştirilir:
            // herhangi bir adımda disk dolarsa ya da süreç kesilirse eski ca.p12 bozulmadan kalır ve
            // bir sonraki açılışta yukarıdaki kurtarma dalı göçü tamamlar.
            char[] fresh = newPassword();
            KeyStore rewrapped = KeyStore.getInstance("PKCS12");
            rewrapped.load(null, null);
            rewrapped.setKeyEntry(ALIAS, key, fresh, chain != null ? chain : new Certificate[]{cert});
            writePrivate(passFile, new String(fresh).getBytes(StandardCharsets.UTF_8));
            writeStore(rewrapped, store, fresh);
            return new CertAuthority(dir, cert, key);
        }

        // İlk kurulum: yeni CA ve kuruluma özel rastgele parola.
        KeyPair kp = newKeyPair();
        X509Certificate cert = createRoot(kp);
        writeNewRoot(dir, kp, cert);
        return new CertAuthority(dir, cert, kp.getPrivate());
    }

    /**
     * Yeni kökü yeni bir rastgele parolayla yazar: ÖNCE {@code ca.pass}, SONRA {@code ca.p12} (ikisi de atomik ve
     * sahibine özel). Arada kesilirse eski {@code ca.p12} bozulmadan kalır; yeniden üretimde bu durumu
     * {@link #interruptedRegeneration} bir sonraki açılışta toparlar.
     */
    private static void writeNewRoot(Path dir, KeyPair kp, X509Certificate cert) throws Exception {
        char[] pw = newPassword();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(ALIAS, kp.getPrivate(), pw, new Certificate[]{cert});
        writePrivate(dir.resolve(PASS_FILE), new String(pw).getBytes(StandardCharsets.UTF_8));
        writeStore(ks, dir.resolve(STORE_FILE), pw);
    }

    /**
     * Yedeklenen parola ({@code ca.pass.bak}) {@code ca.p12}'yi açıyorsa onu döner: bu, yeni {@code ca.pass}
     * yazılmış ama {@code ca.p12} henüz değiştirilmemişken kesilmiş bir yeniden üretimdir. Aksi halde {@code null}.
     */
    private static char[] interruptedRegeneration(Path store, Path backupPass) {
        try {
            if (!Files.isRegularFile(backupPass) || Files.size(backupPass) == 0) {
                return null;
            }
            char[] pw = Files.readString(backupPass, StandardCharsets.UTF_8).strip().toCharArray();
            KeyStore probe = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(store)) {
                probe.load(in, pw);
            }
            return probe.isKeyEntry(ALIAS) ? pw : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * "Regenerate CA": yeni bir anahtar çifti ve kök sertifika üretir ve kullanmaya başlar. Önce kullanımdaki
     * {@code ca.p12} / {@code ca.pass} sahibine özel {@code .bak} kopyalara alınır (bir önceki yedeğin yerine), sonra
     * yeni kök yeni bir parolayla yazılır. Yaprak bağlamlarının önbelleği bırakılır: yeni bağlantılar yeni kökten
     * yaprak alır, açık bağlantılar ellerindeki bağlamla sürer. Anahtar üretimi ve disk yazımı sürer: FX iş
     * parçacığından çağırmayın.
     *
     * @return yeni kökün bilgisi
     */
    public Info regenerate() throws Exception {
        synchronized (CertAuthority.class) {   // loadOrCreate ile aynı süreç-içi kilit
            return locked(dir, () -> {
                Path store = dir.resolve(STORE_FILE);
                Path pass = dir.resolve(PASS_FILE);
                byte[] oldPass = Files.isRegularFile(pass) ? Files.readAllBytes(pass) : null;
                if (Files.isRegularFile(store)) {
                    writePrivate(dir.resolve(STORE_FILE + BACKUP_SUFFIX), Files.readAllBytes(store));
                }
                if (oldPass != null) {
                    writePrivate(dir.resolve(PASS_FILE + BACKUP_SUFFIX), oldPass);
                }
                KeyPair kp = newKeyPair();
                X509Certificate cert = createRoot(kp);
                try {
                    writeNewRoot(dir, kp, cert);
                } catch (Exception e) {
                    // ca.pass yazılıp ca.p12 yazılamadıysa eski çift tutarlı kalsın (olmazsa açılışta toparlanır).
                    if (oldPass != null) {
                        try {
                            writePrivate(pass, oldPass);
                        } catch (IOException restoreFailed) {
                            e.addSuppressed(restoreFailed);
                        }
                    }
                    throw e;
                }
                root = Root.of(cert, kp.getPrivate());
                return info();
            });
        }
    }

    /** Kullanımdaki kökün parmak izi, geçerlilik aralığı ve (varsa) yeniden üretmeyi önerme nedenleri. */
    public Info info() {
        X509Certificate cert = root.cert();
        java.time.Instant now = java.time.Instant.now();
        java.time.Instant from = cert.getNotBefore().toInstant();
        java.time.Instant to = cert.getNotAfter().toInstant();
        // Kısıtsız bir CA'da getBasicConstraints() Integer.MAX_VALUE döner (eski Harpoon sürümlerinin kökleri).
        int pathLen = cert.getBasicConstraints();
        boolean limited = pathLen >= 0 && pathLen < Integer.MAX_VALUE;
        java.util.List<String> problems = new java.util.ArrayList<>();
        if (!to.isAfter(now)) {
            problems.add("it has expired");
        } else if (to.isBefore(now.plus(java.time.Duration.ofDays(EXPIRY_WARNING_DAYS)))) {
            problems.add("it expires within " + EXPIRY_WARNING_DAYS + " days");
        }
        if (!limited) {
            problems.add("it has no path-length constraint (created by an older Harpoon)");
        }
        return new Info(fingerprint(cert), from, to, limited, problems);
    }

    /** SHA-256 of the DER certificate, as browsers show it: upper-case hex pairs separated by colons. */
    private static String fingerprint(X509Certificate cert) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            return java.util.HexFormat.ofDelimiter(":").withUpperCase().formatHex(d);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 32 baytlık rastgele parola (base64, dolgusuz) üretir. */
    private static char[] newPassword() {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw).toCharArray();
    }

    /** Depoyu önce belleğe serileştirip tek seferde, izinleri kısıtlanmış dosyaya yazar. */
    private static void writeStore(KeyStore ks, Path store, char[] pw) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        ks.store(buf, pw);
        writePrivate(store, buf.toByteArray());
    }

    /**
     * Dosyayı yalnızca sahibin okuyabileceği şekilde ATOMİK olarak yazar: aynı klasörde baştan
     * 600 izinli bir geçici dosya oluşturur, içeriği tamamıyla yazar ve hedef dosyanın üzerine
     * taşır. Böylece:
     * <ul>
     *   <li>Dosya bir an için bile 644 (başkalarınca okunabilir) durumda kalmaz.</li>
     *   <li>Disk dolması / yazma kesilmesi durumunda mevcut hedef dosya bozulmaz (yarım dosya kalmaz).</li>
     * </ul>
     */
    static void writePrivate(Path file, byte[] data) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            createPrivateDir(parent);
        }
        Path tmp = createTempPrivateFile(parent != null ? parent : Path.of("."), file.getFileName().toString());
        boolean moved = false;
        try {
            restrict(tmp, OWNER_FILE);
            Files.write(tmp, data);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            restrict(file, OWNER_FILE);
        } finally {
            if (!moved) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static Path createTempPrivateFile(Path dir, String prefix) throws IOException {
        if (POSIX) {
            try {
                return Files.createTempFile(dir, prefix + ".", ".tmp", PosixFilePermissions.asFileAttribute(OWNER_FILE));
            } catch (UnsupportedOperationException ignored) {
                // POSIX desteklenmeyen dosya sistemi: standart geçici dosyaya düş
            }
        }
        return Files.createTempFile(dir, prefix + ".", ".tmp");
    }

    /** Klasörü oluşturur; yeni oluşuyorsa izinleri baştan 700 olur, zaten varsa da 700'e sıkılaştırılır. */
    static void createPrivateDir(Path dir) throws IOException {
        if (Files.isDirectory(dir)) {
            restrict(dir, OWNER_DIR);
            return;
        }
        if (POSIX) {
            try {
                Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(OWNER_DIR));
                restrict(dir, OWNER_DIR);
                return;
            } catch (UnsupportedOperationException ignored) {
                // POSIX desteklenmiyormuş; aşağıdaki sade yola düş.
            }
        }
        Files.createDirectories(dir);
    }

    /** POSIX destekleyen dosya sistemlerinde izinleri uygular; Windows'ta sessizce atlanır. */
    /** Owner read/write only (600) where POSIX permissions exist; e.g. re-tightens a secret file before reading it. */
    static void restrictToOwner(Path file) {
        restrict(file, OWNER_FILE);
    }

    private static void restrict(Path path, Set<PosixFilePermission> perms) {
        if (!POSIX) {
            return;
        }
        try {
            PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
            if (view != null) {
                view.setPermissions(perms);
            }
        } catch (UnsupportedOperationException | IOException ignored) {
            // İzin sıkılaştırılamadıysa (ör. egzotik dosya sistemi) uygulamayı durdurmaya değmez.
        }
    }

    /** Tarayıcıya aktarılacak kök sertifikayı PEM olarak yazar. */
    public void exportPem(Path target) throws Exception {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(root.cert().getEncoded());
        Files.writeString(target, "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n");
    }

    /** Verilen host için TLS sunucu bağlamı (önbellekli, üst sınırlı); o anda kullanımdaki kökten. */
    public SslContext serverContext(String host) {
        Root r = root;   // tek okuma: yaprak, anahtarı ve önbellek aynı köke ait olsun
        Map<String, SslContext> contexts = r.contexts();
        if (contexts.size() >= MAX_CACHED_CONTEXTS && !contexts.containsKey(host)) {
            contexts.clear();
        }
        return contexts.computeIfAbsent(host, h -> {
            try {
                X509Certificate leaf = createLeaf(r, h);
                return SslContextBuilder.forServer(r.leafKeys().getPrivate(), leaf, r.cert())
                        .applicationProtocolConfig(new ApplicationProtocolConfig(
                                ApplicationProtocolConfig.Protocol.ALPN,
                                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                                ApplicationProtocolNames.HTTP_2, ApplicationProtocolNames.HTTP_1_1))
                        .build();
            } catch (Exception e) {
                throw new IllegalStateException("Certificate generation failed: " + h, e);
            }
        });
    }

    private static X509Certificate createLeaf(Root r, String host) throws Exception {
        X509Certificate caCert = r.cert();
        long now = System.currentTimeMillis();
        // Yaprak kökten uzun yaşamaz ve kökten önce başlamaz.
        Date to = new Date(Math.min(now + LEAF_VALIDITY_DAYS * DAY_MS, caCert.getNotAfter().getTime()));
        Date from = new Date(Math.max(now - DAY_MS, caCert.getNotBefore().getTime()));
        if (from.after(to)) {
            from = caCert.getNotBefore();   // süresi dolmuş kök: aralık yine de tutarlı kalsın
        }
        String cn = host.length() > 60 ? host.substring(0, 60) : host;
        X500Name subjectName = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, cn).build();
        X500Principal subject = new X500Principal(subjectName.getEncoded());
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                caCert, serial(), from, to, subject, r.leafKeys().getPublic());
        JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectKeyIdentifier, false, utils.createSubjectKeyIdentifier(r.leafKeys().getPublic()));
        b.addExtension(Extension.authorityKeyIdentifier, false, utils.createAuthorityKeyIdentifier(caCert));
        boolean ip = NetUtil.isValidIpV4Address(host) || NetUtil.isValidIpV6Address(host);
        String sanValue = ip ? host : toAsciiDnsName(host);
        b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(ip ? GeneralName.iPAddress : GeneralName.dNSName, sanValue)));
        return sign(b, r.key());
    }

    private static String toAsciiDnsName(String host) {
        try {
            return IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return host;
        }
    }

    private static X509Certificate createRoot(KeyPair kp) throws Exception {
        Date from = new Date(System.currentTimeMillis() - DAY_MS);
        Date to = new Date(System.currentTimeMillis() + ROOT_VALIDITY_DAYS * DAY_MS);
        X500Principal name = new X500Principal("CN=Harpoon CA, O=Harpoon");
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, serial(), from, to, name, kp.getPublic());
        JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
        // pathLen 0: this CA signs leaf certificates only; a leaked key cannot mint further CAs under it.
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, utils.createSubjectKeyIdentifier(kp.getPublic()));
        return sign(b, kp.getPrivate());
    }

    private static X509Certificate sign(X509v3CertificateBuilder b, PrivateKey key) throws Exception {
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(key);
        return new JcaX509CertificateConverter()
                .setProvider(new BouncyCastleProvider()).getCertificate(b.build(signer));
    }

    private static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static BigInteger serial() {
        return new BigInteger(120, RANDOM).add(BigInteger.ONE);
    }
}
