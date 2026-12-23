package com.harpoon;

import com.harpoon.core.CertAuthority;
import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.SslContext;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class CertAuthorityTest {

    private static final char[] LEGACY_PASSWORD = "harpoon".toCharArray();
    private static final boolean POSIX =
            FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    @Test
    void eachNewRootHasItsOwnName(@TempDir Path one, @TempDir Path two) throws Exception {
        String a = subjectOf(one);
        String b = subjectOf(two);
        assertTrue(a.matches("CN=Harpoon CA \\d{4}-\\d{2}-\\d{2} [0-9a-f]{4},O=Harpoon"), a);
        assertTrue(b.startsWith("CN=Harpoon CA "), b);
        assertTrue(!a.equals(b), "two installs can be told apart in a trust store");
    }

    private static String subjectOf(Path dir) throws Exception {
        Path pem = dir.resolve("root.pem");
        CertAuthority.loadOrCreate(dir).exportPem(pem);
        try (InputStream in = Files.newInputStream(pem)) {
            java.security.cert.X509Certificate c = (java.security.cert.X509Certificate)
                    java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
            return c.getSubjectX500Principal().getName();
        }
    }

    @Test
    void createsStoreAndPassFileOnFirstRun(@TempDir Path dir) throws Exception {
        Path home = dir.resolve("harpoon");
        CertAuthority ca = CertAuthority.loadOrCreate(home);

        assertNotNull(ca);
        assertTrue(Files.exists(home.resolve("ca.p12")), "ca.p12 üretilmeli");
        assertTrue(Files.exists(home.resolve("ca.pass")), "ca.pass kardeş dosyası üretilmeli");
    }

    @Test
    void secondLoadReusesSameRootCertificate(@TempDir Path dir) throws Exception {
        String first = pemOf(CertAuthority.loadOrCreate(dir), dir.resolve("a.pem"));
        String second = pemOf(CertAuthority.loadOrCreate(dir), dir.resolve("b.pem"));
        assertEquals(first, second, "ikinci açılışta aynı kök sertifika yüklenmeli");
    }

    @Test
    void exportPemWritesCertificateBlock(@TempDir Path dir) throws Exception {
        Path pem = dir.resolve("harpoon-ca.pem");
        CertAuthority.loadOrCreate(dir).exportPem(pem);

        String text = Files.readString(pem);
        assertTrue(text.startsWith("-----BEGIN CERTIFICATE-----"));
        assertTrue(text.trim().endsWith("-----END CERTIFICATE-----"));
    }

    @Test
    void serverContextIsGeneratedForHost(@TempDir Path dir) throws Exception {
        SslContext ctx = CertAuthority.loadOrCreate(dir).serverContext("example.com");
        assertNotNull(ctx);
        assertTrue(ctx.isServer());
    }

    @Test
    void serverContextIsCachedPerHost(@TempDir Path dir) throws Exception {
        CertAuthority ca = CertAuthority.loadOrCreate(dir);
        SslContext a = ca.serverContext("example.com");
        SslContext b = ca.serverContext("example.com");
        SslContext other = ca.serverContext("other.test");

        assertSame(a, b, "aynı host için bağlam önbellekten gelmeli");
        assertNotSame(a, other, "farklı host farklı bağlam almalı");
    }

    @Test
    void serverContextWorksWithIpAddresses(@TempDir Path dir) throws Exception {
        CertAuthority ca = CertAuthority.loadOrCreate(dir);
        SslContext ipv4 = ca.serverContext("192.168.1.1");
        SslContext ipv6 = ca.serverContext("::1");
        assertNotNull(ipv4);
        assertNotNull(ipv6);
    }

    // --- Güvenlik: dosya izinleri ve parola ---------------------------------

    @Test
    void storeAndPassFileAreOwnerOnly(@TempDir Path dir) throws Exception {
        assumeTrue(POSIX, "POSIX izinleri olmayan dosya sisteminde anlamsız");
        Path home = dir.resolve("harpoon");
        CertAuthority.loadOrCreate(home);

        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(home.resolve("ca.p12")),
                "ca.p12 yalnızca sahibi tarafından okunabilmeli");
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(home.resolve("ca.pass")),
                "ca.pass yalnızca sahibi tarafından okunabilmeli");
    }

    @Test
    void createdDirectoryIsOwnerOnly(@TempDir Path dir) throws Exception {
        assumeTrue(POSIX, "POSIX izinleri olmayan dosya sisteminde anlamsız");
        Path home = dir.resolve("harpoon");
        CertAuthority.loadOrCreate(home);

        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(home);
        assertFalse(perms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(perms.contains(PosixFilePermission.OTHERS_READ));
    }

    @Test
    void storeIsNoLongerOpenableWithLegacyPassword(@TempDir Path dir) throws Exception {
        CertAuthority.loadOrCreate(dir);
        Path store = dir.resolve("ca.p12");

        assertThrows(IOException.class, () -> {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(store)) {
                ks.load(in, LEGACY_PASSWORD);
            }
        }, "sabit \"harpoon\" parolası artık depoyu açmamalı");
    }

    @Test
    void generatedPasswordIsRandomAndOpensTheStore(@TempDir Path dir) throws Exception {
        CertAuthority.loadOrCreate(dir);
        String pw = Files.readString(dir.resolve("ca.pass"), StandardCharsets.UTF_8).strip();

        assertFalse(pw.isEmpty());
        assertFalse("harpoon".equals(pw), "parola sabit değer olmamalı");
        assertTrue(pw.length() >= 32, "parola en az 32 karakter olmalı, görülen: " + pw.length());

        // Dosyadaki parola depoyu gerçekten açmalı.
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(dir.resolve("ca.p12"))) {
            ks.load(in, pw.toCharArray());
        }
        assertNotNull(ks.getKey("harpoon-ca", pw.toCharArray()));
    }

    @Test
    void eachInstallationGetsItsOwnPassword(@TempDir Path dir) throws Exception {
        Path one = dir.resolve("one");
        Path two = dir.resolve("two");
        CertAuthority.loadOrCreate(one);
        CertAuthority.loadOrCreate(two);

        assertFalse(Files.readString(one.resolve("ca.pass")).equals(Files.readString(two.resolve("ca.pass"))),
                "her kurulum kendi rastgele parolasını almalı");
    }

    // --- Güvenlik: eski kurulumların göçü ------------------------------------

    @Test
    void legacyStoreIsMigratedTransparently(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("ca.p12");
        Path passFile = dir.resolve("ca.pass");
        String legacyPem = writeLegacyStore(dir);
        assertFalse(Files.exists(passFile), "göç öncesi ca.pass bulunmamalı");

        CertAuthority migrated = CertAuthority.loadOrCreate(dir);

        // 1) Anahtar malzemesi aynı kalmalı: yeni CA üretilmemiş olmalı.
        assertEquals(legacyPem, pemOf(migrated, dir.resolve("after.pem")),
                "göç sonrası aynı kök sertifika korunmalı");
        // 2) Yeni parola dosyası oluşmalı ve eski sabit parola artık işe yaramamalı.
        assertTrue(Files.exists(passFile), "göç ca.pass dosyasını oluşturmalı");
        String pw = Files.readString(passFile, StandardCharsets.UTF_8).strip();
        assertFalse("harpoon".equals(pw));
        assertThrows(IOException.class, () -> {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(store)) {
                ks.load(in, LEGACY_PASSWORD);
            }
        }, "göçten sonra eski parola depoyu açmamalı");
        // 3) Depo yeni parola ile açılmalı ve aynı özel anahtarı içermeli.
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            ks.load(in, pw.toCharArray());
        }
        assertNotNull((PrivateKey) ks.getKey("harpoon-ca", pw.toCharArray()));
        // 4) İzinler sıkılaşmalı.
        if (POSIX) {
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                    Files.getPosixFilePermissions(store), "göç ca.p12 izinlerini sıkılaştırmalı");
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                    Files.getPosixFilePermissions(passFile));
        }
        // 5) Göç tek seferlik: sonraki açılış da sorunsuz olmalı.
        assertEquals(legacyPem, pemOf(CertAuthority.loadOrCreate(dir), dir.resolve("again.pem")));
    }

    @Test
    void corruptStoreWithoutPassFileStillFails(@TempDir Path dir) throws Exception {
        Files.createDirectories(dir);
        Files.write(dir.resolve("ca.p12"), "bu bir pkcs12 dosyası değil".getBytes(StandardCharsets.UTF_8));

        assertThrows(IOException.class, () -> CertAuthority.loadOrCreate(dir),
                "bozuk depo eskisi gibi hata vermeli");
    }

    @Test
    void interruptedMigrationWithNewPassFileAndLegacyStoreRecoversAndCompletesMigration(@TempDir Path dir) throws Exception {
        String legacyPem = writeLegacyStore(dir);
        Path passFile = dir.resolve("ca.pass");
        // Yarıda kalmış göç simülasyonu: ca.pass yeni parolayla yazılmış ama ca.p12 hâlâ eski ("harpoon") parolalı
        Files.writeString(passFile, "interrupted-new-password-0123456789abcdef\n", StandardCharsets.UTF_8);

        CertAuthority recovered = CertAuthority.loadOrCreate(dir);
        assertEquals(legacyPem, pemOf(recovered, dir.resolve("recovered.pem")),
                "yarıda kalmış göçten sonra aynı CA sertifikası kurtarılmalı");

        String pw = Files.readString(passFile, StandardCharsets.UTF_8).strip();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(dir.resolve("ca.p12"))) {
            ks.load(in, pw.toCharArray());
        }
        assertNotNull(ks.getKey("harpoon-ca", pw.toCharArray()));
    }

    // --- SR-11: kök ömrü ve "Regenerate CA" ----------------------------------

    @Test
    void aNewCaIsValidForAboutTwoYearsAndSignsLeavesOnly(@TempDir Path dir) throws Exception {
        CertAuthority ca = CertAuthority.loadOrCreate(dir);
        X509Certificate root = certOf(ca, dir.resolve("root.pem"));
        long days = Duration.between(root.getNotBefore().toInstant(), root.getNotAfter().toInstant()).toDays();
        assertTrue(days >= 725 && days <= 735, "about two years, was " + days + " days");
        assertEquals(0, root.getBasicConstraints(), "path length 0: it signs leaves only");
        CertAuthority.Info info = ca.info();
        assertTrue(info.pathLengthLimited());
        assertFalse(info.regenerateRecommended(), info.problems().toString());
        assertEquals(sha256(root), info.sha256Fingerprint());
        assertEquals(root.getNotAfter().toInstant(), info.expires());
        X509Certificate leaf = leafSeenBy(ca.serverContext("example.com"), root, "example.com");
        assertNotNull(leaf, "a client that trusts the root accepts the leaf");
        assertFalse(leaf.getNotAfter().after(root.getNotAfter()));
    }

    @Test
    void aCaAboutToExpireIsFlaggedAndItsLeavesNeverOutliveIt(@TempDir Path dir) throws Exception {
        X509Certificate root = writeCustomRoot(dir, new BasicConstraints(0), Duration.ofDays(10));
        CertAuthority ca = CertAuthority.loadOrCreate(dir);
        CertAuthority.Info info = ca.info();
        assertTrue(info.regenerateRecommended());
        assertTrue(info.problems().stream().anyMatch(p -> p.contains("expires within 30 days")), info.problems().toString());
        X509Certificate leaf = leafSeenBy(ca.serverContext("example.com"), root, "example.com");
        assertNotNull(leaf);
        assertFalse(leaf.getNotAfter().after(root.getNotAfter()), "the leaf ends no later than its root");
    }

    @Test
    void anOldStyleCaWithoutAPathLengthIsReportedAsRegenerateRecommended(@TempDir Path dir) throws Exception {
        writeCustomRoot(dir, new BasicConstraints(true), Duration.ofDays(3650));   // what older Harpoon versions made
        CertAuthority.Info info = CertAuthority.loadOrCreate(dir).info();
        assertFalse(info.pathLengthLimited());
        assertTrue(info.regenerateRecommended());
        assertTrue(info.problems().stream().anyMatch(p -> p.contains("path-length")), info.problems().toString());
    }

    @Test
    void regenerateMakesANewRootKeepsBackupsAndNewLeavesChainToIt(@TempDir Path dir) throws Exception {
        Path home = dir.resolve("harpoon");
        CertAuthority ca = CertAuthority.loadOrCreate(home);
        X509Certificate oldRoot = certOf(ca, dir.resolve("old.pem"));
        String oldFingerprint = ca.info().sha256Fingerprint();
        byte[] oldStore = Files.readAllBytes(home.resolve("ca.p12"));
        byte[] oldPass = Files.readAllBytes(home.resolve("ca.pass"));
        SslContext before = ca.serverContext("example.com");

        CertAuthority.Info fresh = ca.regenerate();

        X509Certificate newRoot = certOf(ca, dir.resolve("new.pem"));
        assertNotEquals(oldFingerprint, fresh.sha256Fingerprint());
        assertEquals(sha256(newRoot), fresh.sha256Fingerprint());
        assertFalse(Arrays.equals(oldRoot.getPublicKey().getEncoded(), newRoot.getPublicKey().getEncoded()), "a new key");
        assertEquals(0, newRoot.getBasicConstraints());
        assertFalse(fresh.regenerateRecommended(), fresh.problems().toString());
        assertArrayEquals(oldStore, Files.readAllBytes(home.resolve("ca.p12.bak")), "the previous store is kept");
        assertArrayEquals(oldPass, Files.readAllBytes(home.resolve("ca.pass.bak")), "with its password");
        assertFalse(Arrays.equals(oldPass, Files.readAllBytes(home.resolve("ca.pass"))), "the new store has a new password");
        if (POSIX) {
            for (String f : List.of("ca.p12", "ca.pass", "ca.p12.bak", "ca.pass.bak")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(home.resolve(f))), f);
            }
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(home)));
        }

        // Cached leaves are dropped: a new connection gets a leaf from the new root.
        SslContext after = ca.serverContext("example.com");
        assertNotSame(before, after);
        assertNotNull(leafSeenBy(after, newRoot, "example.com"));
        assertNull(leafSeenBy(after, oldRoot, "example.com"), "the old root no longer vouches for new leaves");
        assertNotNull(leafSeenBy(before, oldRoot, "example.com"), "a context handed out before keeps working");

        assertEquals(fresh.sha256Fingerprint(), CertAuthority.loadOrCreate(home).info().sha256Fingerprint(),
                "the next start loads the new root");
        byte[] secondStore = Files.readAllBytes(home.resolve("ca.p12"));
        ca.regenerate();
        assertArrayEquals(secondStore, Files.readAllBytes(home.resolve("ca.p12.bak")), "the next regeneration replaces the backup");
    }

    @Test
    void aRegenerationCutOffBetweenTheTwoFilesKeepsTheOldCa(@TempDir Path dir) throws Exception {
        String fingerprint = CertAuthority.loadOrCreate(dir).info().sha256Fingerprint();
        String oldPass = Files.readString(dir.resolve("ca.pass"), StandardCharsets.UTF_8).strip();
        // What an interruption leaves behind: backups written, the new ca.pass written, ca.p12 still the old one.
        Files.copy(dir.resolve("ca.p12"), dir.resolve("ca.p12.bak"));
        Files.copy(dir.resolve("ca.pass"), dir.resolve("ca.pass.bak"));
        Files.writeString(dir.resolve("ca.pass"), "the-new-password-whose-store-was-never-written", StandardCharsets.UTF_8);

        CertAuthority recovered = CertAuthority.loadOrCreate(dir);
        assertEquals(fingerprint, recovered.info().sha256Fingerprint(), "the old CA is still the one in use");
        assertEquals(oldPass, Files.readString(dir.resolve("ca.pass"), StandardCharsets.UTF_8).strip(), "its password is back");
    }

    private static X509Certificate certOf(CertAuthority ca, Path tmp) throws Exception {
        ca.exportPem(tmp);
        try (InputStream in = Files.newInputStream(tmp)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private static String sha256(X509Certificate cert) throws Exception {
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
    }

    /** Leaves a {@code ca.p12} / {@code ca.pass} pair as Harpoon reads it, for a root made here (old-style or short-lived). */
    private static X509Certificate writeCustomRoot(Path dir, BasicConstraints constraints, Duration validity) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Principal name = new X500Principal("CN=Harpoon CA, O=Harpoon");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now),
                new Date(now - 86_400_000L), new Date(now + validity.toMillis()), name, kp.getPublic());
        b.addExtension(Extension.basicConstraints, true, constraints);
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, new JcaX509ExtensionUtils().createSubjectKeyIdentifier(kp.getPublic()));
        X509Certificate cert = new JcaX509CertificateConverter()
                .getCertificate(b.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate())));
        char[] pw = "custom-root-password-0123456789".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("harpoon-ca", kp.getPrivate(), pw, new Certificate[]{cert});
        Files.createDirectories(dir);
        try (OutputStream out = Files.newOutputStream(dir.resolve("ca.p12"))) {
            ks.store(out, pw);
        }
        Files.writeString(dir.resolve("ca.pass"), new String(pw), StandardCharsets.UTF_8);
        return cert;
    }

    /**
     * An in-memory TLS handshake against {@code server}: the leaf a client that trusts only {@code trusted} accepts
     * for {@code host}, or {@code null} when that client rejects the certificate.
     */
    private static X509Certificate leafSeenBy(SslContext server, X509Certificate trusted, String host) throws Exception {
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("root", trusted);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, tmf.getTrustManagers(), null);
        SSLEngine client = tls.createSSLEngine(host, 443);
        client.setUseClientMode(true);
        SSLParameters params = client.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS");
        client.setSSLParameters(params);
        SSLEngine srv = server.newEngine(ByteBufAllocator.DEFAULT);
        ByteBuffer toServer = ByteBuffer.allocate(64 * 1024);
        ByteBuffer toClient = ByteBuffer.allocate(64 * 1024);
        ByteBuffer sink = ByteBuffer.allocate(64 * 1024);
        try {
            client.beginHandshake();
            srv.beginHandshake();
            for (int i = 0; i < 200 && !(idle(client) && idle(srv)); i++) {
                step(client, toClient, toServer, sink);
                step(srv, toServer, toClient, sink);
            }
            assertTrue(idle(client) && idle(srv), "the handshake finished");
            return (X509Certificate) client.getSession().getPeerCertificates()[0];
        } catch (SSLException e) {
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (t instanceof java.security.cert.CertificateException) {
                    return null;   // the client did not trust the certificate
                }
            }
            throw e;
        }
    }

    private static boolean idle(SSLEngine e) {
        return e.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING;
    }

    /** Moves one engine forward: runs its tasks, writes what it wants to send, reads what the peer sent. */
    private static void step(SSLEngine e, ByteBuffer in, ByteBuffer out, ByteBuffer sink) throws Exception {
        for (int guard = 0; guard < 50; guard++) {
            switch (e.getHandshakeStatus()) {
                case NEED_TASK -> {
                    for (Runnable t = e.getDelegatedTask(); t != null; t = e.getDelegatedTask()) {
                        t.run();
                    }
                }
                case NEED_WRAP -> e.wrap(ByteBuffer.allocate(0), out);
                case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> {
                    in.flip();
                    SSLEngineResult r = e.unwrap(in, sink);
                    in.compact();
                    sink.clear();
                    if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW || r.bytesConsumed() == 0) {
                        return;   // wait for the peer
                    }
                }
                default -> {
                    return;
                }
            }
        }
    }

    @Test
    void entryRecordDefensivelyClonesRequestAndResponseArrays() {
        byte[] req = new byte[] {1, 2, 3};
        byte[] resp = new byte[] {4, 5, 6};
        com.harpoon.core.Entry entry = new com.harpoon.core.Entry(1L, 0L, false, "example.com", 80, "GET", "/", 200, req, resp, 10L);
        req[0] = 99;
        resp[0] = 88;
        assertEquals(1, entry.request()[0]);
        assertEquals(4, entry.response()[0]);

        entry.request()[0] = 77;
        entry.response()[0] = 66;
        assertEquals(1, entry.request()[0]);
        assertEquals(4, entry.response()[0]);
    }

    /**
     * Eski sürümün ürettiği duruma birebir benzer bir {@code ca.p12} bırakır: sabit "harpoon"
     * parolası, kardeş {@code ca.pass} dosyası yok, izinler gevşek. Kök sertifikanın PEM'ini döner.
     */
    private static String writeLegacyStore(Path dir) throws Exception {
        Path store = dir.resolve("ca.p12");
        Path passFile = dir.resolve("ca.pass");

        // Önce güncel kodla gerçek bir CA ürettirip anahtar malzemesini ödünç al.
        Path pem = dir.resolve("legacy.pem");
        CertAuthority.loadOrCreate(dir).exportPem(pem);
        String legacyPem = Files.readString(pem);

        String pw = Files.readString(passFile, StandardCharsets.UTF_8).strip();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            ks.load(in, pw.toCharArray());
        }
        PrivateKey key = (PrivateKey) ks.getKey("harpoon-ca", pw.toCharArray());
        Certificate[] chain = ks.getCertificateChain("harpoon-ca");

        // Eski kodun yaptığı gibi: sabit parola ile yaz, izinlere dokunma, ca.pass'i sil.
        KeyStore legacy = KeyStore.getInstance("PKCS12");
        legacy.load(null, null);
        legacy.setKeyEntry("harpoon-ca", key, LEGACY_PASSWORD, chain);
        Files.deleteIfExists(store);
        try (OutputStream out = Files.newOutputStream(store)) {
            legacy.store(out, LEGACY_PASSWORD);
        }
        Files.deleteIfExists(passFile);
        Files.deleteIfExists(pem);
        if (POSIX) {
            Files.setPosixFilePermissions(store, Set.of(PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE, PosixFilePermission.GROUP_READ,
                    PosixFilePermission.OTHERS_READ));
        }
        return legacyPem;
    }

    private static String pemOf(CertAuthority ca, Path tmp) throws Exception {
        ca.exportPem(tmp);
        return Files.readString(tmp);
    }

    @Test
    void anIpv6HostWithAZoneGetsACertificateForTheAddress(@TempDir Path dir) throws Exception {
        CertAuthority ca = CertAuthority.loadOrCreate(dir);
        for (String host : List.of("fe80::1%eth0", "[fe80::1]")) {
            assertNotNull(ca.serverContext(host), host);
        }
    }
}
