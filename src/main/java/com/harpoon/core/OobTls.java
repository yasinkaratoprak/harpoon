package com.harpoon.core;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * TLS for the remote OOB collector's API (SR-02).
 *
 * <p>The collector ({@code OobServerMain}) serves {@code /api/*} over HTTPS with a self-signed
 * certificate that it creates on first start and keeps in a private directory on the VPS. It
 * prints the certificate's SHA-256 fingerprint; the desktop client pins that fingerprint with
 * {@link #pinnedClientContext(String)}, so no public CA or domain certificate is needed and a
 * machine in the middle cannot read the API key or the collected interactions.
 */
public final class OobTls {

    /** File names inside the TLS directory. */
    static final String KEYSTORE_FILE = "oob-api-tls.p12";
    static final String PASSWORD_FILE = "oob-api-tls.pass";
    private static final String ALIAS = "oob-api";
    /** One shared generator; SecureRandom is thread-safe and seeding a new one per call adds nothing. */
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration VALIDITY = Duration.ofDays(825);

    private OobTls() {
    }

    /** A loaded server identity: the certificate and the context that serves it. */
    public record ServerIdentity(X509Certificate certificate, SSLContext context) {
        /** SHA-256 fingerprint of the certificate, upper-case hex pairs joined by ':'. */
        public String fingerprint() {
            return OobTls.fingerprint(certificate);
        }
    }

    /**
     * Loads the collector's key and certificate from {@code dir}, or creates them if they are
     * missing or expire within 30 days. The key store and its password file are written with
     * owner-only permissions.
     *
     * @param subjectAltNames host names and IP addresses to put in the certificate (for example
     *                        the VPS's public IP and the base domain); the client pins the
     *                        fingerprint, so these only help tools that check host names
     */
    public static ServerIdentity loadOrCreateServerIdentity(Path dir, List<String> subjectAltNames)
            throws IOException, GeneralSecurityException {
        Path ks = dir.resolve(KEYSTORE_FILE);
        Path pw = dir.resolve(PASSWORD_FILE);
        if (Files.isRegularFile(ks) && Files.isRegularFile(pw)) {
            char[] password = Files.readString(pw, StandardCharsets.UTF_8).trim().toCharArray();
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(ks)) {
                store.load(in, password);
            }
            X509Certificate cert = (X509Certificate) store.getCertificate(ALIAS);
            if (cert != null && cert.getNotAfter().toInstant().isAfter(Instant.now().plus(Duration.ofDays(30)))) {
                return new ServerIdentity(cert, serverContext(store, password));
            }
        }
        return createServerIdentity(ks, pw, subjectAltNames);
    }

    private static ServerIdentity createServerIdentity(Path ks, Path pw, List<String> sans)
            throws IOException, GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
        KeyPair kp = gen.generateKeyPair();
        X509Certificate cert = selfSigned(kp, sans);

        byte[] raw = new byte[24];
        RANDOM.nextBytes(raw);
        char[] password = HexFormat.of().formatHex(raw).toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry(ALIAS, kp.getPrivate(), password, new X509Certificate[] {cert});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        store.store(out, password);
        PrivateFiles.writePrivate(pw, new String(password).getBytes(StandardCharsets.UTF_8));
        PrivateFiles.writePrivate(ks, out.toByteArray());
        return new ServerIdentity(cert, serverContext(store, password));
    }

    private static X509Certificate selfSigned(KeyPair kp, List<String> sans) throws GeneralSecurityException {
        X500Name name = new X500Name("CN=Harpoon OOB collector API");
        Instant now = Instant.now();
        BigInteger serial = new BigInteger(64, RANDOM).abs().add(BigInteger.ONE);
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, serial,
                Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(VALIDITY)), name, kp.getPublic());
        try {
            b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
            List<GeneralName> names = new ArrayList<>();
            for (String s : sans) {
                if (s == null || s.isBlank()) {
                    continue;
                }
                String v = s.trim();
                boolean ip = OobServer.isValidIPv4(v) || v.indexOf(':') >= 0;
                names.add(new GeneralName(ip ? GeneralName.iPAddress : GeneralName.dNSName, v));
            }
            if (!names.isEmpty()) {
                b.addExtension(Extension.subjectAlternativeName, false,
                        new GeneralNames(names.toArray(GeneralName[]::new)));
            }
            PrivateKey key = kp.getPrivate();
            var signer = new JcaContentSignerBuilder("SHA256withECDSA").build(key);
            return new JcaX509CertificateConverter().getCertificate(b.build(signer));
        } catch (IOException | org.bouncycastle.operator.OperatorCreationException e) {
            throw new GeneralSecurityException("Could not create the collector certificate: " + e.getMessage(), e);
        }
    }

    private static SSLContext serverContext(KeyStore store, char[] password) throws GeneralSecurityException {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, password);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, RANDOM);
        return ctx;
    }

    /** SHA-256 fingerprint of a certificate's DER encoding, as {@code AB:CD:...}. */
    public static String fingerprint(X509Certificate cert) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder(d.length * 3);
            for (int i = 0; i < d.length; i++) {
                if (i > 0) {
                    sb.append(':');
                }
                sb.append(String.format(Locale.ROOT, "%02X", d[i]));
            }
            return sb.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Normalises a fingerprint typed by a person: accepts upper or lower case, with or without
     * ':' or spaces, and an optional {@code SHA256:} / {@code sha256/} prefix.
     *
     * @return 64 lower-case hex characters
     * @throws IllegalArgumentException if it is not a SHA-256 fingerprint
     */
    public static String normalizeFingerprint(String fp) {
        if (fp == null) {
            throw new IllegalArgumentException("fingerprint is required");
        }
        String s = fp.trim().toLowerCase(Locale.ROOT).replaceFirst("^sha-?256[:/]\\s*", "");
        s = s.replace(":", "").replace(" ", "");
        if (s.length() != 64 || !s.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            throw new IllegalArgumentException("Not a SHA-256 fingerprint (expected 64 hex digits): " + fp);
        }
        return s;
    }

    /**
     * Client-side TLS context that trusts exactly one server certificate, identified by its
     * SHA-256 fingerprint. Host names are not checked: the pin already names the one certificate
     * that is accepted, so the collector can be reached by IP address or by any DNS name.
     */
    public static SSLContext pinnedClientContext(String fingerprint) {
        String want = normalizeFingerprint(fingerprint);
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[] {new PinningTrustManager(want)}, RANDOM);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Accepts a server chain only when its leaf certificate has the pinned fingerprint. */
    private static final class PinningTrustManager extends X509ExtendedTrustManager {
        private final String want;

        PinningTrustManager(String want) {
            this.want = want;
        }

        private void check(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0) {
                throw new CertificateException("The collector sent no certificate");
            }
            String got = fingerprint(chain[0]).replace(":", "").toLowerCase(Locale.ROOT);
            if (!MessageDigest.isEqual(got.getBytes(StandardCharsets.US_ASCII), want.getBytes(StandardCharsets.US_ASCII))) {
                throw new CertificateException("The collector's certificate fingerprint " + fingerprint(chain[0])
                        + " does not match the pinned fingerprint");
            }
            chain[0].checkValidity();
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("Client certificates are not used");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("Client certificates are not used");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("Client certificates are not used");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
