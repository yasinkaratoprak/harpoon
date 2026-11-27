package com.harpoon.core;

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.*;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.*;

/** Contexts are prepared off the event loop, then published atomically to both HTTP and WS. */
public final class TlsContexts {
    /** Where {@link #configure} reads each profile's PKCS#12 password ({@link TlsProfileStore}, or a candidate). */
    public interface Passwords { String password(String hostPattern) throws Exception; }
    /** {@code unavailable} (contexts null): the profile could not be prepared; every connection it selects is refused. */
    private record Prepared(TlsProfile profile, SslContext http, SslContext websocket, String unavailable) { }
    /** Unique across instances: a pooled connection keyed by an older revision is never reused for a new one. */
    private static final AtomicLong REVISIONS = new AtomicLong();
    private volatile List<Prepared> profiles = List.of();
    private final SslContext defaults;
    private final Map<String, String> chains = Collections.synchronizedMap(new LinkedHashMap<>());
    private volatile long revision = REVISIONS.incrementAndGet();
    public TlsContexts() throws Exception { defaults = build(null, null, false); }
    public long revision() { return revision; }
    /** Strict (the TLS profiles tab): any profile that cannot be prepared rejects the whole list and nothing changes. */
    public synchronized void configure(List<TlsProfile> items, Passwords store) throws Exception {
        if (items.size() > 256) throw new IllegalArgumentException("At most 256 TLS profiles");
        if (items.stream().map(TlsProfile::hostPattern).distinct().count() != items.size())
            throw new IllegalArgumentException("Duplicate TLS host pattern");
        List<Prepared> next = new ArrayList<>();
        for (TlsProfile profile : items) {
            try {
                next.add(prepare(profile, store));
            } catch (Exception ex) {
                throw new IllegalArgumentException("TLS profile " + profile.hostPattern()
                        + ": unable to load client certificate or TLS settings (" + ex.getClass().getSimpleName() + ")");
            }
        }
        publish(next);
    }
    /**
     * Startup: a profile that cannot be prepared (moved keystore, wrong or missing password ...) does not stop the
     * project from opening. It stays listed but unavailable, and every connection to a host it selects is refused
     * naming it: never the default context, no client certificate, nor a less specific profile instead.
     *
     * @return one line per unavailable profile (host pattern and reason, never a secret)
     */
    public synchronized List<String> configureLeniently(List<TlsProfile> items, Passwords store) {
        Map<String, Long> uses = new HashMap<>();
        items.forEach(p -> uses.merge(p.hostPattern(), 1L, Long::sum));
        List<Prepared> next = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        for (TlsProfile profile : items) {
            String reason = next.size() >= 256 ? "more than 256 TLS profiles"
                    : uses.get(profile.hostPattern()) > 1 ? "duplicate host pattern" : null;
            if (reason == null) {
                try {
                    next.add(prepare(profile, store));
                    continue;
                } catch (Exception ex) {
                    reason = ex.getClass().getSimpleName() + ", re-enter its password / fix the certificate path";
                }
            }
            String message = "TLS profile " + profile.hostPattern() + " is unavailable: " + reason;
            next.add(new Prepared(profile, null, null, message));
            problems.add(message);
        }
        publish(next);
        return problems;
    }
    private static Prepared prepare(TlsProfile profile, Passwords store) throws Exception {
        KeyManagerFactory keys = keys(profile, store == null ? "" : store.password(profile.hostPattern()));
        return new Prepared(profile, build(profile, keys, false), build(profile, keys, true), null);
    }
    private void publish(List<Prepared> next) {
        next.sort(Comparator.<Prepared, Boolean>comparing(p -> p.profile.hostPattern().startsWith("*."))
                .thenComparing(Comparator.comparingInt((Prepared p) -> p.profile.hostPattern().length()).reversed()));
        profiles = List.copyOf(next); revision = REVISIONS.incrementAndGet(); chains.clear();
    }
    /** Every profile, the unavailable ones included (they can be edited or removed). */
    public List<TlsProfile> profiles() { return profiles.stream().map(Prepared::profile).toList(); }
    /** Why the profile with this host pattern is unavailable, or {@code null}. */
    public String unavailable(String hostPattern) {
        return profiles.stream().filter(p -> p.profile.hostPattern().equals(hostPattern)).map(Prepared::unavailable)
                .filter(Objects::nonNull).findFirst().orElse(null);
    }
    private Prepared select(String host) { return profiles.stream().filter(p -> p.profile.matches(host)).findFirst().orElse(null); }
    public String profileName(String host) { Prepared p = select(host); return p == null ? "default (validation off)" : p.profile.hostPattern(); }
    public boolean requiresHttp2(String host) { Prepared p = select(host); return p != null && p.profile.alpn().equals(List.of("h2")); }
    /**
     * Why no TLS connection to {@code host} may be opened (offering only {@code alpn}; {@code null}: the profile's own
     * list), naming the profile; {@code null} when it may. Callers check this before connecting so the reason reaches
     * the user instead of a closed channel.
     */
    public String refusal(String host, String alpn) { return refusal(select(host), alpn); }
    private static String refusal(Prepared p, String alpn) {
        if (p == null) return null;
        if (p.unavailable != null) return p.unavailable;
        if (alpn != null && !p.profile.alpn().contains(alpn))
            return "TLS profile " + p.profile.hostPattern() + ": its ALPN list (" + String.join(",", p.profile.alpn())
                    + ") does not offer " + alpn;
        return null;
    }
    /** An SSL or certificate failure (or one already explained): only these are reported as TLS profile errors. */
    public static boolean isTlsFailure(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause() == c ? null : c.getCause())
            if (c instanceof SSLException || c instanceof java.security.cert.CertificateException || c instanceof IOExceptionForTls) return true;
        return false;
    }
    /** {@link #failure} for a genuine TLS failure; anything else (refused, timeout, bad request ...) unchanged. */
    public Throwable explain(String host, Throwable cause) {
        return cause instanceof IOExceptionForTls || !isTlsFailure(cause) ? cause : failure(host, cause);
    }
    public IOExceptionForTls failure(String host, Throwable cause) {
        String reason = null;
        Throwable tls = null;
        for (Throwable current = cause; current != null; current = current.getCause() == current ? null : current.getCause()) {
            if (tls == null && (current instanceof SSLException || current instanceof java.security.cert.CertificateException)) tls = current;
            String message = current.getMessage() == null ? "" : current.getMessage().toLowerCase(Locale.ROOT);
            if (current instanceof java.security.cert.CertificateException || message.contains("pkix")) { reason = "target certificate validation rejected"; break; }
            if (message.contains("certificate_required") || message.contains("bad_certificate") || message.contains("empty client certificate")) { reason = "client certificate required or rejected"; break; }
            if (message.contains("protocol_version") || message.contains("no appropriate protocol")) { reason = "TLS protocol version rejected"; break; }
            if (message.contains("no_application_protocol")) { reason = "ALPN protocol rejected"; break; }
            if (message.contains("unrecognized_name")) { reason = "SNI name rejected"; break; }
        }
        // Sınıflandırılamayan nedende özgün TLS iletisi de verilir (JDK/Netty TLS iletileri parola ya da anahtar içermez).
        if (tls == null) tls = cause;
        if (reason == null) reason = tls == null ? "connection closed" : tls.getClass().getSimpleName()
                + (tls.getMessage() == null ? "" : " (" + printable(tls.getMessage(), 200) + ")");
        return new IOExceptionForTls("TLS profile " + profileName(host) + ": " + reason
                + ". Check protocol, ALPN, SNI, trust and client certificate.", cause);
    }
    public static final class IOExceptionForTls extends java.io.IOException {
        private static final long serialVersionUID = 1L;
        IOExceptionForTls(String message) { super(message); }
        IOExceptionForTls(String message, Throwable cause) { super(message, cause); }
    }
    public SslHandler handler(ByteBufAllocator alloc, String host, int port, boolean websocket) {
        Prepared selected = select(host);
        String refused = refusal(selected, websocket ? "http/1.1" : null);
        if (refused != null) throw new IllegalArgumentException(refused);
        TlsProfile profile = selected == null ? null : selected.profile;
        SslContext context = selected == null ? defaults : websocket ? selected.websocket : selected.http;
        return newHandler(context, profile, alloc, host, port, websocket ? "http/1.1" : null);
    }
    /**
     * For Requester's dedicated senders: the matching profile's trust, protocol, SNI and client certificate as for
     * normal sends, but {@code alpn} is the only protocol offered.
     *
     * @throws IllegalArgumentException naming the profile when it is unavailable or its ALPN list leaves {@code alpn} out
     */
    public SslHandler handlerOffering(ByteBufAllocator alloc, String host, int port, String alpn) {
        Prepared selected = select(host);
        String refused = refusal(selected, alpn);
        if (refused != null) throw new IllegalArgumentException(refused);
        return newHandler(selected == null ? defaults : selected.http, selected == null ? null : selected.profile, alloc, host, port, alpn);
    }
    private SslHandler newHandler(SslContext context, TlsProfile profile, ByteBufAllocator alloc, String host, int port, String onlyAlpn) {
        SslHandler handler = context.newHandler(alloc, host, port);
        SSLParameters params = handler.engine().getSSLParameters();
        if (profile != null && profile.validateTarget()) params.setEndpointIdentificationAlgorithm("HTTPS");
        if (profile != null && !profile.sni().isEmpty()) params.setServerNames(List.of(new SNIHostName(profile.sni())));
        if (onlyAlpn != null) params.setApplicationProtocols(new String[]{onlyAlpn});
        handler.engine().setSSLParameters(params);
        handler.handshakeFuture().addListener(f -> {
            if (f.isSuccess()) {
                try {
                    String value = describe(handler.engine().getSession().getPeerCertificates());
                    synchronized (chains) {
                        if (chains.size() >= 256) chains.remove(chains.keySet().iterator().next());
                        chains.put(host.toLowerCase(Locale.ROOT) + ":" + port, value);
                    }
                } catch (Exception ignored) { }
            }
        });
        return handler;
    }
    /** Cached observed chain only: viewing certificates never makes a network request. */
    public String certificate(String host, int port) {
        return chains.getOrDefault(host.toLowerCase(Locale.ROOT) + ":" + port,
                "No certificate observed for this target in this run. Send an HTTPS request first.");
    }
    private static String describe(java.security.cert.Certificate[] certificates) throws Exception {
        StringBuilder out = new StringBuilder(); int index = 0;
        for (var certificate : certificates) {
            X509Certificate c = (X509Certificate) certificate;
            // Sertifikadaki metin hedefin elindedir: satır sonu ya da yön karakteri sahte bir satır çizemesin.
            out.append("Chain certificate ").append(++index).append("\nSubject: ").append(printable(String.valueOf(c.getSubjectX500Principal()), Integer.MAX_VALUE))
                .append("\nIssuer: ").append(printable(String.valueOf(c.getIssuerX500Principal()), Integer.MAX_VALUE))
                .append("\nSANs: ").append(printable(String.valueOf(c.getSubjectAlternativeNames()), Integer.MAX_VALUE))
                .append("\nValid from: ").append(c.getNotBefore()).append("\nValid until: ").append(c.getNotAfter())
                .append("\nSHA-256: ").append(HexFormat.ofDelimiter(":").formatHex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded())))
                .append("\n\n");
        }
        return out.toString();
    }
    /** Control (Cc) and format (Cf, bidi included) characters as visible {@code \}{@code uXXXX} text, cut at {@code max}. */
    static String printable(String s, int max) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            if (out.length() >= max) return out.append('…').toString();
            char ch = s.charAt(i);
            int type = Character.getType(ch);
            if (type == Character.CONTROL || type == Character.FORMAT) out.append(String.format("\\u%04X", (int) ch));
            else out.append(ch);
        }
        return out.toString();
    }
    private static KeyManagerFactory keys(TlsProfile profile, String password) throws Exception {
        if (profile.clientCertificate().isEmpty()) return null;
        char[] pass = password == null ? new char[0] : password.toCharArray();
        try {
            KeyStore keys = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Path.of(profile.clientCertificate()))) { keys.load(in, pass); }
            KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            km.init(keys, pass);
            return km;
        } finally { Arrays.fill(pass, '\0'); }
    }
    private static SslContext build(TlsProfile profile, KeyManagerFactory keys, boolean websocket) throws Exception {
        SslContextBuilder b = SslContextBuilder.forClient().sslProvider(SslProvider.JDK);
        if (profile == null || !profile.validateTarget()) b.trustManager(InsecureTrustManagerFactory.INSTANCE);
        // "Any" ve profilsiz bağlantı: sürüm listesi verilmez, JDK/Netty varsayılanı (jdk.tls.client.protocols dahil) geçerli kalır.
        if (profile != null && !profile.protocol().equals("Any")) b.protocols(profile.protocol());
        List<String> alpn = websocket ? List.of("http/1.1") : profile == null ? List.of("h2", "http/1.1") : profile.alpn();
        b.applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, alpn));
        if (keys != null) b.keyManager(keys);
        return b.build();
    }
}
