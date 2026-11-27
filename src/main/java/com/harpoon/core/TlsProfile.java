package com.harpoon.core;

import java.util.List;
import java.util.Locale;

/** Passwords deliberately never form part of this project-file record. */
public record TlsProfile(String hostPattern, String protocol, List<String> alpn,
                         String sni, String clientCertificate, boolean validateTarget) {
    public TlsProfile {
        hostPattern = withoutRootDot(hostPattern == null ? "" : hostPattern.strip().toLowerCase(Locale.ROOT));
        // Eşleşme çıplak host adıyla yapılır: port ekli bir desen hiçbir zaman uygulanmazdı.
        if (hostPattern.indexOf(':') >= 0)
            throw new IllegalArgumentException("Use the host only, no port (IPv6 literals are not supported)");
        if (!hostPattern.matches("(\\*\\.)?[a-z0-9][a-z0-9.-]*") || hostPattern.endsWith("."))
            throw new IllegalArgumentException("Use an exact host or *.domain");
        protocol = protocol == null ? "Any" : protocol;
        if (!List.of("Any", "TLSv1.2", "TLSv1.3").contains(protocol))
            throw new IllegalArgumentException("Choose Any, TLSv1.2 or TLSv1.3");
        alpn = alpn == null ? List.of("h2", "http/1.1") : List.copyOf(alpn);
        if (alpn.isEmpty() || alpn.size() > 2 || alpn.stream().distinct().count() != alpn.size()
                || !List.of("h2", "http/1.1").containsAll(alpn))
            throw new IllegalArgumentException("ALPN must contain h2 and/or http/1.1");
        sni = sni == null ? "" : sni.strip();
        if (!sni.isEmpty()) new javax.net.ssl.SNIHostName(sni);
        clientCertificate = clientCertificate == null ? "" : clientCertificate.strip();
    }
    public boolean matches(String host) {
        String h = withoutRootDot(host.toLowerCase(Locale.ROOT));
        return hostPattern.startsWith("*.") ? h.endsWith(hostPattern.substring(1))
                && h.length() > hostPattern.length() - 1 : h.equals(hostPattern);
    }
    /** "api.example.test." (fully qualified, one root dot) is the same host as "api.example.test". */
    private static String withoutRootDot(String host) {
        return host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
    }
}
