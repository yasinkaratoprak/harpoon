package com.harpoon.browser;

import com.harpoon.core.Scope;
import java.net.URI;
import java.util.Locale;
import java.util.Optional;

public final class CrawlUrls {
    private CrawlUrls() { }
    /** Preserve SPA hash routes, queries and encoded delimiters; canonicalize host, port and dot segments. */
    public static Optional<URI> normalize(URI base, String value) {
        if (value == null || value.length() > 8192 || value.isBlank()) return Optional.empty();
        try {
            URI u = base.resolve(value.strip()).normalize();
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            if (!(scheme.equals("http") || scheme.equals("https")) || u.getHost() == null || u.getUserInfo() != null) return Optional.empty();
            int port = u.getPort();
            if (port == 0 || port > 65535) return Optional.empty();
            String host = u.getHost().toLowerCase(Locale.ROOT);
            boolean defaultPort = port == -1 || port == (scheme.equals("https") ? 443 : 80);
            String path = u.getRawPath();
            return Optional.of(URI.create(scheme + "://" + host + (defaultPort ? "" : ":" + port)
                    + (path == null || path.isEmpty() ? "/" : path)
                    + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery())
                    + (u.getRawFragment() == null ? "" : "#" + u.getRawFragment())));
        } catch (RuntimeException e) { return Optional.empty(); }
    }
    public static int port(URI u) { return u.getPort() < 0 ? (u.getScheme().equals("https") ? 443 : 80) : u.getPort(); }
    public static boolean sameOrigin(URI a, URI b) {
        return a.getScheme().equalsIgnoreCase(b.getScheme()) && a.getHost().equalsIgnoreCase(b.getHost()) && port(a) == port(b);
    }
    public static boolean allowed(URI seed, URI uri, Scope scope, boolean sameOrigin) {
        return !scope.isEmpty() && scope.contains(uri.getHost()) && (!sameOrigin || sameOrigin(seed, uri));
    }
}
