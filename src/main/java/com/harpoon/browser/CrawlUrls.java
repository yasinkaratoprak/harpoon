package com.harpoon.browser;

import com.harpoon.core.Scope;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class CrawlUrls {
    /** Scheme and authority, path, query, fragment; any of them may be missing. */
    private static final Pattern PARTS = Pattern.compile("((?:[A-Za-z][A-Za-z0-9+.-]*:)?(?://[^/?#]*)?)([^?#]*)(\\?[^#]*)?(#.*)?", Pattern.DOTALL);
    /** "host" or "host:port" of a name with an underscore, such as {@code my_app} in Docker: {@link URI} finds no host in it. */
    private static final Pattern UNDERSCORE_AUTHORITY = Pattern.compile("(?=[^:]*_)([A-Za-z0-9._-]+)(?::([0-9]{1,5}))?");
    private CrawlUrls() { }
    /**
     * Preserve SPA hash routes, queries and encoded delimiters; canonicalize host, port and dot segments. Characters a
     * browser sends as they are but {@link URI} refuses, and non-ASCII ones, are percent-encoded after the authority.
     * The authority is never repaired: a host that cannot be read exactly makes the URL invalid.
     */
    public static Optional<URI> normalize(URI base, String value) {
        if (value == null || value.length() > 8192 || value.isBlank()) return Optional.empty();
        try {
            URI u = base.resolve(encodeIllegal(value.strip())).normalize();
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            String host = host(u);
            if (!(scheme.equals("http") || scheme.equals("https")) || host == null || u.getUserInfo() != null) return Optional.empty();
            int port = explicitPort(u);
            if (port == 0 || port > 65535) return Optional.empty();
            boolean defaultPort = port == -1 || port == (scheme.equals("https") ? 443 : 80);
            String path = u.getRawPath();
            return Optional.of(URI.create(scheme + "://" + host.toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port)
                    + (path == null || path.isEmpty() ? "/" : path)
                    + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery())
                    + (u.getRawFragment() == null ? "" : "#" + u.getRawFragment())));
        } catch (RuntimeException e) { return Optional.empty(); }
    }
    /** The host of {@code u}, also when its name contains an underscore; null when there is none. */
    public static String host(URI u) {
        if (u.getHost() != null) return u.getHost();
        Matcher m = underscoreAuthority(u);
        return m.matches() ? m.group(1) : null;
    }
    public static int port(URI u) {
        int port = explicitPort(u);
        return port < 0 ? ("https".equalsIgnoreCase(u.getScheme()) ? 443 : 80) : port;
    }
    public static boolean sameOrigin(URI a, URI b) {
        return a.getScheme().equalsIgnoreCase(b.getScheme()) && host(a).equalsIgnoreCase(host(b)) && port(a) == port(b);
    }
    public static boolean allowed(URI seed, URI uri, Scope scope, boolean sameOrigin) {
        return !scope.isEmpty() && scope.contains(host(uri)) && (!sameOrigin || sameOrigin(seed, uri));
    }
    private static Matcher underscoreAuthority(URI u) {
        return UNDERSCORE_AUTHORITY.matcher(u.getRawAuthority() == null ? "" : u.getRawAuthority());
    }
    private static int explicitPort(URI u) {
        if (u.getHost() != null) return u.getPort();
        Matcher m = underscoreAuthority(u);
        return m.matches() && m.group(2) != null ? Integer.parseInt(m.group(2)) : -1;
    }
    private static String encodeIllegal(String value) {
        Matcher m = PARTS.matcher(value);
        if (!m.matches()) return value;
        // Chromium itself sends ' in a query as %27; the same spelling keeps its request recognisable.
        return m.group(1) + encode(m.group(2), "[]") + encode(m.group(3), "'")
                + (m.group(4) == null ? "" : "#" + encode(m.group(4).substring(1), "#"));
    }
    /** Percent-encodes (UTF-8) what a URI may not contain and {@code extra}; an existing {@code %XX} stays as it is. */
    private static String encode(String part, String extra) {
        if (part == null) return "";
        StringBuilder out = new StringBuilder(part.length() + 16);
        for (int i = 0; i < part.length(); ) {
            int c = part.codePointAt(i);
            boolean escape = c == '%' && i + 2 < part.length() && hex(part.charAt(i + 1)) && hex(part.charAt(i + 2));
            if (escape || c > ' ' && c < 0x7f && "\"%<>\\^`{|}".indexOf(c) < 0 && extra.indexOf(c) < 0) out.append((char) c);
            else for (byte b : Character.toString(c).getBytes(StandardCharsets.UTF_8)) out.append(String.format("%%%02X", b & 0xff));
            i += Character.charCount(c);
        }
        return out.toString();
    }
    private static boolean hex(char c) { return c < 0x80 && Character.digit(c, 16) >= 0; }
}
