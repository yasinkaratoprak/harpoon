package com.harpoon.core;

import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaders;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Yanıtları pasif olarak (yalnızca gözlem, hiçbir aktif istek/exploit üretmeden) tarayan
 * güvenlik kontrolü motoru. Eksik güvenlik başlıklarını, güvensiz çerezleri ve bilgi
 * sızıntısı başlıklarını bulgu olarak raporlar.
 */
public final class PassiveScanner {

    private PassiveScanner() {
    }

    /** Verilen kaydın yanıtını tarar; yanıt yoksa veya ayrıştırılamıyorsa boş liste döner. */
    public static List<Issue> scan(Entry entry) {
        if (entry.response() == null) {
            return List.of();
        }
        List<Issue> issues = new ArrayList<>();
        FullHttpResponse res = null;
        try {
            res = RawHttp.parseResponse(entry.response());
            HttpHeaders h = res.headers();
            checkSecurityHeaders(entry, h, issues);
            checkCookies(entry, h, issues);
            checkInfoLeak(entry, h, issues);
        } catch (RuntimeException e) {
            return List.of();
        } finally {
            if (res != null) {
                res.release();
            }
        }
        return issues;
    }

    private static void checkSecurityHeaders(Entry entry, HttpHeaders h, List<Issue> issues) {
        String type = h.get("Content-Type");
        boolean html = type != null && type.toLowerCase(Locale.ROOT).contains("text/html");
        if (html) {
            if (!h.contains("Content-Security-Policy")) {
                issues.add(issue(entry, Severity.MEDIUM, "Missing Content-Security-Policy header",
                        "CSP is not defined on the HTML response; weak defense against content injection."));
            }
            if (!containsToken(h.get("X-Content-Type-Options"), "nosniff")) {
                issues.add(issue(entry, Severity.LOW, "Missing X-Content-Type-Options (nosniff)",
                        "The browser may guess the content type (MIME sniffing)."));
            }
            // CSP frame-ancestors supersedes X-Frame-Options in every current browser, so a page that sets it
            // is protected even without the older header.
            if (!h.contains("X-Frame-Options") && !hasFrameAncestors(h)) {
                issues.add(issue(entry, Severity.LOW, "Missing X-Frame-Options header",
                        "The page can be embedded in a frame (no X-Frame-Options and no CSP frame-ancestors); "
                                + "clickjacking risk."));
            }
        }
        if (entry.tls() && !h.contains("Strict-Transport-Security")) {
            issues.add(issue(entry, Severity.MEDIUM, "Missing Strict-Transport-Security header",
                    "HSTS is not defined on the HTTPS response; vulnerable to protocol downgrade attacks."));
        }
    }

    /** Whether an enforced (not report-only) Content-Security-Policy has a frame-ancestors directive. */
    static boolean hasFrameAncestors(HttpHeaders h) {
        for (String csp : h.getAll("Content-Security-Policy")) {
            for (String directive : csp.split("[;,]")) {
                String d = directive.trim().toLowerCase(Locale.ROOT);
                if (d.equals("frame-ancestors") || d.startsWith("frame-ancestors ")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void checkCookies(Entry entry, HttpHeaders h, List<Issue> issues) {
        for (String cookie : h.getAll("Set-Cookie")) {
            if (isDeletion(cookie)) {
                continue;   // clearing a cookie exposes nothing, whatever its flags
            }
            String name = cookieName(cookie);
            String sameSite = cookieAttribute(cookie, "samesite");
            if (sameSite == null) {
                issues.add(issue(entry, Severity.INFO, "Cookie without SameSite attribute",
                        "Cookie \"" + name + "\" has no SameSite attribute; browsers that default to Lax still "
                                + "send it on top-level cross-site navigations, older ones on every cross-site request."));
            } else if (sameSite.equalsIgnoreCase("none")) {
                boolean secure = containsFlag(cookie, "secure");
                issues.add(issue(entry, Severity.LOW, "Cookie with SameSite=None",
                        "Cookie \"" + name + "\" is sent on cross-site requests (CSRF exposure)"
                                + (secure ? "." : "; without Secure, browsers reject it entirely.")));
            }
            if (entry.tls() && !containsFlag(cookie, "secure")) {
                issues.add(issue(entry, Severity.MEDIUM, "Missing Secure flag on cookie",
                        "Cookie \"" + name + "\" is set without Secure over HTTPS; it may leak over plain HTTP."));
            }
            if (!containsFlag(cookie, "httponly")) {
                issues.add(issue(entry, Severity.LOW, "Missing HttpOnly flag on cookie",
                        "Cookie \"" + name + "\" is accessible to client-side scripts (can be stolen via XSS)."));
            }
        }
    }

    private static void checkInfoLeak(Entry entry, HttpHeaders h, List<Issue> issues) {
        String server = h.get("Server");
        if (server != null) {
            issues.add(issue(entry, Severity.INFO, "Server header leaks information",
                    "Server: " + server));
        }
        String poweredBy = h.get("X-Powered-By");
        if (poweredBy != null) {
            issues.add(issue(entry, Severity.INFO, "X-Powered-By header leaks information",
                    "X-Powered-By: " + poweredBy));
        }
    }

    private static boolean containsToken(String value, String token) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(token);
    }

    private static boolean containsFlag(String cookie, String flag) {
        for (String part : cookie.split(";")) {
            if (part.trim().equalsIgnoreCase(flag)) {
                return true;
            }
        }
        return false;
    }

    /** Value of a cookie attribute (case-insensitive name), or null if absent. */
    static String cookieAttribute(String cookie, String attribute) {
        String[] parts = cookie.split(";");
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].trim();
            int eq = part.indexOf('=');
            String key = (eq < 0 ? part : part.substring(0, eq)).trim();
            if (key.equalsIgnoreCase(attribute)) {
                return eq < 0 ? "" : part.substring(eq + 1).trim();
            }
        }
        return null;
    }

    /** A Set-Cookie that removes the cookie: Max-Age of zero or less, or an Expires date in the past. */
    static boolean isDeletion(String cookie) {
        String maxAge = cookieAttribute(cookie, "max-age");
        if (maxAge != null) {
            try {
                return Long.parseLong(maxAge) <= 0;
            } catch (NumberFormatException ignored) {
                return false;   // malformed Max-Age is ignored by browsers too
            }
        }
        String expires = cookieAttribute(cookie, "expires");
        if (expires != null) {
            try {
                return java.time.ZonedDateTime.parse(expires, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME)
                        .toInstant().isBefore(java.time.Instant.now());
            } catch (java.time.format.DateTimeParseException ignored) {
                return false;
            }
        }
        return false;
    }

    private static String cookieName(String cookie) {
        String first = cookie.split(";", 2)[0];
        int eq = first.indexOf('=');
        return (eq > 0 ? first.substring(0, eq) : first).trim();
    }

    private static Issue issue(Entry entry, Severity severity, String title, String detail) {
        return new Issue(severity, title, detail, entry.host(), entry.path());
    }
}
