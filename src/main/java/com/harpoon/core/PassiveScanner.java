package com.harpoon.core;

import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaders;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Yanıtları pasif olarak (yalnızca gözlem, hiçbir aktif istek/exploit üretmeden) tarayan
 * güvenlik kontrolü motoru. Eksik güvenlik başlıklarını, güvensiz çerezleri, bilgi
 * sızıntısı başlıklarını, hata ayrıntılarını, dizin listelerini ve şifresiz gönderilen
 * kimlik bilgilerini bulgu olarak raporlar.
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
            checkRequestExposure(entry, issues);
            checkContent(entry, h, issues);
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
        if (html && showsPage(entry)) {
            if (!h.contains("Content-Security-Policy") && !META_CSP.matcher(body(entry)).find()) {
                issues.add(issue(entry, Severity.MEDIUM, "Missing Content-Security-Policy header",
                        "CSP is not defined on the HTML response; weak defense against content injection."));
            }
            if (!containsToken(h.get("X-Content-Type-Options"), "nosniff")) {
                issues.add(issue(entry, Severity.LOW, "Missing X-Content-Type-Options (nosniff)",
                        "The browser may guess the content type (MIME sniffing)."));
            }
            // CSP frame-ancestors supersedes X-Frame-Options in every current browser, so a page that sets it
            // is protected even without the older header.
            if (!hasFrameOptions(h) && !hasFrameAncestors(h)) {
                issues.add(issue(entry, Severity.LOW, "Missing X-Frame-Options header",
                        "The page can be embedded in a frame (no valid X-Frame-Options and no CSP frame-ancestors); "
                                + "clickjacking risk."));
            }
        }
        String hsts = h.get("Strict-Transport-Security");
        if (entry.tls() && !enablesHsts(hsts)) {
            issues.add(issue(entry, Severity.MEDIUM, "Missing Strict-Transport-Security header",
                    (hsts == null ? "HSTS is not defined on the HTTPS response" : "The HSTS header has no positive "
                            + "max-age, so it switches HSTS off (" + hsts + ")")
                            + "; vulnerable to protocol downgrade attacks."));
        }
    }

    /** A policy may also be delivered in the page itself (all but frame-ancestors, sandbox and reporting). */
    private static final Pattern META_CSP = Pattern.compile(
            "(?i)<meta\\s[^<>]{0,200}?http-equiv\\s*=\\s*[\"']?Content-Security-Policy[\"'\\s>]");

    /** How much of a page the content checks read. */
    private static final int MAX_BODY_CHARS = 512 * 1024;

    /** Whether the browser renders this response: a redirect or a 304 has no page of its own to protect. */
    private static boolean showsPage(Entry entry) {
        int status = RawHttp.responseStatus(entry.response());
        return status >= 200 && status != 204 && (status < 300 || status >= 400);
    }

    /** The decoded body text, cut at {@link #MAX_BODY_CHARS}. */
    private static String body(Entry entry) {
        String text = RawHttp.toView(entry.response(), true).text();
        int split = text.indexOf("\n\n");
        return split < 0 ? "" : text.substring(split + 2, Math.min(text.length(), split + 2 + MAX_BODY_CHARS));
    }

    /** DENY and SAMEORIGIN are the only values browsers act on; ALLOW-FROM and anything else is ignored. */
    private static boolean hasFrameOptions(HttpHeaders h) {
        for (String value : h.getAll("X-Frame-Options")) {
            for (String v : value.split(",")) {
                if (v.strip().equalsIgnoreCase("DENY") || v.strip().equalsIgnoreCase("SAMEORIGIN")) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Browsers need a max-age above zero; zero tells them to forget the host. */
    private static boolean enablesHsts(String value) {
        if (value == null) {
            return false;
        }
        for (String directive : value.split("[;,]")) {
            int eq = directive.indexOf('=');
            if (eq > 0 && directive.substring(0, eq).strip().equalsIgnoreCase("max-age")) {
                String seconds = directive.substring(eq + 1).replace("\"", "").strip();
                return seconds.matches("[0-9]+") && !seconds.matches("0+");
            }
        }
        return false;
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

    /** Only the name is captured: a finding must not repeat the credential. */
    private static final Pattern TOKEN_IN_URL = Pattern.compile(
            "(?i)[?&;](jsessionid|phpsessid|session_?id|access_token|id_token|auth_token|jwt)=[^&;#]{8}");

    /** Credentials the request itself exposes: in clear text or in the address. */
    private static void checkRequestExposure(Entry entry, List<Issue> issues) {
        Matcher m = TOKEN_IN_URL.matcher(entry.path() == null ? "" : entry.path());
        if (m.find()) {
            issues.add(issue(entry, Severity.LOW, "Session token in URL", "The address carries \"" + m.group(1)
                    + "\"; it ends up in browser history, server logs and Referer headers."));
        }
        if (!entry.tls() && entry.request() != null) {
            String head = RawHttp.toView(entry.request(), false).text();
            int end = head.indexOf("\n\n");
            if (BASIC_AUTH.matcher(end < 0 ? head : head.substring(0, end)).find()) {
                issues.add(issue(entry, Severity.MEDIUM, "Basic authentication over HTTP",
                        "The user name and password are sent unencrypted with every request."));
            }
        }
    }

    private static final Pattern BASIC_AUTH = Pattern.compile("(?im)^authorization:\\s*basic\\s");
    private static final Pattern PASSWORD_FIELD = Pattern.compile("(?i)<input\\s[^<>]{0,500}?type\\s*=\\s*[\"']?password\\b");
    private static final Pattern FORM_BOUNDARY = Pattern.compile("(?i)</?form\\b");
    private static final Pattern HTTP_FORM = Pattern.compile("(?i)<form\\s[^<>]{0,500}?action\\s*=\\s*[\"']?http://");
    private static final Pattern HTTP_SCRIPT = Pattern.compile("(?i)<(?:script|iframe)\\s[^<>]{0,500}?src\\s*=\\s*[\"']?http://");
    private static final Pattern LISTING = Pattern.compile(
            "(?i)<title>\\s*(?:Index of /|Directory listing for [/\\[]|Directory: /|listing directory /)|<h1>\\s*Index of /"
                    + "|>\\[To Parent Directory]</a>");

    private record ErrorTrace(String name, Pattern pattern) {
    }

    /** Error output that names code, files or queries. Every repeat is bounded, so no page can stall a scan. */
    private static final List<ErrorTrace> ERROR_TRACES = List.of(
            new ErrorTrace("Java stack trace", Pattern.compile(
                    "\\bat (?:[\\w.@-]{1,80}/)?(?:[\\w$]{1,80}\\.){2,12}[\\w$<>]{1,80}\\((?:[\\w$]{1,80}\\.(?:java|kt|scala):\\d{1,6}|Native Method)\\)")),
            new ErrorTrace("Python traceback", Pattern.compile("Traceback \\(most recent call last\\)")),
            new ErrorTrace("PHP error", Pattern.compile("(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?: "
                    + "[^\\n]{1,500}? in (?:<b>)?[^\\s<>]{1,300}\\.php(?:</b>)? on line (?:<b>)?\\d"
                    + "|\\bthrown in (?:<b>)?[^\\s<>]{1,300}\\.php(?:</b>)? on line (?:<b>)?\\d")),
            new ErrorTrace(".NET error page", Pattern.compile(
                    "Server Error in '[^'\\n]{0,200}' Application|\\) in [^\\n]{1,300}\\.(?:cs|vb):line \\d")),
            new ErrorTrace("Node.js stack trace", Pattern.compile(
                    "\\bat (?:[^()\\n]{1,120} \\([^()\\n]{1,300}\\.[cm]?js:\\d{1,6}:\\d{1,6}\\)"
                            + "|(?:file://)?/[^()\\s]{1,300}\\.[cm]?js:\\d{1,6}:\\d{1,6})")),
            new ErrorTrace("Ruby stack trace", Pattern.compile("\\.rb:\\d{1,6}:in [`']")),
            new ErrorTrace("Go panic", Pattern.compile("\\bgoroutine \\d{1,9} \\[running]:")),
            new ErrorTrace("database error", Pattern.compile("You have an error in your SQL syntax|\\bORA-\\d{5}: |"
                    + "Unclosed quotation mark after the character string|SQLSTATE\\[\\w{5}]|PG::SyntaxError")));

    /** What the page itself gives away or loads insecurely. */
    private static void checkContent(Entry entry, HttpHeaders h, List<Issue> issues) {
        String type = h.get("Content-Type") == null ? "" : h.get("Content-Type").toLowerCase(Locale.ROOT);
        boolean html = type.contains("html");
        if (!showsPage(entry) || !html && !type.contains("json") && !type.contains("text/plain") && !type.contains("xml")) {
            return;
        }
        String body = body(entry);
        int status = RawHttp.responseStatus(entry.response());
        for (ErrorTrace trace : ERROR_TRACES) {
            if (trace.pattern().matcher(body).find()) {
                // Documentation shows stack traces too; only an error status makes it certain enough for MEDIUM.
                issues.add(issue(entry, status >= 500 ? Severity.MEDIUM : Severity.LOW, "Error details disclosed",
                        "The response contains a " + trace.name() + " (status " + status
                                + "); it reveals code, paths or queries."));
                break;
            }
        }
        if (!html) {
            return;
        }
        if (status < 300 && LISTING.matcher(body).find()) {
            issues.add(issue(entry, Severity.LOW, "Directory listing",
                    "The server lists the files of this directory."));
        }
        if (entry.tls() ? hasPasswordFormOverHttp(body) : PASSWORD_FIELD.matcher(body).find()) {
            issues.add(issue(entry, Severity.MEDIUM, "Password form over HTTP", (entry.tls()
                    ? "A form with a password field is sent to an http:// address"
                    : "The page with the password field is served unencrypted")
                    + "; the password can be read or the form changed on the way."));
        }
        if (entry.tls() && HTTP_SCRIPT.matcher(body).find()) {
            issues.add(issue(entry, Severity.LOW, "Mixed active content",
                    "An HTTPS page loads a script or frame from an http:// address."));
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
            java.time.Instant date = cookieDate(expires);
            return date != null && date.isBefore(java.time.Instant.now());
        }
        return false;
    }

    private static final Pattern COOKIE_DATE = Pattern.compile(
            "(?i)\\b(\\d{1,2})[ -](jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*[ -](\\d{2}|\\d{4})\\s+"
                    + "(\\d{1,2}):(\\d{2}):(\\d{2})");
    private static final String MONTHS = "janfebmaraprmayjunjulaugsepoctnovdec";

    /** An Expires date in any form browsers accept, including the old {@code 01-Jan-1970}; null when unreadable. */
    private static java.time.Instant cookieDate(String expires) {
        Matcher m = COOKIE_DATE.matcher(expires);
        if (!m.find()) {
            return null;
        }
        int year = Integer.parseInt(m.group(3));
        if (m.group(3).length() == 2) {
            year += year >= 70 ? 1900 : 2000;       // RFC 6265, section 5.1.1
        }
        try {
            return java.time.LocalDateTime.of(year, MONTHS.indexOf(m.group(2).toLowerCase(Locale.ROOT)) / 3 + 1,
                    Integer.parseInt(m.group(1)), Integer.parseInt(m.group(4)), Integer.parseInt(m.group(5)),
                    Integer.parseInt(m.group(6))).toInstant(java.time.ZoneOffset.UTC);
        } catch (java.time.DateTimeException e) {
            return null;    // no such day or time
        }
    }

    private static String cookieName(String cookie) {
        String first = cookie.split(";", 2)[0];
        int eq = first.indexOf('=');
        return (eq > 0 ? first.substring(0, eq) : first).trim();
    }

    private static Issue issue(Entry entry, Severity severity, String title, String detail) {
        return new Issue(severity, title, detail, entry.host(), entry.path());
    }

    /** Whether one form both has a password field and is sent to an http:// address. */
    private static boolean hasPasswordFormOverHttp(String body) {
        var form = HTTP_FORM.matcher(body);
        var boundary = FORM_BOUNDARY.matcher(body);
        var password = PASSWORD_FIELD.matcher(body);
        while (form.find()) {
            int end = boundary.find(form.end()) ? boundary.start() : body.length();
            if (password.region(form.end(), end).find()) {
                return true;
            }
        }
        return false;
    }
}
