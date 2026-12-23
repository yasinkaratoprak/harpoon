package com.harpoon.core;

import java.io.IOException;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Cookies observed in recorded traffic, kept per project in {@value #FILE_NAME}. Receiving follows the storage
 * model of RFC 6265bis (draft-ietf-httpbis-rfc6265bis-22, §5.6–5.7): cookie-date parsing, Max-Age over Expires, the
 * 400-day lifetime cap, host-only vs. domain cookies, default-path, Secure only from secure origins, a non-secure
 * origin cannot shadow a secure cookie, SameSite=None requires Secure, and the {@code __Secure-} / {@code __Host-}
 * prefixes. Without a bundled public suffix list, a single-label Domain attribute is treated as a public suffix.
 *
 * <p>The jar is observational: nothing here sends traffic, and cookies are only added to a request when a caller
 * asks for it explicitly ({@link #apply}; Requester's opt-in "Apply cookie jar").
 */
public final class CookieJar {

    private static final System.Logger LOG = System.getLogger(CookieJar.class.getName());

    public static final String FILE_NAME = "cookiejar.db";
    public static final long MAX_LIFETIME_SECONDS = 400L * 24 * 3600;
    public static final int MAX_COOKIES = 3000;
    private static final int SCHEMA_VERSION = 1;
    private static final long DEBOUNCE_MS = 200;
    private static final int HEAD_SCAN_LIMIT = 256 * 1024;

    public enum SameSite { DEFAULT, NONE, LAX, STRICT;
        public String label() { return this == DEFAULT ? "(not set)" : name().charAt(0) + name().substring(1).toLowerCase(Locale.ROOT); }
    }

    /** One stored cookie. {@code expiresAt} is epoch milliseconds; session cookies use {@link Long#MAX_VALUE}. */
    public record Cookie(String name, String value, String domain, boolean hostOnly, String path, long expiresAt,
                         boolean persistent, boolean secure, boolean httpOnly, SameSite sameSite, long createdAt) {
        public Cookie {
            name = name == null ? "" : name;
            value = value == null ? "" : value;
            domain = domain == null ? "" : domain.toLowerCase(Locale.ROOT);
            path = path == null || path.isEmpty() ? "/" : path;
            sameSite = sameSite == null ? SameSite.DEFAULT : sameSite;
            if (!persistent) expiresAt = Long.MAX_VALUE;
        }
        public String key() { return name + "\u0000" + domain + "\u0000" + hostOnly + "\u0000" + path; }
        public boolean expired(long now) { return expiresAt <= now; }
    }

    private final Path file;
    private final Map<String, Cookie> cookies = new LinkedHashMap<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final AtomicBoolean saveScheduled = new AtomicBoolean();
    /** The stored cookies could not be read: saving would replace them with what this session holds. */
    private volatile boolean unreadable;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-cookiejar");
        t.setDaemon(true);
        return t;
    });

    private CookieJar(Path file) {
        this.file = file;
    }

    public static CookieJar inMemory() {
        return new CookieJar(null);
    }

    public static CookieJar openInBackground(Path file) {
        CookieJar jar = new CookieJar(file);
        jar.worker.submit(jar::loadNow);
        return jar;
    }

    public static CookieJar open(Path file) {
        CookieJar jar = new CookieJar(file);
        jar.loadNow();
        return jar;
    }

    public void onChange(Runnable hook) {
        if (hook != null) hooks.add(hook);
    }

    // ---- receiving (RFC 6265bis §5.6, §5.7) ----

    /**
     * Parses one Set-Cookie field value received from {@code host}{@code path} as the storage model would create it
     * (steps 2–22). Steps that need the existing store (16, 23) are applied by {@link #receive}.
     */
    public static Optional<Cookie> parse(String setCookie, String host, String requestPath, boolean secureOrigin, long now) {
        if (setCookie == null || hasCtl(setCookie)) return Optional.empty();
        String requestHost = canonicalHost(host);
        if (requestHost == null) return Optional.empty();
        int semi = setCookie.indexOf(';');
        String pair = semi < 0 ? setCookie : setCookie.substring(0, semi);
        String attributes = semi < 0 ? "" : setCookie.substring(semi);
        int eq = pair.indexOf('=');
        String name = eq < 0 ? "" : trimWsp(pair.substring(0, eq));
        String value = trimWsp(eq < 0 ? pair : pair.substring(eq + 1));
        if (name.isEmpty() && value.isEmpty()) return Optional.empty();
        if (utf8(name) + utf8(value) > 4096) return Optional.empty();

        Long maxAgeExpiry = null, expiresExpiry = null;
        String domainAttr = null, pathAttr = null;
        boolean secure = false, httpOnly = false;
        SameSite sameSite = null;
        long limit = now + MAX_LIFETIME_SECONDS * 1000;
        while (!attributes.isEmpty()) {
            attributes = attributes.substring(1); // the ';'
            int next = attributes.indexOf(';');
            String av = next < 0 ? attributes : attributes.substring(0, next);
            attributes = next < 0 ? "" : attributes.substring(next);
            int aeq = av.indexOf('=');
            String an = trimWsp(aeq < 0 ? av : av.substring(0, aeq));
            String aval = aeq < 0 ? "" : trimWsp(av.substring(aeq + 1));
            if (utf8(aval) > 1024) continue;
            switch (an.toLowerCase(Locale.ROOT)) {
                case "expires" -> {
                    Long t = cookieDate(aval);
                    if (t != null) expiresExpiry = Math.min(t, limit);
                }
                case "max-age" -> {
                    if (aval.matches("-?[0-9]+")) {
                        long delta;
                        try { delta = Long.parseLong(aval); } catch (NumberFormatException e) { delta = aval.startsWith("-") ? -1 : Long.MAX_VALUE; }
                        delta = Math.min(delta, MAX_LIFETIME_SECONDS);
                        maxAgeExpiry = delta <= 0 ? Long.MIN_VALUE : now + delta * 1000;
                    }
                }
                case "domain" -> {
                    String d = aval.startsWith(".") ? aval.substring(1) : aval;
                    domainAttr = d.toLowerCase(Locale.ROOT);
                }
                case "path" -> pathAttr = aval.isEmpty() || aval.charAt(0) != '/' ? defaultPath(requestPath) : aval;
                case "secure" -> secure = true;
                case "httponly" -> httpOnly = true;
                case "samesite" -> sameSite = switch (aval.toLowerCase(Locale.ROOT)) {
                    case "none" -> SameSite.NONE;
                    case "strict" -> SameSite.STRICT;
                    case "lax" -> SameSite.LAX;
                    default -> SameSite.DEFAULT;
                };
                default -> { }
            }
        }
        boolean persistent = maxAgeExpiry != null || expiresExpiry != null;
        long expiry = maxAgeExpiry != null ? maxAgeExpiry : expiresExpiry != null ? expiresExpiry : Long.MAX_VALUE;

        String domain = domainAttr == null ? "" : domainAttr;
        if (!domain.chars().allMatch(c -> c >= 1 && c <= 0x7f)) return Optional.empty();           // step 8
        if (!domain.isEmpty() && isPublicSuffix(domain)) {                                          // step 9
            if (domain.equals(requestHost)) domain = "";
            else return Optional.empty();
        }
        boolean hostOnly;
        if (!domain.isEmpty()) {                                                                    // step 10
            if (!domainMatches(requestHost, domain)) return Optional.empty();
            hostOnly = false;
        } else {
            hostOnly = true;
            domain = requestHost;
        }
        String path = pathAttr != null ? pathAttr : defaultPath(requestPath);                     // step 11
        if (secure && !secureOrigin) return Optional.empty();                                       // step 13
        SameSite same = sameSite == null ? SameSite.DEFAULT : sameSite;                             // step 17
        if (same == SameSite.NONE && !secure) return Optional.empty();                              // step 19
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.startsWith("__secure-") && !secure) return Optional.empty();                      // step 20
        if (lower.startsWith("__host-") && !(secure && hostOnly && pathAttr != null && path.equals("/"))) return Optional.empty();
        String lowerValue = value.toLowerCase(Locale.ROOT);                                         // step 22
        if (name.isEmpty() && (lowerValue.startsWith("__secure-") || lowerValue.startsWith("__host-"))) return Optional.empty();
        return Optional.of(new Cookie(name, value, domain, hostOnly, path, expiry, persistent, secure, httpOnly, same, now));
    }

    /** Receives one Set-Cookie value into the jar. @return true when the jar changed */
    public boolean receive(String setCookie, String host, String requestPath, boolean secureOrigin, long now) {
        Optional<Cookie> parsed = parse(setCookie, host, requestPath, secureOrigin, now);
        if (parsed.isEmpty()) return false;
        Cookie c = parsed.get();
        synchronized (this) {
            if (!c.secure() && !secureOrigin) {                                                     // step 16
                for (Cookie old : cookies.values()) {
                    if (old.name().equals(c.name()) && old.secure()
                            && (domainMatches(old.domain(), c.domain()) || domainMatches(c.domain(), old.domain()))
                            && pathMatches(c.path(), old.path())) return false;
                }
            }
            Cookie old = cookies.remove(c.key());                                                   // step 23
            if (old != null) c = withCreation(c, old.createdAt());
            if (!c.expired(now)) cookies.put(c.key(), c);                                           // step 24 + eviction
            else if (old == null) return false;
            evictExcess(now);
        }
        changed();
        return true;
    }

    /** Every Set-Cookie field of a recorded response (head only, any status except 1xx). */
    public int observe(String host, String requestPath, boolean tls, byte[] responseWire, long now) {
        if (responseWire == null || responseWire.length < 12) return 0;
        String head = new String(responseWire, 0, Math.min(responseWire.length, HEAD_SCAN_LIMIT), StandardCharsets.ISO_8859_1);
        int end = headEnd(head);
        if (end >= 0) head = head.substring(0, end);
        String[] lines = head.split("\r?\n");
        if (lines.length == 0 || lines[0].matches("HTTP/\\S+ 1\\d\\d.*")) return 0;
        int received = 0;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0 || !line.substring(0, colon).strip().equalsIgnoreCase("set-cookie")) continue;
            String value = decode(line.substring(colon + 1).strip());
            if (receive(value, host, requestPath, tls, now)) received++;
        }
        return received;
    }

    public int observe(Entry e) {
        if (e == null || e.response() == null) return 0;
        return observe(e.host(), e.path(), e.tls(), e.response(), System.currentTimeMillis());
    }

    /** Where the empty line after the head starts, whichever line ending it uses; a body may contain the other one. */
    private static int headEnd(String message) {
        int crlf = message.indexOf("\r\n\r\n"), lf = message.indexOf("\n\n");
        return crlf < 0 || (lf >= 0 && lf < crlf) ? lf : crlf;
    }

    // ---- editing ----

    public synchronized List<Cookie> all() {
        List<Cookie> out = new ArrayList<>(cookies.values());
        out.sort(Comparator.comparing(Cookie::domain).thenComparing(Cookie::path).thenComparing(Cookie::name));
        return out;
    }

    /** Adds or replaces (same name, domain, host-only flag and path) a cookie from the editor. */
    public void put(Cookie typed) {
        Cookie c = typed;
        if (c.name().isEmpty() && c.value().isEmpty()) throw new IllegalArgumentException("A cookie needs a name or a value");
        if (hasCtl(c.name()) || hasCtl(c.value()) || c.name().contains("=") || c.name().contains(";") || c.value().contains(";"))
            throw new IllegalArgumentException("Cookie names cannot contain = or ;, and neither part may contain ; or control characters");
        String domain = canonicalHost(c.domain());
        if (domain == null) throw new IllegalArgumentException("Invalid domain: " + c.domain());
        c = new Cookie(c.name(), c.value(), domain, c.hostOnly(), c.path(), c.expiresAt(), c.persistent(), c.secure(),
                c.httpOnly(), c.sameSite(), c.createdAt());    // requests are matched in this spelling
        if (!c.path().startsWith("/")) throw new IllegalArgumentException("A cookie path starts with /");
        synchronized (this) {
            Cookie old = cookies.remove(c.key());
            cookies.put(c.key(), old == null ? c : withCreation(c, old.createdAt()));
            evictExcess(System.currentTimeMillis());
        }
        changed();
    }

    public boolean delete(Cookie c) {
        boolean removed;
        synchronized (this) { removed = cookies.remove(c.key()) != null; }
        if (removed) changed();
        return removed;
    }

    public int clearExpired(long now) {
        int removed;
        synchronized (this) {
            int before = cookies.size();
            cookies.values().removeIf(c -> c.expired(now));
            removed = before - cookies.size();
        }
        if (removed > 0) changed();
        return removed;
    }

    public void clear() {
        synchronized (this) { cookies.clear(); }
        changed();
    }

    // ---- retrieval (§5.8.3) and opt-in application ----

    /** Cookies to send to {@code host}{@code path}, longest path first, then oldest first. */
    public synchronized List<Cookie> matching(String host, String path, boolean secure, long now) {
        String h = canonicalHost(host);
        if (h == null) return List.of();
        String p = path == null || path.isEmpty() || path.charAt(0) != '/' ? "/" : path;
        List<Cookie> out = new ArrayList<>();
        for (Cookie c : cookies.values()) {
            if (c.expired(now)) continue;
            boolean domainOk = c.hostOnly() ? h.equals(c.domain()) : domainMatches(h, c.domain());
            if (domainOk && pathMatches(p, c.path()) && (!c.secure() || secure)) out.add(c);
        }
        out.sort(Comparator.comparingInt((Cookie c) -> -c.path().length()).thenComparingLong(Cookie::createdAt));
        return out;
    }

    /** The request with jar cookies merged in, and which names were added. */
    public record Applied(byte[] wire, List<String> added) { }

    /**
     * Merges matching jar cookies into the request's Cookie header. A cookie name the request already carries is
     * never added again (the typed value wins). Only the head is edited: the body and every other byte, including a
     * deliberately wrong Content-Length, stay exactly as they were.
     */
    public Applied apply(byte[] wire, String host, boolean tls, long now) {
        String all = new String(wire, StandardCharsets.ISO_8859_1);
        int headEnd = headEnd(all);
        if (headEnd < 0) return new Applied(wire, List.of());
        String eol = all.charAt(headEnd) == '\r' ? "\r\n" : "\n";
        // line [start, end) offsets of the head, without terminators
        List<int[]> lines = new ArrayList<>();
        for (int pos = 0; pos <= headEnd; ) {
            int nl = all.indexOf('\n', pos);
            int end = nl < 0 || nl > headEnd ? headEnd : nl;
            int trimmed = end > pos && all.charAt(end - 1) == '\r' ? end - 1 : end;
            lines.add(new int[]{pos, Math.min(trimmed, headEnd)});
            if (nl < 0 || nl >= headEnd) break;
            pos = nl + 1;
        }
        String[] start = all.substring(lines.get(0)[0], lines.get(0)[1]).split(" ");
        if (start.length < 2) return new Applied(wire, List.of());
        List<Cookie> candidates = matching(host, requestPath(start[1]), tls, now);
        if (candidates.isEmpty()) return new Applied(wire, List.of());
        Set<String> present = new LinkedHashSet<>();
        int[] cookieLine = null;
        for (int i = 1; i < lines.size(); i++) {
            String line = all.substring(lines.get(i)[0], lines.get(i)[1]);
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("cookie")) {
                if (cookieLine == null) cookieLine = lines.get(i);
                for (String pair : line.substring(colon + 1).split(";")) {
                    int eq = pair.indexOf('=');
                    present.add((eq < 0 ? "" : pair.substring(0, eq)).strip());
                }
            }
        }
        List<String> added = new ArrayList<>();
        StringBuilder extra = new StringBuilder();
        for (Cookie c : candidates) {
            if (!present.add(c.name())) continue;
            if (!extra.isEmpty()) extra.append("; ");
            extra.append(c.name().isEmpty() ? "" : c.name() + "=").append(c.value());
            added.add(c.name());
        }
        if (added.isEmpty()) return new Applied(wire, List.of());
        String addition = new String(extra.toString().getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        int at;
        String insert;
        if (cookieLine != null) {
            at = cookieLine[1];
            String existing = all.substring(cookieLine[0], cookieLine[1]).stripTrailing();
            insert = (existing.endsWith(":") || existing.endsWith(";") ? " " : "; ") + addition;
        } else {
            at = headEnd;
            insert = eol + "Cookie: " + addition;
        }
        byte[] ins = insert.getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[wire.length + ins.length];
        System.arraycopy(wire, 0, out, 0, at);
        System.arraycopy(ins, 0, out, at, ins.length);
        System.arraycopy(wire, at, out, at + ins.length, wire.length - at);
        return new Applied(out, List.copyOf(added));
    }

    private static String requestPath(String target) {
        String t = target;
        if (!t.startsWith("/")) {
            int scheme = t.indexOf("://");
            if (scheme < 0) return "/";
            int slash = t.indexOf('/', scheme + 3);
            t = slash < 0 ? "/" : t.substring(slash);
        }
        int q = t.indexOf('?');
        int h = t.indexOf('#');
        int cut = q < 0 ? h : h < 0 ? q : Math.min(q, h);
        return cut < 0 ? t : t.substring(0, cut);
    }

    // ---- RFC 6265bis subcomponent algorithms ----

    /** §5.1.1 cookie-date, as epoch milliseconds (UTC), or {@code null}. */
    public static Long cookieDate(String text) {
        Integer hour = null, minute = null, second = null, day = null, month = null, year = null;
        for (String token : text.split("[\\x09\\x20-\\x2F\\x3B-\\x40\\x5B-\\x60\\x7B-\\x7E]+")) {
            if (token.isEmpty()) continue;
            var time = java.util.regex.Pattern.compile("^(\\d{1,2}):(\\d{1,2}):(\\d{1,2})(?:[^\\d].*)?$").matcher(token);
            if (hour == null && time.matches()) {
                hour = Integer.parseInt(time.group(1)); minute = Integer.parseInt(time.group(2)); second = Integer.parseInt(time.group(3));
                continue;
            }
            var dom = java.util.regex.Pattern.compile("^(\\d{1,2})(?:[^\\d].*)?$").matcher(token);
            if (day == null && dom.matches()) { day = Integer.parseInt(dom.group(1)); continue; }
            if (month == null && token.length() >= 3) {
                int m = List.of("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
                        .indexOf(token.substring(0, 3).toLowerCase(Locale.ROOT));
                if (m >= 0) { month = m + 1; continue; }
            }
            var yr = java.util.regex.Pattern.compile("^(\\d{2,4})(?:[^\\d].*)?$").matcher(token);
            if (year == null && yr.matches()) { year = Integer.parseInt(yr.group(1)); }
        }
        if (year != null && year >= 70 && year <= 99) year += 1900;
        if (year != null && year >= 0 && year <= 69) year += 2000;
        if (hour == null || day == null || month == null || year == null) return null;
        if (day < 1 || day > 31 || year < 1601 || hour > 23 || minute > 59 || second > 59) return null;
        try {
            return LocalDateTime.of(year, month, day, hour, minute, second).toInstant(ZoneOffset.UTC).toEpochMilli();
        } catch (DateTimeException e) {
            return null;
        }
    }

    /** §5.1.4 default-path of a request path (query and fragment ignored). */
    public static String defaultPath(String requestPath) {
        String p = requestPath == null ? "" : requestPath;
        int cut = p.indexOf('?');
        if (cut >= 0) p = p.substring(0, cut);
        if (p.isEmpty() || p.charAt(0) != '/') return "/";
        int last = p.lastIndexOf('/');
        return last <= 0 ? "/" : p.substring(0, last);
    }

    /** §5.1.4 path-match. */
    public static boolean pathMatches(String requestPath, String cookiePath) {
        if (requestPath.equals(cookiePath)) return true;
        if (!requestPath.startsWith(cookiePath)) return false;
        return cookiePath.endsWith("/") || requestPath.charAt(cookiePath.length()) == '/';
    }

    /** §5.1.3 domain-match (both canonical). */
    public static boolean domainMatches(String string, String domain) {
        if (string.equals(domain)) return true;
        return !domain.isEmpty() && string.endsWith(domain) && string.length() > domain.length()
                && string.charAt(string.length() - domain.length() - 1) == '.' && !isIp(string);
    }

    /** §5.1.2 canonical host: lower case, IDN A-labels, no brackets; {@code null} when it cannot be canonicalized. */
    static String canonicalHost(String host) {
        if (host == null) return null;
        String h = host.strip();
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.isEmpty()) return null;
        if (isIp(h)) return h.toLowerCase(Locale.ROOT);
        try {
            String ascii = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            return ascii.matches("[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*") ? ascii : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isIp(String s) {
        if (s.indexOf(':') >= 0) return true;
        return s.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    /** No public suffix list is bundled: a single label ("com", "local") stands in for one. */
    private static boolean isPublicSuffix(String domain) {
        return !domain.contains(".") && !isIp(domain);
    }

    private static boolean hasCtl(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c <= 0x08) || (c >= 0x0A && c <= 0x1F) || c == 0x7F) return true;
        }
        return false;
    }

    private static String trimWsp(String s) {
        int a = 0, b = s.length();
        while (a < b && (s.charAt(a) == ' ' || s.charAt(a) == '\t')) a++;
        while (b > a && (s.charAt(b - 1) == ' ' || s.charAt(b - 1) == '\t')) b--;
        return s.substring(a, b);
    }

    /** Header octets as text: UTF-8 when they are valid UTF-8 (applied back as UTF-8), otherwise Latin-1. */
    private static String decode(String latin1) {
        byte[] raw = latin1.getBytes(StandardCharsets.ISO_8859_1);
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            return latin1;
        }
    }

    private static int utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    private static Cookie withCreation(Cookie c, long createdAt) {
        return new Cookie(c.name(), c.value(), c.domain(), c.hostOnly(), c.path(), c.expiresAt(), c.persistent(),
                c.secure(), c.httpOnly(), c.sameSite(), createdAt);
    }

    /** Expired first, then the oldest, once the jar holds more than {@link #MAX_COOKIES}. Caller holds the lock. */
    private void evictExcess(long now) {
        cookies.values().removeIf(c -> c.expired(now));
        if (cookies.size() <= MAX_COOKIES) return;
        List<Cookie> byAge = new ArrayList<>(cookies.values());
        byAge.sort(Comparator.comparingLong(Cookie::createdAt));
        for (int i = 0; i < byAge.size() - MAX_COOKIES; i++) cookies.remove(byAge.get(i).key());
    }

    // ---- persistence ----

    private void changed() {
        hooks.forEach(Runnable::run);
        scheduleSave();
    }

    private void scheduleSave() {
        if (file == null || !saveScheduled.compareAndSet(false, true)) return;
        worker.submit(() -> {
            try { Thread.sleep(DEBOUNCE_MS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            saveScheduled.set(false);
            saveNow();
        });
    }

    /** Waits until pending writes are on disk. */
    public void flush() {
        if (file == null) return;
        try {
            Future<?> f = worker.submit(this::saveNow);
            f.get(10, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } catch (Exception ex) {
            // persistence must not break the caller
            LOG.log(System.Logger.Level.WARNING, "Could not save the cookie jar", ex);
        }
    }

    private void saveNow() {
        if (unreadable) return;
        List<Cookie> snapshot;
        synchronized (this) { snapshot = List.copyOf(cookies.values()); }
        try (Connection db = connect()) {
            db.setAutoCommit(false);
            try (Statement s = db.createStatement()) { s.execute("DELETE FROM cookies"); }
            try (PreparedStatement p = db.prepareStatement("INSERT INTO cookies(name, value, domain, host_only, path,"
                    + " expires_at, persistent, secure, http_only, same_site, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")) {
                for (Cookie c : snapshot) {
                    p.setString(1, c.name()); p.setString(2, c.value()); p.setString(3, c.domain());
                    p.setInt(4, c.hostOnly() ? 1 : 0); p.setString(5, c.path()); p.setLong(6, c.expiresAt());
                    p.setInt(7, c.persistent() ? 1 : 0); p.setInt(8, c.secure() ? 1 : 0); p.setInt(9, c.httpOnly() ? 1 : 0);
                    p.setString(10, c.sameSite().name()); p.setLong(11, c.createdAt());
                    p.executeUpdate();
                }
            }
            db.commit();
        } catch (SQLException | IOException e) {
            // persistence must not break the proxy or the UI
            LOG.log(System.Logger.Level.WARNING, "Could not save the cookie jar", e);
        }
    }

    private Connection connect() throws SQLException, IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        Connection db = DriverManager.getConnection("jdbc:sqlite:" + file);
        try (Statement s = db.createStatement()) {
            s.execute("PRAGMA journal_mode=WAL");
            s.execute("PRAGMA synchronous=NORMAL");
            s.execute("CREATE TABLE IF NOT EXISTS cookies(name TEXT NOT NULL, value TEXT NOT NULL, domain TEXT NOT NULL,"
                    + " host_only INTEGER NOT NULL, path TEXT NOT NULL, expires_at INTEGER NOT NULL, persistent INTEGER NOT NULL,"
                    + " secure INTEGER NOT NULL, http_only INTEGER NOT NULL, same_site TEXT NOT NULL, created_at INTEGER NOT NULL,"
                    + " PRIMARY KEY(name, domain, host_only, path))");
            try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
                if ((rs.next() ? rs.getInt(1) : 0) < SCHEMA_VERSION) s.execute("PRAGMA user_version=" + SCHEMA_VERSION);
            }
        } catch (SQLException | RuntimeException e) {
            SqlConnections.closeAfterFailure(db, e);
            throw e;
        }
        return db;
    }

    private void loadNow() {
        List<Cookie> loaded = new ArrayList<>();
        if (file != null && Files.isRegularFile(file)) {
            try (Connection db = connect(); Statement s = db.createStatement();
                 ResultSet rs = s.executeQuery("SELECT name, value, domain, host_only, path, expires_at, persistent, secure,"
                         + " http_only, same_site, created_at FROM cookies")) {
                while (rs.next()) {
                    SameSite same;
                    try { same = SameSite.valueOf(rs.getString(10)); } catch (IllegalArgumentException e) { same = SameSite.DEFAULT; }
                    loaded.add(new Cookie(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4) == 1, rs.getString(5),
                            rs.getLong(6), rs.getInt(7) == 1, rs.getInt(8) == 1, rs.getInt(9) == 1, same, rs.getLong(11)));
                }
            } catch (SQLException | IOException e) {
                loaded.clear();
                unreadable = !SqlConnections.moveAsideIfCorrupt(file, e, org.slf4j.LoggerFactory.getLogger(CookieJar.class));
                if (unreadable) {
                    LOG.log(System.Logger.Level.WARNING, "The cookie jar could not be read and was left untouched;"
                            + " cookies of this session are not saved", e);
                }
            }
        }
        boolean any;
        synchronized (this) {
            // Cookies observed while loading are newer than the file: they win.
            for (Cookie c : loaded) cookies.putIfAbsent(c.key(), c);
            any = !loaded.isEmpty();
        }
        if (any) hooks.forEach(Runnable::run);
    }
}
