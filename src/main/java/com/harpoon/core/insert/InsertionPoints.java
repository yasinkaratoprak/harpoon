package com.harpoon.core.insert;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.harpoon.core.Json;
import com.harpoon.core.insert.InsertionPoint.Encoder;
import com.harpoon.core.insert.InsertionPoint.Kind;
import com.harpoon.core.insert.InsertionPoint.Location;
import com.harpoon.core.insert.InsertionPoint.Safety;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the {@link InsertionPoint}s of a raw request and writes new values into them.
 *
 * <p>Everything works on byte offsets of the original request: the request is read as ISO-8859-1 (one char per
 * byte) and nothing is ever re-serialised, so untouched parts keep their exact bytes, including JSON formatting
 * and key order, XML layout, header casing and duplicate headers. A body that cannot be parsed simply yields no
 * points of that kind (the request is never normalised to make it parse); {@link #rawRange} is the explicit
 * fallback. Chunked bodies yield no body points at all, because their ranges would cross chunk framing. Only the
 * head is decoded up front; the body is read only when the profile and the Content-Type call for it.
 *
 * <p>{@link #withValue} never fixes Content-Length; callers that change body length decide whether to call
 * {@code RawHttp.refreshStaleContentLength}.
 */
public final class InsertionPoints {

    /** What to enumerate. */
    public enum Profile {
        /** Query and form-urlencoded parameters only: exactly what the active scanner always covered. */
        LEGACY(Set.of(Kind.QUERY, Kind.FORM)),
        /** Every kind. */
        ALL(Set.of(Kind.values()));

        final Set<Kind> kinds;

        Profile(Set<Kind> kinds) {
            this.kinds = kinds;
        }
    }

    /** Upper bound per request, so a hostile body cannot produce millions of points. */
    public static final int MAX_POINTS = 5_000;

    private static final Pattern CSRF = Pattern.compile(
            "(?i).*(csrf|xsrf|authenticity_token|requestverificationtoken|anti[-_]?forgery|^_token$|nonce).*");
    private static final Pattern SESSION_COOKIE = Pattern.compile(
            "(?i).*(sess|sid|jsessionid|phpsessid|auth|token|jwt|remember|login|csrf|xsrf).*");
    /** Request headers offered as points (lower case); credentials are offered but marked do-not-mutate. */
    private static final Set<String> HEADERS = Set.of("user-agent", "referer", "origin", "x-forwarded-for",
            "x-forwarded-host", "x-real-ip", "x-client-ip", "accept-language", "x-requested-with", "x-api-version",
            "authorization", "proxy-authorization");
    private static final Set<String> CREDENTIAL_HEADERS = Set.of("authorization", "proxy-authorization");
    private static final Pattern BOUNDARY = Pattern.compile("(?i)boundary=(\"([^\"]+)\"|([^;\\s]+))");
    private static final Pattern DISPOSITION_NAME = Pattern.compile("(?i)\\bname=\"([^\"]*)\"");
    private static final Pattern DISPOSITION_FILENAME = Pattern.compile("(?i)\\bfilename=\"([^\"]*)\"");
    /** Any filename parameter: quoted, unquoted or the RFC 5987 {@code filename*=} form. Marks a file part. */
    private static final Pattern DISPOSITION_ANY_FILENAME = Pattern.compile("(?i)\\bfilename\\*?\\s*=");
    private static final Pattern XML_DECL_ENCODING = Pattern.compile("(?i)^\\s*<\\?xml[^>]*?\\bencoding\\s*=\\s*[\"']([A-Za-z0-9._-]+)[\"']");
    private static final Pattern CT_CHARSET = Pattern.compile("(?i)charset\\s*=\\s*\"?([A-Za-z0-9._-]+)");

    private InsertionPoints() {
    }

    public static List<InsertionPoint> enumerate(byte[] rawRequest) {
        return enumerate(rawRequest, Profile.ALL);
    }

    /** Points in request order: path, query, headers and cookies, then body. Never throws. */
    public static List<InsertionPoint> enumerate(byte[] rawRequest, Profile profile) {
        List<InsertionPoint> out = new ArrayList<>();
        if (rawRequest == null || rawRequest.length == 0) {
            return out;
        }
        try {
            Head head = Head.of(headText(rawRequest));
            Set<Kind> kinds = profile.kinds;
            if (kinds.contains(Kind.PATH_SEGMENT)) {
                pathSegments(head, out);
            }
            if (kinds.contains(Kind.QUERY) && head.queryStart >= 0) {
                params(head.text, head.queryStart, head.queryEnd, Kind.QUERY, "query", out);
            }
            if (kinds.contains(Kind.HEADER) || kinds.contains(Kind.COOKIE)) {
                headers(head, kinds, out);
            }
            body(head, rawRequest, kinds, out);
        } catch (RuntimeException e) {
            // a parser bug must never break a tool: whatever was found so far is still valid
        }
        return out.size() > MAX_POINTS ? List.copyOf(out.subList(0, MAX_POINTS)) : List.copyOf(out);
    }

    /** The raw-range fallback: any byte range as a point, written as raw UTF-8. */
    public static InsertionPoint rawRange(byte[] rawRequest, int start, int end, String name) {
        if (rawRequest == null || start < 0 || end > rawRequest.length || end < start) {
            throw new IllegalArgumentException("range outside the request");
        }
        return new InsertionPoint(Kind.RAW_RANGE, name, new Location(start, end, "bytes[" + start + "," + end + ")", ""),
                new String(rawRequest, start, end - start, StandardCharsets.UTF_8), Encoder.NONE, Safety.SAFE, "");
    }

    /**
     * New request bytes with {@code newValue} written into the point's range; every byte outside the range is
     * copied unchanged. Writing back the original value returns an identical copy. Content-Length is not touched.
     *
     * @throws IllegalArgumentException when the point's range does not fit {@code raw}
     */
    public static byte[] withValue(byte[] raw, InsertionPoint p, String newValue) {
        Location l = p.location();
        if (raw == null || l.end() > raw.length) {
            throw new IllegalArgumentException("the insertion point does not belong to this request");
        }
        if (p.originalValue().equals(newValue)) {
            return raw.clone();
        }
        byte[] value = p.encoder().encode(newValue);
        if (p.kind() == Kind.MULTIPART_VALUE) {
            value = keepInsideItsPart(raw, value);
        } else if (p.kind() == Kind.XML_TEXT || p.kind() == Kind.XML_ATTRIBUTE) {
            value = inDocumentCharset(raw, value, p.encoder() != Encoder.XML_CDATA);
        }
        byte[] prefix = l.start() == l.end() ? l.emptyPrefix().getBytes(StandardCharsets.ISO_8859_1) : new byte[0];
        byte[] out = new byte[raw.length - (l.end() - l.start()) + prefix.length + value.length];
        System.arraycopy(raw, 0, out, 0, l.start());
        System.arraycopy(prefix, 0, out, l.start(), prefix.length);
        System.arraycopy(value, 0, out, l.start() + prefix.length, value.length);
        System.arraycopy(raw, l.end(), out, l.start() + prefix.length + value.length, raw.length - l.end());
        return out;
    }

    /**
     * Multipart has no escaping, so a value that contains the part delimiter would end its own part and start
     * another one. Each {@code --boundary} inside the value is broken up ({@code - -boundary}); everything else
     * is written as it is.
     */
    private static byte[] keepInsideItsPart(byte[] raw, byte[] value) {
        String ct = Head.of(headText(raw)).header("Content-Type");
        Matcher bm = ct == null ? null : BOUNDARY.matcher(ct);
        if (bm == null || !bm.find()) {
            return value;
        }
        String delimiter = "--" + (bm.group(2) != null ? bm.group(2) : bm.group(3));
        String v = new String(value, StandardCharsets.ISO_8859_1);
        if (!v.contains(delimiter)) {
            return value;
        }
        return v.replace(delimiter, "- -" + delimiter.substring(2)).getBytes(StandardCharsets.ISO_8859_1);
    }

    /**
     * XML encoders produce UTF-8. When the document declares another (ASCII-compatible) charset the value is
     * written in that charset instead; a character it cannot express becomes a numeric character reference
     * (or '?' inside CDATA, where references are not available).
     */
    private static byte[] inDocumentCharset(byte[] raw, byte[] utf8Value, boolean references) {
        Head h = Head.of(headText(raw));
        java.nio.charset.Charset cs = xmlCharset(h, raw, h.bodyStart, raw.length);
        if (cs == null || cs.equals(StandardCharsets.UTF_8)) {
            return utf8Value;
        }
        String v = new String(utf8Value, StandardCharsets.UTF_8);
        java.nio.charset.CharsetEncoder enc = cs.newEncoder();
        StringBuilder sb = new StringBuilder(v.length());
        v.codePoints().forEach(cp -> {
            String ch = new String(Character.toChars(cp));
            if (enc.canEncode(ch)) {
                sb.append(ch);
            } else {
                sb.append(references ? "&#" + cp + ";" : "?");
            }
        });
        return sb.toString().getBytes(cs);
    }

    /**
     * The charset of an XML body: the XML declaration's {@code encoding}, else the Content-Type charset, else
     * UTF-8. {@code null} when it is unknown to this JVM or not ASCII-compatible (UTF-16 and the like), because
     * the byte offsets of the tag scanner would be wrong there.
     */
    private static java.nio.charset.Charset xmlCharset(Head h, byte[] raw, int bs, int be) {
        String name = null;
        Matcher m = XML_DECL_ENCODING.matcher(new String(raw, bs, Math.max(0, Math.min(be - bs, 200)), StandardCharsets.ISO_8859_1));
        if (m.find()) {
            name = m.group(1);
        } else {
            String ct = h.header("Content-Type");
            Matcher cm = ct == null ? null : CT_CHARSET.matcher(ct);
            if (cm != null && cm.find()) {
                name = cm.group(1);
            }
        }
        if (name == null) {
            return StandardCharsets.UTF_8;
        }
        try {
            java.nio.charset.Charset cs = java.nio.charset.Charset.forName(name);
            return new String(new byte[] {'<', 'a', '"', '>'}, cs).equals("<a\">") && cs.canEncode() ? cs : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * The head of the request (request line, headers and the blank line) as ISO-8859-1 text, without copying the
     * body. A request without a blank line is all head.
     */
    private static String headText(byte[] raw) {
        int end = raw.length;
        for (int i = 0; i + 1 < raw.length; i++) {
            if (raw[i] == '\n' && raw[i + 1] == '\n') {
                end = i + 2;
                break;
            }
            if (raw[i] == '\r' && i + 3 < raw.length && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                end = i + 4;
                break;
            }
        }
        return new String(raw, 0, end, StandardCharsets.ISO_8859_1);
    }

    // ---- head ----

    /** Offsets of the request line, target, headers and body; mirrors HttpParts' splitting rules exactly. */
    private record Head(String text, int lineEnd, int targetStart, int targetEnd, int queryStart, int queryEnd,
                        int headEnd, int bodyStart, List<int[]> headerLines) {

        static Head of(String text) {
            int headEnd = text.length();
            int bodyStart = text.length();
            int crlf = text.indexOf("\r\n\r\n");
            int lf = text.indexOf("\n\n");
            if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
                headEnd = crlf;
                bodyStart = crlf + 4;
            } else if (lf >= 0) {
                headEnd = lf;
                bodyStart = lf + 2;
            }
            int nl = text.indexOf('\n');
            int lineEnd = nl < 0 || nl > headEnd ? headEnd : nl;
            // request line like HttpParts: strip, then METHOD <ws> TARGET <ws> VERSION
            int i = 0;
            while (i < lineEnd && Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            while (i < lineEnd && !Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            while (i < lineEnd && Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            int targetStart = i;
            while (i < lineEnd && !Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            int targetEnd = i;
            // a fragment (browsers never send one, tools sometimes do) is neither path nor query
            int hash = text.indexOf('#', targetStart);
            int queryEnd = hash >= 0 && hash < targetEnd ? hash : targetEnd;
            int q = text.indexOf('?', targetStart);
            int queryStart = q >= 0 && q < queryEnd ? q + 1 : -1;
            List<int[]> lines = new ArrayList<>();
            int pos = nl < 0 ? headEnd : nl + 1;
            while (pos < headEnd) {
                int e = text.indexOf('\n', pos);
                if (e < 0 || e > headEnd) {
                    e = headEnd;
                }
                int contentEnd = e > pos && text.charAt(e - 1) == '\r' ? e - 1 : e;
                lines.add(new int[] {pos, contentEnd});
                pos = e + 1;
            }
            return new Head(text, lineEnd, targetStart, targetEnd, queryStart, queryEnd, headEnd, bodyStart, lines);
        }

        /** First header value with that name (case-insensitive), or null. */
        String header(String name) {
            for (int[] l : headerLines) {
                String line = text.substring(l[0], l[1]);
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase(name)) {
                    return line.substring(colon + 1).strip();
                }
            }
            return null;
        }

        /** Any header with that name contains {@code needle} (case-insensitive), like HttpParts.isFormEncoded. */
        boolean headerContains(String name, String needle) {
            for (int[] l : headerLines) {
                String line = text.substring(l[0], l[1]);
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase(name)
                        && line.substring(colon + 1).toLowerCase(Locale.ROOT).contains(needle)) {
                    return true;
                }
            }
            return false;
        }
    }

    // ---- path and parameters ----

    private static void pathSegments(Head h, List<InsertionPoint> out) {
        int start = h.targetStart;
        int end = h.queryStart >= 0 ? h.queryStart - 1 : h.queryEnd;
        String t = h.text;
        if (t.startsWith("http://", start) || t.startsWith("https://", start)) {
            int slash = t.indexOf('/', t.indexOf("://", start) + 3);
            if (slash < 0 || slash >= end) {
                return;
            }
            start = slash;
        }
        if (start >= end || t.charAt(start) != '/') {
            return;
        }
        int index = 0;
        int segStart = start + 1;
        for (int i = start + 1; i <= end; i++) {
            if (i == end || t.charAt(i) == '/') {
                if (i > segStart) {
                    String raw = t.substring(segStart, i);
                    String value = decodePath(raw);
                    out.add(new InsertionPoint(Kind.PATH_SEGMENT, "path[" + index + "]",
                            new Location(segStart, i, "path[" + index + "]", ""), value, Encoder.URL_PATH,
                            Safety.SAFE, ""));
                    index++;
                }
                segStart = i + 1;
            }
        }
    }

    /** "a=1&b=2" exactly like HttpParts.parseParams, with byte ranges for the values. */
    private static void params(String t, int start, int end, Kind kind, String label, List<InsertionPoint> out) {
        int index = 0;
        int pieceStart = start;
        for (int i = start; i <= end; i++) {
            if (i == end || t.charAt(i) == '&') {
                if (i > pieceStart) {
                    int eq = t.indexOf('=', pieceStart);
                    boolean hasEq = eq >= 0 && eq < i;
                    String rawName = t.substring(pieceStart, hasEq ? eq : i);
                    int vStart = hasEq ? eq + 1 : i;
                    String name = decodeForm(rawName);
                    String value = decodeForm(t.substring(vStart, i));
                    Safety safety = CSRF.matcher(name).matches() ? Safety.DO_NOT_MUTATE : Safety.SAFE;
                    out.add(new InsertionPoint(kind, name,
                            new Location(vStart, i, label + "[" + index + "]", hasEq ? "" : "="), value, Encoder.URL_FORM,
                            safety, safety == Safety.SAFE ? "" : "looks like a CSRF/anti-forgery token"));
                    index++;
                }
                pieceStart = i + 1;
            }
        }
    }

    // ---- headers and cookies ----

    private static void headers(Head h, Set<Kind> kinds, List<InsertionPoint> out) {
        Map<String, Integer> seen = new HashMap<>();
        for (int[] l : h.headerLines) {
            String line = h.text.substring(l[0], l[1]);
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).strip();
            String lower = name.toLowerCase(Locale.ROOT);
            int vs = l[0] + colon + 1;
            int ve = l[1];
            while (vs < ve && (h.text.charAt(vs) == ' ' || h.text.charAt(vs) == '\t')) {
                vs++;
            }
            while (ve > vs && (h.text.charAt(ve - 1) == ' ' || h.text.charAt(ve - 1) == '\t')) {
                ve--;
            }
            int n = seen.merge(lower, 1, Integer::sum) - 1;
            if (lower.equals("cookie") && kinds.contains(Kind.COOKIE)) {
                cookies(h.text, vs, ve, n, out);
            } else if (kinds.contains(Kind.HEADER) && HEADERS.contains(lower)) {
                boolean credential = CREDENTIAL_HEADERS.contains(lower);
                out.add(new InsertionPoint(Kind.HEADER, name, new Location(vs, ve, "header[" + lower + "][" + n + "]", ""),
                        decodeText(h.text, vs, ve), Encoder.HEADER,
                        credential ? Safety.DO_NOT_MUTATE : Safety.SAFE, credential ? "credentials header" : ""));
            }
        }
    }

    private static void cookies(String t, int start, int end, int headerIndex, List<InsertionPoint> out) {
        int pieceStart = start;
        for (int i = start; i <= end; i++) {
            if (i == end || t.charAt(i) == ';') {
                int ps = pieceStart;
                int pe = i;
                while (ps < pe && t.charAt(ps) == ' ') {
                    ps++;
                }
                int eq = t.indexOf('=', ps);
                if (eq > ps && eq < pe) {
                    String name = t.substring(ps, eq).strip();
                    int vs = eq + 1;
                    int ve = pe;
                    while (vs < ve && t.charAt(vs) == ' ') {
                        vs++;
                    }
                    while (ve > vs && t.charAt(ve - 1) == ' ') {
                        ve--;
                    }
                    boolean session = SESSION_COOKIE.matcher(name).matches();
                    out.add(new InsertionPoint(Kind.COOKIE, name,
                            new Location(vs, ve, "cookie[" + headerIndex + "][" + name + "]", ""),
                            decodeText(t, vs, ve), Encoder.COOKIE,
                            session ? Safety.DO_NOT_MUTATE : Safety.SAFE, session ? "looks like a session cookie" : ""));
                }
                pieceStart = i + 1;
            }
        }
    }

    // ---- body ----

    private static void body(Head h, byte[] raw, Set<Kind> kinds, List<InsertionPoint> out) {
        int bs = h.bodyStart;
        int be = raw.length;
        if (bs >= be) {
            return;
        }
        String te = h.header("Transfer-Encoding");
        if (te != null && te.toLowerCase(Locale.ROOT).contains("chunked")) {
            // Ranges would cross chunk-size lines ("7\r\nk=v" is not a parameter) and a longer value would break
            // the chunk framing, which no Content-Length refresh can repair: no body points of any kind.
            return;
        }
        if (h.headerContains("Content-Type", "application/x-www-form-urlencoded")) {
            if (kinds.contains(Kind.FORM)) {
                params(new String(raw, StandardCharsets.ISO_8859_1), bs, be, Kind.FORM, "form", out);
            }
            return;
        }
        boolean structured = kinds.contains(Kind.MULTIPART_VALUE) || kinds.contains(Kind.JSON) || kinds.contains(Kind.XML_TEXT);
        if (!structured) {
            return;     // nothing to look for: the body is not even decoded (it may be a large upload)
        }
        String ct = h.header("Content-Type");
        String ctl = ct == null ? "" : ct.toLowerCase(Locale.ROOT);
        int first = bs;     // first non-whitespace byte, instead of copying the body to strip it
        while (first < be && Character.isWhitespace((char) (raw[first] & 0xff))) {
            first++;
        }
        boolean looksJson = first < be && (raw[first] == '{' || raw[first] == '[');
        boolean looksXml = startsWith(raw, first, be, "<?xml");
        if (kinds.contains(Kind.MULTIPART_VALUE) && ctl.startsWith("multipart/")) {
            multipart(new String(raw, StandardCharsets.ISO_8859_1), bs, be, ct, out);
        } else if (kinds.contains(Kind.JSON) && (ctl.contains("json")
                || (ctl.isEmpty() || ctl.startsWith("text/plain")) && looksJson)) {
            json(raw, bs, be, out);
        } else if (kinds.contains(Kind.XML_TEXT) && (ctl.contains("xml") || looksXml)) {
            xml(raw, h, new String(raw, StandardCharsets.ISO_8859_1), bs, be, out);
        }
    }

    private static boolean startsWith(byte[] raw, int at, int end, String ascii) {
        if (at + ascii.length() > end) {
            return false;
        }
        for (int i = 0; i < ascii.length(); i++) {
            if (raw[at + i] != ascii.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    // ---- JSON (Jackson streaming parser for structure and token offsets) ----

    private static void json(byte[] raw, int bs, int be, List<InsertionPoint> out) {
        byte[] body = java.util.Arrays.copyOfRange(raw, bs, be);
        List<InsertionPoint> found = new ArrayList<>();
        Map<String, Integer> seenPointers = new HashMap<>();
        try (JsonParser p = Json.tokenParserAllowingDuplicateKeys(body)) {
            JsonToken tok;
            while ((tok = p.nextToken()) != null) {
                if (!tok.isScalarValue()) {
                    continue;
                }
                int start = (int) p.currentTokenLocation().getByteOffset();
                if (start < 0) {
                    return;
                }
                int end = tok == JsonToken.VALUE_STRING ? stringEnd(body, start) : literalEnd(body, start);
                if (end < 0) {
                    return;
                }
                String pointer = p.getParsingContext().pathAsPointer().toString();
                // a duplicate key has the same JSON Pointer as the first one: "#2", "#3" keep the paths distinct
                int occurrence = seenPointers.merge(pointer, 1, Integer::sum);
                String path = occurrence == 1 ? pointer : pointer + "#" + occurrence;
                String name = p.currentName() != null ? p.currentName() : pointer.isEmpty() ? "(root)" : pointer;
                String value = tok == JsonToken.VALUE_STRING ? p.getText()
                        : new String(body, start, end - start, StandardCharsets.ISO_8859_1);
                Safety safety = CSRF.matcher(name).matches() ? Safety.DO_NOT_MUTATE : Safety.SAFE;
                found.add(new InsertionPoint(Kind.JSON, name, new Location(bs + start, bs + end, path, ""), value,
                        tok == JsonToken.VALUE_STRING ? Encoder.JSON_STRING : Encoder.JSON_LITERAL, safety,
                        safety == Safety.SAFE ? "" : "looks like a CSRF/anti-forgery token"));
                if (found.size() > MAX_POINTS) {
                    break;
                }
            }
        } catch (Exception e) {
            return;    // not valid JSON (or over the limits): no JSON points, nothing normalised
        }
        out.addAll(found);
    }

    /** End (exclusive) of the string token starting with '"' at {@code start}. */
    private static int stringEnd(byte[] b, int start) {
        if (start >= b.length || b[start] != '"') {
            return -1;
        }
        for (int i = start + 1; i < b.length; i++) {
            if (b[i] == '\\') {
                i++;
            } else if (b[i] == '"') {
                return i + 1;
            }
        }
        return -1;
    }

    private static int literalEnd(byte[] b, int start) {
        int i = start;
        while (i < b.length && "0123456789+-.eEtrufalsn".indexOf(b[i]) >= 0) {
            i++;
        }
        return i > start ? i : -1;
    }

    // ---- XML (secure StAX check for well-formedness, offsets from a small tag scanner) ----

    private static void xml(byte[] raw, Head h, String t, int bs, int be, List<InsertionPoint> out) {
        java.nio.charset.Charset cs = xmlCharset(h, raw, bs, be);
        if (cs == null || !wellFormed(raw, bs, be, cs)) {
            return;
        }
        List<InsertionPoint> found = new ArrayList<>();
        Deque<String> stack = new ArrayDeque<>();
        Deque<Map<String, Integer>> siblings = new ArrayDeque<>();
        siblings.push(new HashMap<>());
        Map<String, Integer> textRuns = new HashMap<>();
        int i = bs;
        while (i < be) {
            char c = t.charAt(i);
            if (c != '<') {
                int next = t.indexOf('<', i);
                int end = next < 0 || next > be ? be : next;
                addXmlText(t, i, end, stack, textRuns, found, cs);
                i = end;
                continue;
            }
            if (t.startsWith("<!--", i)) {
                int e = t.indexOf("-->", i + 4);
                if (e < 0) {
                    return;
                }
                i = e + 3;
            } else if (t.startsWith("<![CDATA[", i)) {
                int e = t.indexOf("]]>", i + 9);
                if (e < 0) {
                    return;
                }
                if (!stack.isEmpty()) {
                    String path = String.join("", stack.reversed()) + "/cdata()";
                    found.add(new InsertionPoint(Kind.XML_TEXT, leaf(stack), new Location(i + 9, e, path, ""),
                            decodeText(t, i + 9, e, cs), Encoder.XML_CDATA, Safety.SAFE, ""));
                }
                i = e + 3;
            } else if (t.startsWith("<?", i)) {
                int e = t.indexOf("?>", i + 2);
                if (e < 0) {
                    return;
                }
                i = e + 2;
            } else if (t.startsWith("<!", i)) {
                int bracket = t.indexOf('[', i);
                int gt = t.indexOf('>', i);
                if (gt < 0) {
                    return;
                }
                if (bracket >= 0 && bracket < gt) {
                    int e = t.indexOf("]>", bracket);
                    if (e < 0) {
                        return;
                    }
                    gt = e + 1;
                }
                i = gt + 1;
            } else if (t.startsWith("</", i)) {
                int gt = t.indexOf('>', i);
                if (gt < 0 || stack.isEmpty()) {
                    return;
                }
                stack.pop();
                siblings.pop();
                i = gt + 1;
            } else {
                int j = i + 1;
                while (j < be && !Character.isWhitespace(t.charAt(j)) && t.charAt(j) != '>' && t.charAt(j) != '/') {
                    j++;
                }
                String tag = t.substring(i + 1, j);
                int n = siblings.peek().merge(tag, 1, Integer::sum);
                String segment = "/" + tag + "[" + n + "]";
                String elementPath = String.join("", stack.reversed()) + segment;
                // attributes
                int k = j;
                boolean selfClosing = false;
                while (k < be) {
                    char ch = t.charAt(k);
                    if (ch == '>') {
                        break;
                    }
                    if (ch == '/' && k + 1 < be && t.charAt(k + 1) == '>') {
                        selfClosing = true;
                        k++;
                        break;
                    }
                    if (Character.isWhitespace(ch)) {
                        k++;
                        continue;
                    }
                    int ns = k;
                    while (k < be && t.charAt(k) != '=' && !Character.isWhitespace(t.charAt(k)) && t.charAt(k) != '>') {
                        k++;
                    }
                    String attr = t.substring(ns, k);
                    while (k < be && Character.isWhitespace(t.charAt(k))) {
                        k++;
                    }
                    if (k >= be || t.charAt(k) != '=') {
                        return;
                    }
                    k++;
                    while (k < be && Character.isWhitespace(t.charAt(k))) {
                        k++;
                    }
                    if (k >= be || (t.charAt(k) != '"' && t.charAt(k) != '\'')) {
                        return;
                    }
                    char quote = t.charAt(k);
                    int vs = k + 1;
                    int ve = t.indexOf(quote, vs);
                    if (ve < 0 || ve > be) {
                        return;
                    }
                    if (!attr.startsWith("xmlns")) {
                        Safety safety = CSRF.matcher(attr).matches() ? Safety.DO_NOT_MUTATE : Safety.SAFE;
                        found.add(new InsertionPoint(Kind.XML_ATTRIBUTE, attr,
                                new Location(vs, ve, elementPath + "/@" + attr, ""), xmlDecode(decodeText(t, vs, ve, cs)),
                                Encoder.XML_ATTRIBUTE, safety, safety == Safety.SAFE ? "" : "looks like a CSRF/anti-forgery token"));
                    }
                    k = ve + 1;
                }
                if (k >= be) {
                    return;
                }
                i = k + 1;
                if (!selfClosing) {
                    stack.push(segment);
                    siblings.push(new HashMap<>());
                }
            }
            if (found.size() > MAX_POINTS) {
                break;
            }
        }
        out.addAll(found);
    }

    private static void addXmlText(String t, int start, int end, Deque<String> stack, Map<String, Integer> runs,
                                   List<InsertionPoint> found, java.nio.charset.Charset cs) {
        if (stack.isEmpty()) {
            return;
        }
        int s = start;
        int e = end;
        while (s < e && Character.isWhitespace(t.charAt(s))) {
            s++;
        }
        while (e > s && Character.isWhitespace(t.charAt(e - 1))) {
            e--;
        }
        if (s >= e) {
            return;
        }
        String element = String.join("", stack.reversed());
        int run = runs.merge(element, 1, Integer::sum);
        String name = leaf(stack);
        Safety safety = CSRF.matcher(name).matches() ? Safety.DO_NOT_MUTATE : Safety.SAFE;
        found.add(new InsertionPoint(Kind.XML_TEXT, name, new Location(s, e, element + "/text()[" + run + "]", ""),
                xmlDecode(decodeText(t, s, e, cs)),
                Encoder.XML_TEXT, safety, safety == Safety.SAFE ? "" : "looks like a CSRF/anti-forgery token"));
    }

    private static String leaf(Deque<String> stack) {
        String seg = stack.peek();
        return seg == null ? "" : seg.substring(1, seg.indexOf('['));
    }

    /** Secure StAX pass (no DTDs, no external entities): only well-formed XML gets points. */
    private static boolean wellFormed(byte[] raw, int bs, int be, java.nio.charset.Charset cs) {
        XMLInputFactory f = XMLInputFactory.newFactory();
        f.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        f.setProperty(XMLInputFactory.IS_COALESCING, false);
        XMLStreamReader r = null;
        try {
            // the charset the body was detected as (a Content-Type charset is invisible to the parser otherwise)
            r = f.createXMLStreamReader(new ByteArrayInputStream(raw, bs, be - bs), cs.name());
            while (r.hasNext()) {
                r.next();
            }
            return true;
        } catch (XMLStreamException | RuntimeException e) {
            return false;
        } finally {
            if (r != null) {
                try {
                    r.close();
                } catch (XMLStreamException ignored) {
                    // nothing to release
                }
            }
        }
    }

    private static final Pattern XML_ENTITY = Pattern.compile("&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);");

    private static String xmlDecode(String s) {
        if (s.indexOf('&') < 0) {
            return s;
        }
        Matcher m = XML_ENTITY.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String e = m.group(1);
            String rep = switch (e) {
                case "lt" -> "<";
                case "gt" -> ">";
                case "amp" -> "&";
                case "quot" -> "\"";
                case "apos" -> "'";
                default -> {
                    try {
                        int cp = e.startsWith("#x") ? Integer.parseInt(e.substring(2), 16) : Integer.parseInt(e.substring(1));
                        yield new String(Character.toChars(cp));
                    } catch (RuntimeException ex) {
                        yield m.group();
                    }
                }
            };
            m.appendReplacement(sb, Matcher.quoteReplacement(rep));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // ---- multipart ----

    private static void multipart(String t, int bs, int be, String contentType, List<InsertionPoint> out) {
        Matcher bm = BOUNDARY.matcher(contentType);
        if (!bm.find()) {
            return;
        }
        String boundary = bm.group(2) != null ? bm.group(2) : bm.group(3);
        String delimiter = "--" + boundary;
        int pos = t.indexOf(delimiter, bs);
        List<InsertionPoint> found = new ArrayList<>();
        int index = 0;
        while (pos >= 0 && pos < be) {
            int after = pos + delimiter.length();
            if (t.startsWith("--", after)) {
                break;                                   // closing delimiter
            }
            int partStart = t.startsWith("\r\n", after) ? after + 2 : t.startsWith("\n", after) ? after + 1 : -1;
            if (partStart < 0) {
                return;
            }
            int hdrEnd = t.indexOf("\r\n\r\n", partStart);
            int contentStart;
            if (hdrEnd >= 0 && hdrEnd < be) {
                contentStart = hdrEnd + 4;
            } else {
                hdrEnd = t.indexOf("\n\n", partStart);
                if (hdrEnd < 0 || hdrEnd >= be) {
                    return;
                }
                contentStart = hdrEnd + 2;
            }
            int next = t.indexOf(delimiter, contentStart);
            if (next < 0 || next > be) {
                return;
            }
            int contentEnd = next;
            if (contentEnd >= 2 && t.startsWith("\r\n", contentEnd - 2)) {
                contentEnd -= 2;
            } else if (contentEnd >= 1 && t.charAt(contentEnd - 1) == '\n') {
                contentEnd -= 1;
            }
            String headers = t.substring(partStart, hdrEnd);
            String disposition = null;
            int dispositionOffset = -1;
            int lineStart = 0;
            for (String line : headers.split("\n", -1)) {
                if (line.toLowerCase(Locale.ROOT).startsWith("content-disposition:")) {
                    disposition = line;
                    dispositionOffset = partStart + lineStart;
                    break;
                }
                lineStart += line.length() + 1;
            }
            if (disposition != null && contentEnd >= contentStart) {
                Matcher nm = DISPOSITION_NAME.matcher(disposition);
                String field = nm.find() ? nm.group(1) : "part" + index;
                Matcher fm = DISPOSITION_FILENAME.matcher(disposition);
                boolean quotedFilename = fm.find();
                if (!quotedFilename && DISPOSITION_ANY_FILENAME.matcher(disposition).find()) {
                    // filename*=UTF-8''x or an unquoted filename: still a file part. Its content is not a value
                    // point, and that filename syntax has no safe way to be rewritten in place.
                    index++;
                    pos = next;
                    continue;
                }
                if (quotedFilename) {
                    int fs = dispositionOffset + fm.start(1);
                    int fe = dispositionOffset + fm.end(1);
                    found.add(new InsertionPoint(Kind.MULTIPART_FILENAME, field,
                            new Location(fs, fe, "multipart[" + index + "][" + field + "]/filename", ""),
                            decodeText(t, fs, fe), Encoder.MULTIPART_FILENAME, Safety.SAFE, ""));
                    // the file content itself is not a point and is not copied or decoded
                } else {
                    Safety safety = CSRF.matcher(field).matches() ? Safety.DO_NOT_MUTATE : Safety.SAFE;
                    found.add(new InsertionPoint(Kind.MULTIPART_VALUE, field,
                            new Location(contentStart, contentEnd, "multipart[" + index + "][" + field + "]", ""),
                            decodeText(t, contentStart, contentEnd), Encoder.MULTIPART, safety,
                            safety == Safety.SAFE ? "" : "looks like a CSRF/anti-forgery token"));
                }
            }
            index++;
            pos = next;
        }
        out.addAll(found);
    }

    // ---- decoding helpers ----

    /** Same decoding as HttpParts (URLDecoder, UTF-8); invalid percent-encoding keeps the raw text. */
    private static String decodeForm(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    private static String decodePath(String s) {
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Raw ISO-8859-1 chars of a range read back as the UTF-8 text they encode. */
    private static String decodeText(String t, int s, int e) {
        return decodeText(t, s, e, StandardCharsets.UTF_8);
    }

    private static String decodeText(String t, int s, int e, java.nio.charset.Charset cs) {
        return new String(t.substring(s, e).getBytes(StandardCharsets.ISO_8859_1), cs);
    }
}
