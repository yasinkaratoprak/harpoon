package com.harpoon.core.insert;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * One place in a raw request whose value a scanner, Fuzzer or a mutation tool may replace. Immutable.
 *
 * <p>{@link #location()} is a byte range in the raw request the point was enumerated from, plus a structural path
 * for humans and stable identification (for example {@code query[2]}, the JSON Pointer {@code /user/name} or
 * {@code /order[1]/item[2]/@id}). {@link #originalValue()} is the decoded value; {@link #encoder()} turns a new
 * value into the bytes that belong in the range. Nothing outside the range is ever touched, so the rest of the
 * request keeps its exact original bytes (formatting, key order, header casing, even a wrong Content-Length).
 *
 * @param safetyReason why the point is {@link Safety#DO_NOT_MUTATE}, otherwise empty
 */
public record InsertionPoint(Kind kind, String name, Location location, String originalValue, Encoder encoder,
                             Safety safety, String safetyReason) {

    public enum Kind {
        QUERY, FORM, JSON, XML_TEXT, XML_ATTRIBUTE, MULTIPART_VALUE, MULTIPART_FILENAME, COOKIE, HEADER,
        PATH_SEGMENT, RAW_RANGE
    }

    /** Advisory: tools should leave {@link #DO_NOT_MUTATE} points alone unless the user explicitly opts in. */
    public enum Safety { SAFE, DO_NOT_MUTATE }

    /**
     * Byte range {@code [start, end)} in the raw request, and its structural path. {@code emptyPrefix} is written
     * before the value when the range is empty (a query parameter without {@code =} gets {@code "="}).
     */
    public record Location(int start, int end, String path, String emptyPrefix) {
        public Location {
            if (start < 0 || end < start) {
                throw new IllegalArgumentException("bad range " + start + ".." + end);
            }
            path = path == null ? "" : path;
            emptyPrefix = emptyPrefix == null ? "" : emptyPrefix;
        }
    }

    public InsertionPoint {
        name = name == null ? "" : name;
        originalValue = originalValue == null ? "" : originalValue;
        safety = safety == null ? Safety.SAFE : safety;
        safetyReason = safetyReason == null ? "" : safetyReason;
    }

    public boolean mutable() {
        return safety == Safety.SAFE;
    }

    /**
     * How a new value is written into the range. Every encoder keeps the value inside its own syntax; for the two
     * kinds an encoder alone cannot do that for, {@code InsertionPoints.withValue} finishes the job (a multipart
     * value has its part delimiter broken up, an XML value is written in the document's declared charset).
     */
    public enum Encoder {
        /** application/x-www-form-urlencoded (UTF-8, space as '+'), the same encoding the scanner always used. */
        URL_FORM,
        /** Percent-encoding for one path segment ('/' is encoded too). */
        URL_PATH,
        /** A JSON string token, quotes included. */
        JSON_STRING,
        /** A JSON number/true/false/null token; anything else becomes a JSON string. */
        JSON_LITERAL,
        XML_TEXT,
        XML_ATTRIBUTE,
        /** Inside a CDATA section; "]]>" is split so the section cannot be closed early. */
        XML_CDATA,
        /** A header value: CR and LF become spaces so no header can be injected. */
        HEADER,
        /** A cookie value: ';', CR and LF are percent-encoded. */
        COOKIE,
        /** Multipart field content, raw UTF-8 (the part delimiter inside a value is broken up by withValue). */
        MULTIPART,
        /** A quoted multipart filename: '"' is percent-encoded, CR/LF removed. */
        MULTIPART_FILENAME,
        /** Raw UTF-8 bytes, no escaping (the raw-range fallback). */
        NONE;

        private static final Pattern JSON_NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?");

        public byte[] encode(String value) {
            String v = value == null ? "" : value;
            return switch (this) {
                case URL_FORM -> URLEncoder.encode(v, StandardCharsets.UTF_8).getBytes(StandardCharsets.US_ASCII);
                case URL_PATH -> pathEncode(v);
                case JSON_STRING -> jsonString(v);
                case JSON_LITERAL -> JSON_NUMBER.matcher(v).matches() || v.equals("true") || v.equals("false") || v.equals("null")
                        ? v.getBytes(StandardCharsets.US_ASCII) : jsonString(v);
                case XML_TEXT -> utf8(v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"));
                case XML_ATTRIBUTE -> utf8(v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        .replace("\"", "&quot;").replace("'", "&apos;"));
                case XML_CDATA -> utf8(v.replace("]]>", "]]]]><![CDATA[>"));
                case HEADER -> utf8(v.replace('\r', ' ').replace('\n', ' '));
                case COOKIE -> utf8(v.replace(";", "%3B").replace("\r", "%0D").replace("\n", "%0A"));
                case MULTIPART, NONE -> utf8(v);
                case MULTIPART_FILENAME -> utf8(v.replace("\"", "%22").replace("\r", "").replace("\n", ""));
            };
        }

        private static byte[] utf8(String s) {
            return s.getBytes(StandardCharsets.UTF_8);
        }

        private static byte[] jsonString(String v) {
            StringBuilder sb = new StringBuilder(v.length() + 2).append('"');
            for (int i = 0; i < v.length(); i++) {
                char c = v.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    case '\b' -> sb.append("\\b");
                    case '\f' -> sb.append("\\f");
                    default -> {
                        if (c < 0x20) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
            return utf8(sb.append('"').toString());
        }

        private static byte[] pathEncode(String v) {
            StringBuilder sb = new StringBuilder();
            for (byte b : v.getBytes(StandardCharsets.UTF_8)) {
                int c = b & 0xff;
                boolean keep = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || "-._~!$&'()*+,;=:@".indexOf(c) >= 0;
                if (keep) {
                    sb.append((char) c);
                } else {
                    sb.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                            .append(Character.toUpperCase(Character.forDigit(c & 15, 16)));
                }
            }
            return sb.toString().getBytes(StandardCharsets.US_ASCII);
        }
    }
}
