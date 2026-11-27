package com.harpoon.core;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/** Named sessions in a bounded, versioned project JSON file. All I/O belongs on a worker. */
public final class WsSessionStore {
    public static final String FILE_NAME = "ws-sessions.json", BAD_FILE_NAME = FILE_NAME + ".bad";
    public record Document(int version, List<WsSession> sessions) { }
    /** A tolerant read: the sessions that bind, how many did not, and whether the document as a whole is unreadable. */
    public record Loaded(List<WsSession> sessions, int skipped, boolean unreadable) {
        /** What the user should be told about this read, or null when everything was read. */
        public String note() {
            return unreadable ? FILE_NAME + " cannot be read (invalid JSON, too large or unsupported); the next save keeps it as " + BAD_FILE_NAME + " (or the next free .bad.N name) and starts a new file."
                    : skipped > 0 ? skipped + " saved session(s) could not be read (invalid values or unknown fields) and were skipped." : null;
        }
    }
    // Cookie, Set-Cookie and Authorization lines are left to DiagnosticsRedactor, which masks exactly those header lines.
    private static final Pattern SECRET_HEADER = Pattern.compile("(?im)^((?![ \\t]*(?:(?:set-)?cookie|authorization)\\s*:)(?:proxy-authorization|[^:\\r\\n]*(?:token|key|secret|passw|auth|csrf|xsrf|session|cookie|credential|(?<![a-z0-9])sid(?![a-z0-9]))[^:\\r\\n]*):)[^\\r\\n]*");
    private static final Pattern SECRET_JSON_KEY = Pattern.compile("(?i)token|passw|secret|api[_-]?key|authorization|credential|session|sessid|csrf|xsrf|jwt|(?:^|[._-])(?:sid|auth|pwd|pass)(?:$|[._-])");
    private final Path file;
    public WsSessionStore(Path project) { file = project.resolve(FILE_NAME); }
    /** Strict per session (an unknown field or invalid value skips that session only); limits apply to the whole document. */
    public synchronized Loaded read() throws IOException {
        if (!Files.exists(file)) return new Loaded(List.of(), 0, false);
        if (Files.size(file) > Json.MAX_BYTES) return new Loaded(List.of(), 0, true);
        com.fasterxml.jackson.databind.JsonNode root;
        try { root = Json.parse(Files.readAllBytes(file)); } catch (IllegalArgumentException ex) { return new Loaded(List.of(), 0, true); }
        var sessions = root.get("sessions");
        if (!root.isObject() || root.size() != 2 || !root.path("version").isInt() || root.get("version").intValue() != 1 || sessions == null || !sessions.isArray() || sessions.size() > 100)
            return new Loaded(List.of(), 0, true);
        List<WsSession> out = new ArrayList<>(); int skipped = 0;
        for (var node : sessions) {
            try { if (!node.isObject()) throw new IllegalArgumentException(); out.add(Json.parse(Json.write(node).getBytes(StandardCharsets.UTF_8), WsSession.class)); }
            catch (IOException | RuntimeException ex) { skipped++; }
        }
        return new Loaded(List.copyOf(out), skipped, false);
    }
    public synchronized List<WsSession> load() throws Exception {
        Loaded loaded = read();
        if (loaded.unreadable()) throw new IllegalArgumentException("Unsupported or unreadable WebSocket session document");
        return loaded.sessions();
    }
    /** Saving secrets is an explicit UI checkbox; ordinary saves mask recognisable secrets only (binary frames stay as-is). Returns a note for the user or null. */
    public synchronized String save(WsSession session, boolean includeSecrets) throws Exception {
        Loaded current = read();
        List<WsSession> all = new ArrayList<>(current.sessions());
        WsSession value = includeSecrets ? session : redacted(session);
        all.removeIf(s -> s.name().equals(value.name())); all.add(value);
        if (all.size() > 100) throw new IllegalArgumentException("At most 100 saved sessions");
        return write(all, current);
    }
    public synchronized String remove(String name) throws Exception {
        Loaded current = read();
        List<WsSession> all = new ArrayList<>(current.sessions()); all.removeIf(s -> s.name().equals(name));
        return write(all, current);
    }
    /** A rewrite that would drop unreadable content first moves the old file to the first free owner-only .bad name; preserved copies are never overwritten. */
    private String write(List<WsSession> all, Loaded current) throws IOException {
        byte[] json = Json.writePretty(new Document(1, all)).getBytes(StandardCharsets.UTF_8);
        if (json.length > Json.MAX_BYTES) throw new IllegalArgumentException("Saved sessions exceed JSON size limit");
        Files.createDirectories(file.getParent());
        String note = null;
        if (current.unreadable() || current.skipped() > 0) {
            Path bad = null;
            for (int n = 0; bad == null; n++) {
                if (n >= 1000) throw new IllegalArgumentException("Too many preserved " + BAD_FILE_NAME + " copies; move them away first");
                Path candidate = file.resolveSibling(n == 0 ? BAD_FILE_NAME : BAD_FILE_NAME + "." + n);
                try { Files.move(file, candidate); bad = candidate; } catch (FileAlreadyExistsException taken) { }
            }
            try { Files.setPosixFilePermissions(bad, PosixFilePermissions.fromString("rw-------")); } catch (UnsupportedOperationException ignored) { }
            note = (current.unreadable() ? "The unreadable " + FILE_NAME + " was kept as " : current.skipped() + " unreadable session(s) were left out; the previous file was kept as ")
                    + bad.getFileName() + " and a new " + FILE_NAME + " was started.";
        }
        CertAuthority.writePrivate(file, json);
        return note;
    }
    private static WsSession redacted(WsSession session) {
        String handshake = new String(session.handshake(), StandardCharsets.ISO_8859_1);
        int headers = handshake.indexOf('\n') + 1; // the request line stays intact (its query is left to DiagnosticsRedactor)
        handshake = handshake.substring(0, headers) + SECRET_HEADER.matcher(handshake.substring(headers)).replaceAll("$1 [REDACTED]");
        handshake = DiagnosticsRedactor.redact(handshake);
        List<WsSession.Message> messages = session.messages().stream().map(m -> {
            if (!m.opcode().equals("TEXT")) return m;
            return new WsSession.Message(m.opcode(), DiagnosticsRedactor.redact(maskJsonSecrets(new String(m.payload(), StandardCharsets.UTF_8))).getBytes(StandardCharsets.UTF_8), m.delayMillis());
        }).toList();
        return new WsSession(session.name(), session.host(), session.port(), session.tls(), handshake.getBytes(StandardCharsets.ISO_8859_1), messages);
    }
    /**
     * Replaces the string value of every {@code "key": "value"} member whose key looks secret with {@code "[REDACTED]"}.
     * A linear scan rather than a regex (a regex over a long string literal overflows the stack); only whole string
     * literals are replaced, so JSON stays well-formed and other members are untouched. Text around JSON (e.g. a
     * socket.io {@code 42[...]} prefix) is fine.
     */
    static String maskJsonSecrets(String s) {
        StringBuilder out = new StringBuilder(s.length()); int copied = 0;
        for (int i = s.indexOf('"'); i >= 0; ) {
            int end = stringEnd(s, i); if (end < 0) break;
            int colon = end; while (colon < s.length() && Character.isWhitespace(s.charAt(colon))) colon++;
            if (colon < s.length() && s.charAt(colon) == ':') {
                int value = colon + 1; while (value < s.length() && Character.isWhitespace(s.charAt(value))) value++;
                if (value < s.length() && s.charAt(value) == '"') {
                    int valueEnd = stringEnd(s, value); if (valueEnd < 0) break;
                    if (end - i <= 202 && SECRET_JSON_KEY.matcher(s.substring(i + 1, end - 1)).find()) { out.append(s, copied, value).append("\"[REDACTED]\""); copied = valueEnd; }
                    end = valueEnd;
                }
            }
            i = s.indexOf('"', end);
        }
        return out.append(s, copied, s.length()).toString();
    }
    private static int stringEnd(String s, int open) {
        for (int i = open + 1; i < s.length(); i++) { char c = s.charAt(i); if (c == '\\') i++; else if (c == '"') return i + 1; }
        return -1;
    }
}
