package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

/**
 * Map Local / Map Remote / mock response rules for proxied requests, kept in {@value #FILE_NAME} (one rule per line,
 * tab-separated, escaped like rewrite.txt). The first enabled rule matching host, path and method wins.
 *
 * <ul>
 *   <li>{@link Kind#MAP_LOCAL}: the bytes of a file the user picked, no network connection at all;</li>
 *   <li>{@link Kind#MAP_REMOTE}: the same request goes to another scheme/host/port (optionally another path prefix)
 *       while the browser and History keep the original URL; the scope guard checks the new target;</li>
 *   <li>{@link Kind#MOCK_RESPONSE}: a fixed status, headers and body, no network connection.</li>
 * </ul>
 * Responses a rule produced or rerouted carry {@value #RULE_HEADER} so the browser and History both show it.
 */
public final class MapRules {

    private static final System.Logger LOG = System.getLogger(MapRules.class.getName());

    public static final String FILE_NAME = "maplocal.txt";
    public static final String RULE_HEADER = "X-Harpoon-Rule";
    public static final long MAX_LOCAL_FILE = Upstream.MAX_BODY;

    public enum Kind {
        MAP_LOCAL("Map Local"), MAP_REMOTE("Map Remote"), MOCK_RESPONSE("Mock response");
        public final String label;
        Kind(String label) { this.label = label; }
    }

    /**
     * @param hostPattern  glob on the host name ({@code *} = any characters), case-insensitive
     * @param pathPattern  glob on the path without query; blank = any
     * @param method       blank = any method
     * @param file         MAP_LOCAL: absolute path of the file to serve
     * @param targetScheme MAP_REMOTE: http or https; targetPort 0 = the scheme's default
     * @param pathFrom     MAP_REMOTE: path prefix to replace (blank = keep the path)
     * @param headers      MOCK_RESPONSE: header lines; MAP_LOCAL: optional extra headers
     */
    public record Rule(boolean enabled, Kind kind, String name, String hostPattern, String pathPattern, String method,
                       int status, String contentType, String file, String targetScheme, String targetHost, int targetPort,
                       String pathFrom, String pathTo, boolean preserveHost, String headers, String body) {
        public Rule {
            name = name == null ? "" : name.strip();
            hostPattern = hostPattern == null ? "" : hostPattern.strip();
            pathPattern = pathPattern == null ? "" : pathPattern.strip();
            method = method == null ? "" : method.strip().toUpperCase(Locale.ROOT);
            contentType = contentType == null ? "" : contentType.strip();
            file = file == null ? "" : file.strip();
            targetScheme = targetScheme == null || targetScheme.isBlank() ? "https" : targetScheme.strip().toLowerCase(Locale.ROOT);
            targetHost = targetHost == null ? "" : targetHost.strip();
            pathFrom = pathFrom == null ? "" : pathFrom.strip();
            pathTo = pathTo == null ? "" : pathTo.strip();
            headers = headers == null ? "" : headers;
            body = body == null ? "" : body;
            if (kind == null) throw new IllegalArgumentException("Pick a rule kind");
            if (hostPattern.isEmpty()) throw new IllegalArgumentException("A host pattern is required (use * for every host)");
            if (status < 100 || status > 999) status = 200;
            if (kind == Kind.MAP_LOCAL && file.isEmpty()) throw new IllegalArgumentException("Map Local needs a file");
            if (kind == Kind.MAP_REMOTE) {
                if (targetHost.isEmpty() || !targetHost.matches("[A-Za-z0-9._:\\[\\]-]+")) throw new IllegalArgumentException("Map Remote needs a target host");
                if (!targetScheme.equals("http") && !targetScheme.equals("https")) throw new IllegalArgumentException("Target scheme is http or https");
                if (targetPort < 0 || targetPort > 65535) throw new IllegalArgumentException("Invalid target port");
                if (!pathFrom.isEmpty() && !pathFrom.startsWith("/") || !pathTo.isEmpty() && !pathTo.startsWith("/"))
                    throw new IllegalArgumentException("Path prefixes start with /");
            }
            if (headers.lines().anyMatch(l -> !l.isBlank() && (!l.contains(":") || l.indexOf(':') == 0)))
                throw new IllegalArgumentException("Headers are \"Name: value\" lines");
        }

        public boolean matches(String host, String method, String path) {
            if (!enabled) return false;
            if (!this.method.isEmpty() && !this.method.equalsIgnoreCase(method)) return false;
            if (!glob(hostPattern).matcher(host.toLowerCase(Locale.ROOT)).matches()) return false;
            String p = path == null ? "/" : path;
            int q = p.indexOf('?');
            if (q >= 0) p = p.substring(0, q);
            return pathPattern.isEmpty() || glob(pathPattern).matcher(p).matches();
        }

        public String describe() {
            String target = switch (kind) {
                case MAP_LOCAL -> file;
                case MAP_REMOTE -> targetScheme + "://" + targetHost + (targetPort > 0 ? ":" + targetPort : "")
                        + (pathFrom.isEmpty() ? "" : " (" + pathFrom + " → " + (pathTo.isEmpty() ? "/" : pathTo) + ")");
                case MOCK_RESPONSE -> status + " (" + body.length() + " chars)";
            };
            return hostPattern + (pathPattern.isEmpty() ? "" : pathPattern) + " → " + target;
        }
    }

    /** Where a MAP_REMOTE request really goes, and the request bytes to send there. */
    public record Remote(String host, int port, boolean tls, byte[] wire) { }

    private final List<Rule> rules = new CopyOnWriteArrayList<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();

    public static MapRules loadOrCreate(Path file) {
        MapRules m = new MapRules();
        if (file != null && Files.isRegularFile(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (line.isBlank() || line.startsWith("#")) continue;
                    try {
                        m.rules.add(parseLine(line));
                    } catch (RuntimeException ex) {
                        // a damaged line is skipped, the rest still loads
                        LOG.log(System.Logger.Level.WARNING, "Skipped a damaged map rule line in " + file, ex);
                    }
                }
            } catch (IOException ex) {
                // unreadable file: no rules, traffic flows unchanged
                LOG.log(System.Logger.Level.WARNING, "Could not read map rules from " + file, ex);
            }
        }
        return m;
    }

    public List<Rule> rules() {
        return List.copyOf(rules);
    }

    public void setRules(List<Rule> list) {
        rules.clear();
        rules.addAll(list);
        hooks.forEach(Runnable::run);
    }

    public void onChange(Runnable hook) {
        hooks.add(hook);
    }

    public boolean active() {
        return rules.stream().anyMatch(Rule::enabled);
    }

    /** The first enabled rule for this request. */
    public Optional<Rule> match(String host, String method, String path) {
        for (Rule r : rules) if (r.matches(host, method, path)) return Optional.of(r);
        return Optional.empty();
    }

    // ---- what a rule produces ----

    /** MOCK_RESPONSE: status line, the rule's headers, the marker header, a correct Content-Length, the body. */
    public static byte[] mock(Rule r) {
        return response(r.status(), r.headers(), r.contentType(), r.body().getBytes(StandardCharsets.UTF_8), r);
    }

    /** MAP_LOCAL: the file's exact bytes; read it off the event loop. */
    public static byte[] local(Rule r) throws IOException {
        Path file = Path.of(r.file());
        if (!Files.isRegularFile(file)) throw new IOException("Map Local file not found: " + file);
        if (Files.size(file) > MAX_LOCAL_FILE) throw new IOException("Map Local file is larger than 64 MiB");
        String type = r.contentType();
        if (type.isEmpty()) type = guessType(file);
        return response(r.status(), r.headers(), type, Files.readAllBytes(file), r);
    }

    /** MAP_REMOTE: the new target, the path prefix rewritten and (unless preserved) the Host header updated. */
    public static Remote remote(Rule r, byte[] wire) {
        boolean tls = r.targetScheme().equals("https");
        int port = r.targetPort() > 0 ? r.targetPort() : tls ? 443 : 80;
        String text = new String(wire, StandardCharsets.ISO_8859_1);
        int lineEnd = text.indexOf("\r\n");
        if (lineEnd < 0) return new Remote(r.targetHost(), port, tls, wire);
        String[] start = text.substring(0, lineEnd).split(" ", 3);
        String head = text;
        if (start.length == 3 && !r.pathFrom().isEmpty() && start[1].startsWith(r.pathFrom())) {
            String rest = start[1].substring(r.pathFrom().length());
            String to = r.pathTo().isEmpty() ? "/" : r.pathTo();
            String newPath = to.endsWith("/") && rest.startsWith("/") ? to + rest.substring(1)
                    : r.pathFrom().endsWith("/") && !to.endsWith("/") && !rest.isEmpty() && !rest.startsWith("/")
                            && !rest.startsWith("?") ? to + "/" + rest : to + rest;
            if (newPath.isEmpty()) newPath = "/";
            head = start[0] + " " + newPath + " " + start[2] + text.substring(lineEnd);
        }
        if (!r.preserveHost()) {
            String authority = (r.targetHost().contains(":") && !r.targetHost().startsWith("[") ? "[" + r.targetHost() + "]" : r.targetHost())
                    + (port == (tls ? 443 : 80) ? "" : ":" + port);
            head = head.replaceFirst("(?im)^host:[ \\t]*[^\\r\\n]*", java.util.regex.Matcher.quoteReplacement("Host: " + authority));
        }
        return new Remote(r.targetHost(), port, tls, head.getBytes(StandardCharsets.ISO_8859_1));
    }

    /** Adds {@value #RULE_HEADER} right after the status line of a response that a rule rerouted. */
    public static byte[] mark(byte[] response, Rule r) {
        String text = new String(response, StandardCharsets.ISO_8859_1);
        int lineEnd = text.indexOf("\r\n");
        if (lineEnd < 0) return response;
        String marked = text.substring(0, lineEnd + 2) + RULE_HEADER + ": " + label(r) + "\r\n" + text.substring(lineEnd + 2);
        return marked.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String label(Rule r) {
        String name = r.name().replaceAll("[\\r\\n\"]", " ");
        String text = r.kind().label + (name.isEmpty() ? "" : " \"" + name + "\"");
        if (r.kind() == Kind.MAP_REMOTE) text += " -> " + r.targetScheme() + "://" + r.targetHost() + (r.targetPort() > 0 ? ":" + r.targetPort() : "");
        return new String(text.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
    }

    private static byte[] response(int status, String headers, String contentType, byte[] body, Rule r) {
        StringBuilder head = new StringBuilder("HTTP/1.1 ").append(status).append(' ').append(reason(status)).append("\r\n");
        head.append(RULE_HEADER).append(": ").append(label(r)).append("\r\n");
        boolean hasType = false;
        for (String line : headers.lines().toList()) {
            if (line.isBlank()) continue;
            String name = line.substring(0, line.indexOf(':')).strip();
            if (name.equalsIgnoreCase("content-length") || name.equalsIgnoreCase("transfer-encoding")) continue;
            if (name.equalsIgnoreCase("content-type")) hasType = true;
            head.append(new String(line.strip().getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1)).append("\r\n");
        }
        if (!hasType && !contentType.isEmpty()) head.append("Content-Type: ").append(contentType).append("\r\n");
        if (status < 200 || status == 204 || status == 304) {
            // These never have a body (RFC 9112, 6.3): its bytes would be read as the start of the next response.
            return head.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1);
        }
        head.append("Content-Length: ").append(body.length).append("\r\n\r\n");
        byte[] h = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = java.util.Arrays.copyOf(h, h.length + body.length);
        System.arraycopy(body, 0, out, h.length, body.length);
        return out;
    }

    private static String reason(int status) {
        try {
            return io.netty.handler.codec.http.HttpResponseStatus.valueOf(status).reasonPhrase();
        } catch (RuntimeException e) {
            return "Status";
        }
    }

    static String guessType(Path file) {
        String n = file.getFileName().toString().toLowerCase(Locale.ROOT);
        int dot = n.lastIndexOf('.');
        String ext = dot < 0 ? "" : n.substring(dot + 1);
        return switch (ext) {
            case "html", "htm" -> "text/html; charset=utf-8";
            case "js", "mjs" -> "text/javascript; charset=utf-8";
            case "css" -> "text/css; charset=utf-8";
            case "json" -> "application/json";
            case "xml" -> "application/xml";
            case "txt" -> "text/plain; charset=utf-8";
            case "svg" -> "image/svg+xml";
            case "png" -> "image/png";
            case "jpg", "jpeg" -> "image/jpeg";
            case "gif" -> "image/gif";
            case "webp" -> "image/webp";
            case "wasm" -> "application/wasm";
            default -> "application/octet-stream";
        };
    }

    // ---- file format ----

    public void save(Path file) {
        List<String> lines = new ArrayList<>();
        lines.add("# Harpoon Map Local / Map Remote / mock rules: first enabled match wins");
        for (Rule r : rules) {
            lines.add(String.join("\t", List.of(Boolean.toString(r.enabled()), r.kind().name(), esc(r.name()), esc(r.hostPattern()),
                    esc(r.pathPattern()), esc(r.method()), Integer.toString(r.status()), esc(r.contentType()), esc(r.file()),
                    r.targetScheme(), esc(r.targetHost()), Integer.toString(r.targetPort()), esc(r.pathFrom()), esc(r.pathTo()),
                    Boolean.toString(r.preserveHost()), esc(r.headers()), esc(r.body()))));
        }
        try {
            TextLines.write(file, lines);
        } catch (IOException ex) {
            // persistence must not break the proxy
            LOG.log(System.Logger.Level.WARNING, "Could not save map rules to " + file, ex);
        }
    }

    static Rule parseLine(String line) {
        String[] f = line.split("\t", -1);
        if (f.length != 17) throw new IllegalArgumentException("bad rule line");
        return new Rule(Boolean.parseBoolean(f[0]), Kind.valueOf(f[1]), unesc(f[2]), unesc(f[3]), unesc(f[4]), unesc(f[5]),
                Integer.parseInt(f[6]), unesc(f[7]), unesc(f[8]), f[9], unesc(f[10]), Integer.parseInt(f[11]), unesc(f[12]),
                unesc(f[13]), Boolean.parseBoolean(f[14]), unesc(f[15]), unesc(f[16]));
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String unesc(String s) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                out.append(switch (n) { case 't' -> '\t'; case 'n' -> '\n'; case 'r' -> '\r'; default -> n; });
            } else out.append(c);
        }
        return out.toString();
    }

    private static final java.util.Map<String, Pattern> GLOBS = new java.util.concurrent.ConcurrentHashMap<>();

    private static Pattern glob(String g) {
        if (GLOBS.size() > 4096) GLOBS.clear();
        return GLOBS.computeIfAbsent(g, MapRules::compileGlob);
    }

    private static Pattern compileGlob(String g) {
        StringBuilder re = new StringBuilder();
        for (char c : g.toCharArray()) {
            if (c == '*') re.append(".*");
            else if (c == '?') re.append('.');
            else re.append(Pattern.quote(String.valueOf(c)));
        }
        return Pattern.compile(re.toString(), Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    }
}
