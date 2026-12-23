package com.harpoon.core;

import io.netty.buffer.Unpooled;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Parses the safe, single-request subset of curl that Harpoon's own cURL export and browsers' "Copy as cURL (bash)"
 * produce. Shell quoting follows POSIX ({@code '...'}, {@code "..."}, {@code \}) plus bash's {@code $'...'}; nothing
 * is expanded or executed and no file is read.
 */
public final class CurlCommandParser {

    private static final int MAX_COMMAND_CHARS = 400_000;

    public record Header(String name, String value) {
    }

    /** The request data needed to create a Requester {@link Entry}. */
    public record Parsed(String method, String host, int port, boolean tls, String path,
                         List<Header> headers, byte[] body, byte[] request, List<String> ignoredFlags) {
        public Parsed {
            headers = List.copyOf(headers);
            body = body == null ? new byte[0] : body.clone();
            request = request == null ? new byte[0] : request.clone();
            ignoredFlags = List.copyOf(ignoredFlags);
        }

        @Override
        public byte[] body() {
            return body.clone();
        }

        @Override
        public byte[] request() {
            return request.clone();
        }

        public Entry toEntry() {
            return new Entry(0, System.currentTimeMillis(), tls, host, port, method, path, 0,
                    request, null, 0);
        }

        public String ignoredMessage() {
            if (ignoredFlags.isEmpty()) {
                return "";
            }
            return ignoredFlags.stream().map(flag -> "ignored: " + flag).reduce((a, b) -> a + "\n" + b).orElse("");
        }
    }

    private record Token(String value, int position) {
    }

    /**
     * Options that only change curl's own transport, output or verbosity, never the request in the editor: they
     * are accepted silently. Everything else that is not understood is reported as ignored.
     */
    private static final Set<String> NO_OP = Set.of(
            "-i", "--include", "-s", "--silent", "-S", "--show-error", "-k", "--insecure", "-L", "--location",
            "--location-trusted", "--http1.0", "--http1.1", "--http2", "--http2-prior-knowledge", "--http3",
            "-g", "--globoff", "--path-as-is", "-v", "--verbose", "-f", "--fail", "--fail-with-body",
            "-N", "--no-buffer", "-#", "--progress-bar", "--no-progress-meter", "-q", "--disable",
            "-O", "--remote-name", "-J", "--remote-header-name", "-R", "--remote-time", "--create-dirs",
            "--no-keepalive", "--tcp-nodelay", "--raw", "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2",
            "--tlsv1.3", "--ssl-no-revoke", "-Z", "--parallel", "-4", "--ipv4", "-6", "--ipv6",
            "--retry-all-errors", "--retry-connrefused",
            "-o", "--output", "--output-dir", "-m", "--max-time", "--connect-timeout", "-w", "--write-out",
            "-D", "--dump-header", "-c", "--cookie-jar", "--retry", "--retry-delay", "--retry-max-time",
            "--max-redirs", "--limit-rate", "--stderr", "--trace", "--trace-ascii", "-y", "--speed-time",
            "-Y", "--speed-limit", "--keepalive-time", "--expect100-timeout", "--tls-max", "--max-filesize",
            "--happy-eyeballs-timeout-ms");

    /**
     * Options that take a value: the next argument, the rest of a short-option group ({@code -XPOST},
     * {@code -sXPOST}) or the part after '=' ({@code --request=POST}). Any other option takes none, so an option
     * Harpoon does not know never swallows the URL that follows it.
     */
    private static final Set<String> TAKES_VALUE = Set.of(
            "-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
            "-u", "--user", "-b", "--cookie", "--url", "-A", "--user-agent", "-e", "--referer",
            "-F", "--form", "--form-string", "--data-urlencode", "--json", "-T", "--upload-file", "-K", "--config",
            "-x", "--proxy", "-U", "--proxy-user", "--proxy-header", "--preproxy", "--noproxy", "--resolve",
            "--connect-to", "--url-query", "--variable", "-E", "--cert", "--key", "--cacert", "--capath",
            "--cert-type", "--key-type", "--pass", "--ciphers", "--crlfile", "--pubkey", "--hostpubmd5",
            "--interface", "--local-port", "--dns-servers", "--doh-url", "--unix-socket", "--abstract-unix-socket",
            "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "-r", "--range", "-z", "--time-cond",
            "-C", "--continue-at", "--oauth2-bearer", "--aws-sigv4", "--service-name", "--sasl-authzid",
            "--login-options", "--krb", "-Q", "--quote", "-t", "--telnet-option", "-P", "--ftp-port",
            "--mail-from", "--mail-rcpt", "--proto", "--proto-redir", "--proto-default",
            "-o", "--output", "--output-dir", "-m", "--max-time", "--connect-timeout", "-w", "--write-out",
            "-D", "--dump-header", "-c", "--cookie-jar", "--retry", "--retry-delay", "--retry-max-time",
            "--max-redirs", "--limit-rate", "--stderr", "--trace", "--trace-ascii", "-y", "--speed-time",
            "-Y", "--speed-limit", "--keepalive-time", "--expect100-timeout", "--tls-max", "--max-filesize",
            "--happy-eyeballs-timeout-ms");

    private CurlCommandParser() {
    }

    /** Parses one shell-like curl command without executing shell expansion or file input. */
    public static Parsed parse(String command) {
        if (command == null || command.isBlank()) {
            throw new IllegalArgumentException("cURL command is empty");
        }
        if (command.length() > MAX_COMMAND_CHARS) {
            throw new IllegalArgumentException("cURL command is too large (maximum 400000 characters)");
        }

        // Harpoon's own export may start with "# ..." comment lines. Possessive, so many of them need no deep stack.
        List<Token> tokens = tokenize(command.replaceFirst("\\A(?:\\s*+#[^\\n]*+\\n)++", ""));
        if (tokens.isEmpty() || !isCurlCommand(tokens.get(0).value())) {
            throw new IllegalArgumentException("Input must start with curl");
        }

        Builder request = new Builder();
        boolean optionsEnded = false;
        for (int i = 1; i < tokens.size(); i++) {
            String token = tokens.get(i).value();
            if (optionsEnded || !token.startsWith("-") || "-".equals(token)) {
                request.url = addUrl(request.url, token);
                continue;
            }
            if ("--".equals(token)) {
                optionsEnded = true;
                continue;
            }
            if (token.startsWith("--")) {
                int eq = token.indexOf('=');
                String flag = eq > 0 ? token.substring(0, eq) : token;
                String value = eq > 0 ? token.substring(eq + 1) : null;
                if (value == null && TAKES_VALUE.contains(flag)) {
                    value = argument(tokens, i++, flag);
                }
                request.apply(flag, value);
                continue;
            }
            // One or more short options: "-s", "-sS", "-XPOST", "-sXPOST", "-H'Name: value'". The first one that
            // takes a value gets the rest of the group, or the next argument.
            for (int j = 1; j < token.length(); j++) {
                String flag = "-" + token.charAt(j);
                if (TAKES_VALUE.contains(flag)) {
                    request.apply(flag, j + 1 < token.length() ? token.substring(j + 1) : argument(tokens, i++, flag));
                    break;
                }
                request.apply(flag, null);
            }
        }
        return request.build();
    }

    /** What the options say about the request, collected in order and turned into a {@link Parsed} at the end. */
    private static final class Builder {
        String method;
        String url;
        String user;
        String agent;
        String referer;
        final List<Header> headers = new ArrayList<>();
        final List<String> data = new ArrayList<>();
        final List<String> ignored = new ArrayList<>();
        boolean hasFormData;
        boolean hasData;
        boolean compressed;
        boolean head;
        boolean get;
        boolean noContentType;

        void apply(String flag, String value) {
            switch (flag) {
                case "-X", "--request" -> method = requireTokenValue(flag, value).toUpperCase(Locale.ROOT);
                case "-H", "--header" -> {
                    // curl's "Name:" removes a header it would add itself; only Content-Type is added here unasked.
                    if ("content-type:".equalsIgnoreCase(value.trim())) {
                        noContentType = true;
                    } else {
                        headers.add(parseHeader(value));
                    }
                }
                case "-d", "--data", "--data-ascii", "--data-raw", "--data-binary" -> {
                    // curl reads "@name" as a file for every data option except --data-raw.
                    if (!"--data-raw".equals(flag) && value.startsWith("@")) {
                        throw new IllegalArgumentException("File input for " + flag
                                + " is unsupported; paste the body literally (or use --data-raw for a literal '@')");
                    }
                    if (!"--data-binary".equals(flag)) {
                        hasFormData = true;
                    }
                    data.add(value);
                    hasData = true;
                }
                case "-u", "--user" -> user = requireTokenValue(flag, value);
                case "-b", "--cookie" -> {
                    if (!value.isEmpty()) {
                        addOrAppendHeader(headers, "Cookie", value);
                    }
                }
                case "-A", "--user-agent" -> agent = value;
                case "-e", "--referer" -> referer = value.endsWith(";auto") ? value.substring(0, value.length() - 5) : value;
                case "--url" -> url = addUrl(url, value);
                case "--compressed" -> compressed = true;
                case "-I", "--head" -> head = true;
                case "-G", "--get" -> get = true;
                default -> {
                    if (!NO_OP.contains(flag)) {
                        ignored.add(canonicalIgnoredFlag(flag));
                    }
                }
            }
        }

        Parsed build() {
            if (url == null || url.isBlank()) {
                throw new IllegalArgumentException("cURL command does not contain a URL");
            }
            URI uri = parseHttpUri(url);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                host = authorityHost(uri);
            }
            if (host == null || host.isBlank()) {
                throw new IllegalArgumentException("URL has no host: " + url);
            }
            boolean tls = "https".equalsIgnoreCase(uri.getScheme());
            int explicitPort = explicitPort(uri);
            int port = explicitPort >= 0 ? explicitPort : (tls ? 443 : 80);
            String path = pathAndQuery(url);
            if (get && hasData) {
                // -G: the data goes into the query string of a GET, joined with '&' as curl does.
                path += (path.indexOf('?') >= 0 ? "&" : "?") + String.join("&", data);
            }

            if (method == null || method.isBlank()) {
                method = head ? "HEAD" : get ? "GET" : hasData ? "POST" : "GET";
            }
            byte[] body = get ? new byte[0] : bodyBytes(data, hasFormData);
            addOrAppendHeader(headers, "Host", hostHeader(host, explicitPort));
            if (user != null) {
                setHeader(headers, "Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        user.getBytes(StandardCharsets.UTF_8)));
            }
            if (agent != null && !agent.isEmpty() && !hasHeader(headers, "User-Agent")) {
                headers.add(new Header("User-Agent", agent));
            }
            if (referer != null && !referer.isEmpty() && !hasHeader(headers, "Referer")) {
                headers.add(new Header("Referer", referer));
            }
            if (hasFormData && !get && !noContentType && !hasHeader(headers, "Content-Type")) {
                headers.add(new Header("Content-Type", "application/x-www-form-urlencoded"));
            }
            if (compressed && !hasHeader(headers, "Accept-Encoding")) {
                headers.add(new Header("Accept-Encoding", "gzip"));
            }
            if ((body.length > 0 || hasData && !get) && !hasHeader(headers, "Content-Length")) {
                headers.add(new Header("Content-Length", Integer.toString(body.length)));
            }

            byte[] request = toWire(method, path, headers, body);
            return new Parsed(method, host, port, tls, path, headers, body, request, ignored);
        }
    }

    /**
     * Netty validates the method and every header name and value (no CR/LF); the head is written as UTF-8, which is
     * what curl sends when the command comes from a UTF-8 terminal. A deliberately wrong Content-Length the user
     * typed is kept as it is.
     */
    private static byte[] toWire(String method, String path, List<Header> headers, byte[] body) {
        DefaultFullHttpRequest request = new DefaultFullHttpRequest(
                HttpVersion.HTTP_1_1, HttpMethod.valueOf(method), path, Unpooled.EMPTY_BUFFER);
        try {
            StringBuilder head = new StringBuilder();
            head.append(request.method().name()).append(' ').append(request.uri()).append(' ')
                    .append(request.protocolVersion().text()).append("\r\n");
            for (Header header : headers) {
                request.headers().add(header.name(), header.value());   // validation
                head.append(header.name()).append(": ").append(header.value()).append("\r\n");
            }
            head.append("\r\n");
            byte[] h = head.toString().getBytes(StandardCharsets.UTF_8);
            byte[] out = java.util.Arrays.copyOf(h, h.length + body.length);
            System.arraycopy(body, 0, out, h.length, body.length);
            return out;
        } finally {
            request.release();
        }
    }

    private static byte[] bodyBytes(List<String> parts, boolean formData) {
        if (parts.isEmpty()) {
            return new byte[0];
        }
        String separator = formData ? "&" : "";
        return String.join(separator, parts).getBytes(StandardCharsets.UTF_8);
    }

    private static URI parseHttpUri(String value) {
        try {
            // Only scheme and authority go through URI: it refuses characters that browsers leave unescaped in a
            // path or query, such as | { } ^ and a bare %.
            int pathStart = pathStart(value);
            if (value.chars().anyMatch(c -> c <= ' ' || c == 0x7F)) {
                throw new IllegalArgumentException("Whitespace in URL");
            }
            URI uri = URI.create(value.substring(0, pathStart));
            if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))) {
                throw new IllegalArgumentException("Only http:// and https:// URLs are supported");
            }
            if (uri.getRawAuthority() == null || uri.getRawAuthority().isBlank()) {
                throw new IllegalArgumentException("URL has no authority: " + value);
            }
            return uri;
        } catch (IllegalArgumentException e) {
            if (e.getMessage() != null && (e.getMessage().contains("Only http") || e.getMessage().contains("no authority"))) {
                throw e;
            }
            throw new IllegalArgumentException("Malformed URL: " + value, e);
        }
    }

    /** Where the path, query or fragment begins: the first '/', '?' or '#' after "scheme://". */
    private static int pathStart(String url) {
        int scheme = url.indexOf("://");
        int i = scheme < 0 ? 0 : scheme + 3;
        while (i < url.length() && "/?#".indexOf(url.charAt(i)) < 0) {
            i++;
        }
        return i;
    }

    /** The request target exactly as typed, without the fragment. */
    private static String pathAndQuery(String url) {
        int fragment = url.indexOf('#');
        String target = url.substring(pathStart(url), fragment < 0 ? url.length() : fragment);
        return target.startsWith("/") ? target : "/" + target;
    }

    private static String authorityHost(URI uri) {
        String authority = uri.getRawAuthority();
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            return close > 0 ? authority.substring(1, close) : authority;
        }
        int colon = authority.lastIndexOf(':');
        return colon > 0 && authority.indexOf(':') == colon ? authority.substring(0, colon) : authority;
    }

    /** The port in the URL or -1. URI gives none for a host it does not accept, such as one with an underscore. */
    private static int explicitPort(URI uri) {
        if (uri.getHost() != null) {
            return uri.getPort();
        }
        String authority = uri.getRawAuthority();
        String port = authority.substring(authority.lastIndexOf(':') + 1);
        if (authority.indexOf(':', authority.lastIndexOf('@') + 1) < 0 || port.isEmpty()) {
            return -1;
        }
        if (!port.matches("[0-9]{1,5}") || Integer.parseInt(port) > 65535) {
            throw new IllegalArgumentException("Invalid port in URL: " + port);
        }
        return Integer.parseInt(port);
    }

    private static String hostHeader(String host, int port) {
        String displayHost = host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host;
        return port >= 0 ? displayHost + ":" + port : displayHost;
    }

    private static String addUrl(String current, String value) {
        if (current != null) {
            throw new IllegalArgumentException("Multiple URLs or commands are unsupported");
        }
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("URL is empty");
        }
        return value;
    }

    private static Header parseHeader(String value) {
        int colon = value == null ? -1 : value.indexOf(':');
        if (colon < 0 && value != null && value.length() > 1 && value.endsWith(";")) {
            return new Header(value.substring(0, value.length() - 1).trim(), "");   // curl's form for an empty value
        }
        if (colon <= 0) {
            throw new IllegalArgumentException("Malformed header (expected Name: value): " + value);
        }
        return new Header(value.substring(0, colon).trim(), value.substring(colon + 1).trim());
    }

    private static void addOrAppendHeader(List<Header> headers, String name, String value) {
        for (int i = 0; i < headers.size(); i++) {
            Header existing = headers.get(i);
            if (existing.name().equalsIgnoreCase(name)) {
                if ("Cookie".equalsIgnoreCase(name) && !existing.value().isBlank() && !value.isBlank()) {
                    headers.set(i, new Header(existing.name(), existing.value() + "; " + value));
                }
                return;
            }
        }
        headers.add(new Header(name, value));
    }

    private static void setHeader(List<Header> headers, String name, String value) {
        headers.removeIf(h -> h.name().equalsIgnoreCase(name));
        headers.add(new Header(name, value));
    }

    private static boolean hasHeader(List<Header> headers, String name) {
        return headers.stream().anyMatch(h -> h.name().equalsIgnoreCase(name));
    }

    private static String requireTokenValue(String flag, String value) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return value;
    }

    /** The argument after the option at {@code index}; it may be empty, as in {@code --data-raw ''}. */
    private static String argument(List<Token> tokens, int index, String flag) {
        if (index + 1 >= tokens.size()) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return tokens.get(index + 1).value();
    }

    private static boolean isCurlCommand(String value) {
        return "curl".equalsIgnoreCase(value) || "curl.exe".equalsIgnoreCase(value);
    }

    private static String canonicalIgnoredFlag(String flag) {
        return switch (flag) {
            case "-F" -> "--form";
            case "-T" -> "--upload-file";
            case "-K" -> "--config";
            case "-x" -> "--proxy";
            default -> flag;
        };
    }

    private static List<Token> tokenize(String input) {
        List<Token> tokens = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        // \xHH / octal bytes of a $'...' string, read together so a UTF-8 sequence stays one character.
        java.io.ByteArrayOutputStream ansiBytes = new java.io.ByteArrayOutputStream();
        int tokenStart = -1;
        char quote = 0;   // '\'' or '"', or '$' inside $'...'
        boolean escaped = false;
        int n = input.length();
        for (int i = 0; i < n; i++) {
            char c = input.charAt(i);
            if (escaped) {
                if (c != '\n' && c != '\r') {
                    current.append(c);
                } else if (current.length() == 0) {
                    // A backslash-newline is shell line continuation, not an empty argument.
                    tokenStart = -1;
                }
                if (c == '\r' && i + 1 < n && input.charAt(i + 1) == '\n') {
                    i++;    // a Windows line break is one line break
                }
                escaped = false;
                continue;
            }
            if (quote == '\'') {
                if (c == '\'') {
                    quote = 0;
                } else {
                    current.append(c);
                }
                continue;
            }
            if (quote == '"') {
                if (c == '"') {
                    quote = 0;
                } else if (c == '\\' && i + 1 < n) {
                    // POSIX: inside double quotes a backslash escapes only $ ` " \ and a line break. Before any
                    // other character it stays, so "a\tb" keeps its backslash as it does in a shell.
                    char next = input.charAt(i + 1);
                    if (next == '$' || next == '`' || next == '"' || next == '\\') {
                        current.append(next);
                        i++;
                    } else if (next == '\n') {
                        i++;
                    } else if (next == '\r' && i + 2 < n && input.charAt(i + 2) == '\n') {
                        i += 2;
                    } else {
                        current.append(c);
                    }
                } else {
                    current.append(c);
                }
                continue;
            }
            if (quote == '$') {
                if (c == '\\' && i + 1 < n) {
                    int[] octet = ansiByteEscape(input, i + 1);
                    if (octet != null) {
                        ansiBytes.write(octet[0]);
                        i = octet[1];
                        continue;
                    }
                    flushAnsiBytes(ansiBytes, current);
                    i = ansiEscape(input, i + 1, current);
                    continue;
                }
                flushAnsiBytes(ansiBytes, current);
                if (c == '\'') {
                    quote = 0;
                } else {
                    current.append(c);
                }
                continue;
            }
            if (c == '$' && i + 1 < n && (input.charAt(i + 1) == '\'' || input.charAt(i + 1) == '"')) {
                // $'...' is bash's ANSI-C quoting (browsers' "Copy as cURL" uses it); $"..." reads as "...".
                if (tokenStart < 0) {
                    tokenStart = i;
                }
                quote = input.charAt(i + 1) == '\'' ? '$' : '"';
                i++;
            } else if (c == '\'' || c == '"') {
                if (tokenStart < 0) {
                    tokenStart = i;
                }
                quote = c;
            } else if (c == '\\') {
                if (tokenStart < 0) {
                    tokenStart = i;
                }
                escaped = true;
            } else if (Character.isWhitespace(c)) {
                if (current.length() > 0 || tokenStart >= 0) {
                    tokens.add(new Token(current.toString(), tokenStart));
                    current.setLength(0);
                    tokenStart = -1;
                }
            } else {
                if (tokenStart < 0) {
                    tokenStart = i;
                }
                current.append(c);
            }
        }
        if (quote != 0) {
            throw new IllegalArgumentException("Malformed cURL command: unmatched quote");
        }
        if (escaped) {
            throw new IllegalArgumentException("Malformed cURL command: trailing escape");
        }
        if (current.length() > 0 || tokenStart >= 0) {
            tokens.add(new Token(current.toString(), tokenStart));
        }
        return Collections.unmodifiableList(tokens);
    }

    /**
     * {@code \xHH} (one or two hex digits) or octal {@code \NNN} in {@code $'...'}, {@code at} being just after the
     * backslash: {@code {byte value, last index}}, or {@code null} when it is another escape.
     */
    private static int[] ansiByteEscape(String s, int at) {
        char e = s.charAt(at);
        if (e == 'x') {
            int end = at + 1;
            while (end < s.length() && end - at <= 2 && hexDigit(s.charAt(end)) >= 0) {
                end++;
            }
            return end == at + 1 ? null : new int[] {Integer.parseInt(s.substring(at + 1, end), 16), end - 1};
        }
        if (e >= '0' && e <= '7') {
            int end = at;
            while (end < s.length() && end - at < 3 && s.charAt(end) >= '0' && s.charAt(end) <= '7') {
                end++;
            }
            return new int[] {Integer.parseInt(s.substring(at, end), 8) & 0xFF, end - 1};
        }
        return null;
    }

    /**
     * Bytes from {@code \xHH} / octal escapes: read as UTF-8 when they form valid UTF-8 ({@code \xC3\xA9} is "é"),
     * otherwise each byte is the character with that code (Firefox writes {@code \xe9} for "é").
     */
    private static void flushAnsiBytes(java.io.ByteArrayOutputStream bytes, StringBuilder out) {
        if (bytes.size() == 0) {
            return;
        }
        byte[] b = bytes.toByteArray();
        bytes.reset();
        try {
            out.append(StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(b)));
        } catch (java.nio.charset.CharacterCodingException e) {
            for (byte x : b) {
                out.append((char) (x & 0xFF));
            }
        }
    }

    /** Any other {@code $'...'} escape, {@code at} being just after the backslash; returns the last index consumed. */
    private static int ansiEscape(String s, int at, StringBuilder out) {
        char e = s.charAt(at);
        switch (e) {
            case 'n' -> out.append('\n');
            case 'r' -> out.append('\r');
            case 't' -> out.append('\t');
            case 'a' -> out.append((char) 0x07);
            case 'b' -> out.append('\b');
            case 'e', 'E' -> out.append((char) 0x1B);
            case 'f' -> out.append('\f');
            case 'v' -> out.append((char) 0x0B);
            case '\\', '\'', '"', '?' -> out.append(e);
            case 'u', 'U' -> {
                int max = e == 'u' ? 4 : 8;
                int end = at + 1;
                while (end < s.length() && end - at <= max && hexDigit(s.charAt(end)) >= 0) {
                    end++;
                }
                long cp = end == at + 1 ? -1 : Long.parseLong(s.substring(at + 1, end), 16);
                if (cp < 0 || cp > Character.MAX_CODE_POINT) {
                    out.append('\\').append(s, at, end);   // not a usable escape: kept as written
                } else {
                    out.appendCodePoint((int) cp);
                }
                return end - 1;
            }
            default -> out.append('\\').append(e);   // unknown escape: kept as written, as bash does
        }
        return at;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
