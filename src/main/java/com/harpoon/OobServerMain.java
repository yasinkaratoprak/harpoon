package com.harpoon;

import com.harpoon.core.OobServer;
import com.harpoon.core.OobTls;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Entry point of the headless OOB collector that runs on the user's own VPS, without JavaFX.
 * The desktop app connects to it from Config &gt; OOB &gt; Remote through
 * {@code com.harpoon.core.RemoteOobClient}.
 *
 * <p>Usage:
 * <pre>
 *   HARPOON_OOB_API_KEY=... java -jar harpoon-oob-collector.jar \
 *       &lt;baseDomain&gt; &lt;dnsPort&gt; &lt;httpPort&gt; &lt;publicIp&gt; [options]
 * </pre>
 *
 * <p>The API key is read from the {@code HARPOON_OOB_API_KEY} environment variable or from a file
 * given with {@code --api-key-file}, never from the command line, where other users of the host
 * could read it with {@code ps} and where it would end up in shell history. The bearer-protected
 * {@code /api/*} endpoints are served over HTTPS on their own port ({@code --api-port}, default
 * 8443) with a self-signed certificate whose SHA-256 fingerprint is printed at start-up and pinned
 * by the desktop client (SR-02). The callback port keeps answering {@code /oob/<token>} over plain
 * HTTP, because that is what targets call.
 *
 * <p>Binding ports below 1024 (53, 80) needs root or {@code CAP_NET_BIND_SERVICE}; the README's
 * systemd example grants the capability to a normal user. Run this class with {@code -cp
 * harpoon.jar com.harpoon.OobServerMain} or as {@code java -jar harpoon-oob-collector.jar}: the
 * main {@code harpoon.jar} manifest starts the JavaFX desktop app instead.
 */
public final class OobServerMain {

    /** Environment variable that holds the API key. */
    public static final String API_KEY_ENV = "HARPOON_OOB_API_KEY";
    static final int DEFAULT_API_PORT = 8443;

    private OobServerMain() {
    }

    /** Parsed command line. */
    record Options(String baseDomain, int dnsPort, int httpPort, String publicIp, String apiKey,
                   int apiPort, Path tlsDir, boolean plainApi, List<String> warnings) {
    }

    /** Raised for a command line that cannot be used; the message is shown to the user. */
    static final class UsageException extends Exception {
        UsageException(String message) {
            super(message);
        }
    }

    static String usage() {
        return """
                Usage: OobServerMain <baseDomain> <dnsPort> <httpPort> <publicIp> [options]

                The API key is read from the HARPOON_OOB_API_KEY environment variable,
                or from --api-key-file. Generate one with: openssl rand -hex 24

                Options:
                  --api-key-file <file>  read the API key from this file (first line)
                  --api-port <port>      HTTPS port for the /api/* endpoints (default 8443)
                  --tls-dir <dir>        where the API's self-signed key and certificate are kept
                                         (default ~/.harpoon-oob)
                  --plain-api            serve /api/* over plain HTTP on <httpPort> instead of
                                         HTTPS (sends the API key in clear text; not recommended)

                See README > "Standalone Remote OOB Collector" for the full setup.""";
    }

    static Options parse(String[] args, Map<String, String> env) throws UsageException {
        List<String> positional = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        String keyFile = null;
        Integer apiPort = null;
        Path tlsDir = null;
        boolean plainApi = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--api-key-file" -> keyFile = value(args, ++i, a);
                case "--api-port" -> apiPort = port(value(args, ++i, a), "--api-port");
                case "--tls-dir" -> tlsDir = Path.of(value(args, ++i, a));
                case "--plain-api" -> plainApi = true;
                case "-h", "--help" -> throw new UsageException("");
                default -> {
                    if (a.startsWith("--")) {
                        throw new UsageException("Unknown option: " + a);
                    }
                    positional.add(a);
                }
            }
        }
        if (positional.size() < 4 || positional.size() > 5) {
            throw new UsageException("Expected <baseDomain> <dnsPort> <httpPort> <publicIp>.");
        }
        String baseDomain = positional.get(0);
        int dnsPort = port(positional.get(1), "dnsPort");
        int httpPort = port(positional.get(2), "httpPort");
        String publicIp = positional.get(3);
        if (!OobServer.isValidIPv4(publicIp)) {
            throw new UsageException("Invalid IPv4 address for publicIp: '" + publicIp
                    + "' (expected dotted-quad IPv4, e.g. 203.0.113.9).");
        }

        String apiKey;
        if (keyFile != null) {
            try {
                apiKey = Files.readString(Path.of(keyFile), StandardCharsets.UTF_8).lines().findFirst().orElse("").trim();
            } catch (IOException e) {
                throw new UsageException("Could not read the API key file " + keyFile + ": " + e.getMessage());
            }
        } else if (env.get(API_KEY_ENV) != null) {
            apiKey = env.get(API_KEY_ENV).trim();
        } else if (positional.size() == 5) {
            apiKey = positional.get(4);
            warnings.add("The API key was given on the command line, where other users can read it with ps and "
                    + "where it stays in shell history. Use the " + API_KEY_ENV + " environment variable or "
                    + "--api-key-file instead; this form will be removed.");
        } else {
            throw new UsageException("No API key: set " + API_KEY_ENV + " or pass --api-key-file.");
        }
        if (apiKey.isBlank()) {
            throw new UsageException("The API key must not be blank; anyone who can reach this host could "
                    + "otherwise read your OOB events.");
        }
        if (apiKey.length() < 16) {
            warnings.add("The API key is shorter than 16 characters; use a long random key (openssl rand -hex 24).");
        }
        if (plainApi && apiPort != null) {
            throw new UsageException("--plain-api and --api-port cannot be used together.");
        }
        if (plainApi) {
            warnings.add("--plain-api: the API key and every collected interaction travel in clear text. "
                    + "Only use this behind a TLS-terminating reverse proxy or on a private network.");
        }
        int api = apiPort != null ? apiPort : DEFAULT_API_PORT;
        if (!plainApi && api == httpPort) {
            throw new UsageException("--api-port must differ from httpPort (" + httpPort + ").");
        }
        if (tlsDir == null) {
            tlsDir = Path.of(System.getProperty("user.home"), ".harpoon-oob");
        }
        return new Options(baseDomain, dnsPort, httpPort, publicIp, apiKey, api, tlsDir, plainApi, List.copyOf(warnings));
    }

    private static String value(String[] args, int i, String option) throws UsageException {
        if (i >= args.length) {
            throw new UsageException(option + " needs a value.");
        }
        return args[i];
    }

    private static int port(String s, String what) throws UsageException {
        int p;
        try {
            p = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            throw new UsageException("Invalid " + what + ": '" + s + "' (expected an integer 0..65535).");
        }
        if (p < 0 || p > 65535) {
            throw new UsageException(what + " out of range (0..65535): " + p);
        }
        return p;
    }

    public static void main(String[] args) throws Exception {
        Options o;
        try {
            o = parse(args, System.getenv());
        } catch (UsageException e) {
            if (!e.getMessage().isEmpty()) {
                System.err.println(e.getMessage());
                System.err.println();
            }
            System.err.println(usage());
            System.exit(e.getMessage().isEmpty() ? 0 : 2);
            return;
        }
        for (String w : o.warnings()) {
            System.err.println("WARNING: " + w);
        }

        OobServer server = new OobServer(o.baseDomain(), o.dnsPort(), o.httpPort(), o.publicIp());
        server.enableRemoteApi(o.apiKey());
        String fingerprint = null;
        if (!o.plainApi()) {
            OobTls.ServerIdentity id = OobTls.loadOrCreateServerIdentity(o.tlsDir(), List.of(o.publicIp(), o.baseDomain()));
            server.enableApiTls(o.apiPort(), id.context());
            fingerprint = id.fingerprint();
        }
        server.start();
        printBanner(System.out, o, fingerprint);

        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "harpoon-oob-shutdown"));
        Thread.currentThread().join();
    }

    static void printBanner(PrintStream out, Options o, String fingerprint) {
        out.println("Harpoon OOB collector running:");
        out.println("  DNS   0.0.0.0:" + o.dnsPort() + "  answers *." + o.baseDomain() + " with " + o.publicIp());
        out.println("  HTTP  0.0.0.0:" + o.httpPort() + "  catch-all /oob/<token>");
        if (fingerprint != null) {
            out.println("  API   https://" + o.publicIp() + ":" + o.apiPort() + "  bearer-protected /api/*");
            out.println();
            out.println("In Harpoon (Config > OOB > Remote) use:");
            out.println("  Collector API URL:        https://" + o.publicIp() + ":" + o.apiPort());
            out.println("  Certificate fingerprint:  " + fingerprint);
        } else {
            out.println("  API   http://" + o.publicIp() + ":" + o.httpPort() + "  bearer-protected /api/* (PLAIN HTTP)");
        }
        out.println();
        out.println("Make sure " + o.baseDomain() + " is NS-delegated to a nameserver A-recorded to " + o.publicIp() + ",");
        out.println("and that this host's firewall allows inbound UDP/" + o.dnsPort() + " and TCP/" + o.httpPort()
                + " from anywhere" + (fingerprint != null ? ", and TCP/" + o.apiPort() + " from your own address." : "."));
    }
}
