package com.harpoon;

import com.harpoon.core.OobServer;

/**
 * Kullanıcının kendi VPS'inde, JavaFX'siz/başsız çalıştırılacak OOB koleksiyoncusu girişi.
 * Masaüstü Harpoon, Config &gt; OOB Listener sekmesinden "Remote" moduna geçip bu sürecin
 * adresini/API anahtarını girerek {@code com.harpoon.core.RemoteOobClient} üzerinden buna bağlanır.
 *
 * <p>Kurulum adımları için bkz. README &gt; "Remote OOB collector (your own VPS)".
 *
 * <p>Kullanım:
 * <pre>
 *   java -cp harpoon.jar com.harpoon.OobServerMain &lt;baseDomain&gt; &lt;dnsPort&gt; &lt;httpPort&gt; &lt;publicIp&gt; &lt;apiKey&gt;
 * </pre>
 *
 * <p>Örnek (DNS 53'te, HTTP 80'de, VPS'in genel IP'si 203.0.113.9):
 * <pre>
 *   java -cp harpoon.jar com.harpoon.OobServerMain oob.example.com 53 80 203.0.113.9 "$(openssl rand -hex 24)"
 * </pre>
 *
 * <p>53 ve 80 gibi &lt;1024 portlara bağlanmak root ya da {@code CAP_NET_BIND_SERVICE} gerektirir;
 * README'deki systemd örneği bunu normal bir kullanıcıyla, {@code AmbientCapabilities} üzerinden
 * yapar (java'yı root çalıştırmadan). {@code --jar} DEĞİL {@code -cp} ile çalıştırılmalı: jar'ın
 * kendi manifest'i masaüstü {@code Launcher}'ı (JavaFX) hedefler, bu sınıf ise saf JDK'dır ve
 * ekran/JavaFX gerektirmez.
 */
public final class OobServerMain {

    private OobServerMain() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 5) {
            System.err.println("Usage: OobServerMain <baseDomain> <dnsPort> <httpPort> <publicIp> <apiKey>");
            System.err.println("See README > \"Remote OOB collector (your own VPS)\" for the full setup.");
            System.exit(2);
            return;
        }
        String baseDomain = args[0];
        final int dnsPort;
        final int httpPort;
        try {
            dnsPort = Integer.parseInt(args[1]);
            httpPort = Integer.parseInt(args[2]);
        } catch (NumberFormatException e) {
            System.err.println("Invalid port number: dnsPort='" + args[1] + "', httpPort='" + args[2] + "' (expected integer 0..65535).");
            System.err.println("Usage: OobServerMain <baseDomain> <dnsPort> <httpPort> <publicIp> <apiKey>");
            System.exit(2);
            return;
        }
        if (dnsPort < 0 || dnsPort > 65535 || httpPort < 0 || httpPort > 65535) {
            System.err.println("Port out of range (0..65535): dnsPort=" + dnsPort + ", httpPort=" + httpPort);
            System.exit(2);
            return;
        }
        String publicIp = args[3];
        String apiKey = args[4];

        if (!OobServer.isValidIPv4(publicIp)) {
            System.err.println("Invalid IPv4 address for publicIp: '" + publicIp + "' (expected dotted-quad IPv4, e.g. 203.0.113.9).");
            System.exit(2);
            return;
        }

        if (apiKey.isBlank()) {
            System.err.println("apiKey must not be blank — anyone who can reach this host could otherwise read your OOB events.");
            System.exit(2);
            return;
        }

        OobServer server = new OobServer(baseDomain, dnsPort, httpPort, publicIp);
        server.enableRemoteApi(apiKey);
        server.start();

        System.out.println("Harpoon OOB collector running:");
        System.out.println("  DNS  0.0.0.0:" + dnsPort + "  — answers *." + baseDomain + " with " + publicIp);
        System.out.println("  HTTP 0.0.0.0:" + httpPort + " — catch-all /oob/<token>, bearer-protected /api/*");
        System.out.println();
        System.out.println("Make sure " + baseDomain + " is NS-delegated to a nameserver A-recorded to " + publicIp + ",");
        System.out.println("and that this host's firewall allows inbound UDP/" + dnsPort + " and TCP/" + httpPort + " from anywhere.");

        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "harpoon-oob-shutdown"));
        Thread.currentThread().join();
    }
}
