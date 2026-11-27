package com.harpoon;

import com.harpoon.core.Macro;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Oturum kurallarının canlı akışta uygulanmasını uçtan uca doğrular: 401 dönen bir yanıt kuralı
 * tetikler, macro çalışır, çıkan token orijinal isteğe enjekte edilir ve istek bir kez yenilenir.
 * Gerçek bir Upstream ve loopback üzerinde çalışan minik bir HTTP sunucusu kullanılır.
 */
class SessionAwareSenderTest {

    private static EventLoopGroup group;
    private static Upstream upstream;

    @BeforeAll
    static void setUp() throws Exception {
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterAll
    static void tearDown() throws Exception {
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).await(5, TimeUnit.SECONDS);
    }

    private static final String SECRET_REQUEST = "GET /secret HTTP/1.1\nHost: 127.0.0.1\n\n";

    private static Macro loginMacro() {
        return new Macro("login", List.of(new Macro.Step(
                "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin",
                "token=([a-z0-9]+)", "token")));
    }

    private static SessionRule tokenRule(boolean enabled, String macroName) {
        return new SessionRule(enabled, SessionRule.TriggerType.STATUS_CODE, "401", "127.0.0.1",
                macroName, "token", SessionRule.InjectTarget.HEADER, "X-Token");
    }

    private static byte[] wire(String text) {
        return text.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void triggeredRuleRunsMacroAndInjectsVariable() throws Exception {
        SessionRules rules = new SessionRules();
        rules.add(loginMacro());
        rules.add(tokenRule(true, "login"));

        try (MiniServer server = new MiniServer();
             SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
            byte[] response = sender.send("127.0.0.1", server.port(), false, wire(SECRET_REQUEST)).get(20, TimeUnit.SECONDS);

            assertTrue(text(response).startsWith("HTTP/1.1 200"), text(response));
            assertTrue(text(response).endsWith("ok"), text(response));

            List<String> seen = server.requests();
            assertEquals(3, seen.size());
            assertTrue(seen.get(0).startsWith("GET /secret"), seen.get(0));
            assertTrue(seen.get(1).startsWith("POST /login"), seen.get(1));
            assertTrue(seen.get(2).startsWith("GET /secret"), seen.get(2));
            assertTrue(seen.get(2).contains("X-Token: abc123"), seen.get(2));
        }
    }

    @Test
    void disabledRuleLeavesResponseUntouched() throws Exception {
        SessionRules rules = new SessionRules();
        rules.add(loginMacro());
        rules.add(tokenRule(false, "login"));

        try (MiniServer server = new MiniServer();
             SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
            byte[] response = sender.send("127.0.0.1", server.port(), false, wire(SECRET_REQUEST)).get(20, TimeUnit.SECONDS);

            assertTrue(text(response).startsWith("HTTP/1.1 401"), text(response));
            assertEquals(1, server.requests().size());
        }
    }

    @Test
    void missingMacroFallsBackToOriginalResponse() throws Exception {
        SessionRules rules = new SessionRules();
        rules.add(tokenRule(true, "yok-boyle-bir-macro"));

        try (MiniServer server = new MiniServer();
             SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
            byte[] response = sender.send("127.0.0.1", server.port(), false, wire(SECRET_REQUEST)).get(20, TimeUnit.SECONDS);

            assertTrue(text(response).startsWith("HTTP/1.1 401"), text(response));
            assertEquals(1, server.requests().size());
        }
    }

    private static String text(byte[] wire) {
        return new String(wire, StandardCharsets.ISO_8859_1);
    }

    /**
     * Bağlantı başına tek istek karşılayan minik HTTP sunucusu: /login taze bir token döner,
     * /secret doğru token varsa 200, yoksa 401 verir.
     */
    private static final class MiniServer implements AutoCloseable {

        private final ServerSocket server;
        private final List<String> requests = Collections.synchronizedList(new ArrayList<>());

        MiniServer() throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            Thread t = new Thread(this::loop, "mini-http");
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return server.getLocalPort();
        }

        List<String> requests() {
            return List.copyOf(requests);
        }

        private void loop() {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    String request = read(s.getInputStream());
                    requests.add(request);
                    OutputStream out = s.getOutputStream();
                    out.write(response(request).getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                } catch (IOException e) {
                    return; // sunucu kapandı
                }
            }
        }

        private static String response(String request) {
            String body;
            String status;
            if (request.startsWith("POST /login")) {
                status = "200 OK";
                body = "{\"token=abc123\"}";
            } else if (request.contains("X-Token: abc123")) {
                status = "200 OK";
                body = "ok";
            } else {
                status = "401 Unauthorized";
                body = "session expired";
            }
            return "HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\nContent-Length: "
                    + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        }

        /** Başlıkları ve (varsa) Content-Length kadar gövdeyi okur. */
        private static String read(InputStream in) throws IOException {
            StringBuilder sb = new StringBuilder();
            while (!sb.toString().endsWith("\r\n\r\n")) {
                int c = in.read();
                if (c < 0) {
                    return sb.toString();
                }
                sb.append((char) c);
            }
            int length = contentLength(sb.toString());
            for (int i = 0; i < length; i++) {
                int c = in.read();
                if (c < 0) {
                    break;
                }
                sb.append((char) c);
            }
            return sb.toString();
        }

        private static int contentLength(String head) {
            for (String line : head.split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("Content-Length")) {
                    try {
                        return Integer.parseInt(line.substring(colon + 1).strip());
                    } catch (NumberFormatException e) {
                        return 0;
                    }
                }
            }
            return 0;
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
