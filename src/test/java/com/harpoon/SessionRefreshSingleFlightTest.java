package com.harpoon;

import com.harpoon.core.Macro;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRule.InjectTarget;
import com.harpoon.core.SessionRule.TriggerType;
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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SR-09: concurrent session-rule refreshes for the same rule and target share one macro run. The target answers
 * every connection on its own thread (so the burst is really concurrent) and its login takes {@value #LOGIN_MILLIS}
 * ms, so every trigger of a burst arrives while the run is in progress.
 */
class SessionRefreshSingleFlightTest {

    private static final long LOGIN_MILLIS = 500;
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

    /** One rule for every host ending in ".0.0.1": 401 runs the "login" macro and retries with X-Token. */
    private static SessionRules rules() {
        SessionRules rules = new SessionRules();
        rules.add(new Macro("login", List.of(new Macro.Step(
                "POST /login HTTP/1.1\nHost: 127.0.0.1\n\nuser=admin", "token=([a-z0-9]+)", "token"))));
        rules.add(new SessionRule(true, TriggerType.STATUS_CODE, "401", ".0.0.1", "login", "token",
                InjectTarget.HEADER, "X-Token"));
        return rules;
    }

    private static List<CompletableFuture<byte[]>> burst(SessionAwareSender sender, String host, int port, int n) {
        List<CompletableFuture<byte[]>> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(sender.send(host, port, false, wire("GET /data" + i + " HTTP/1.1\nHost: 127.0.0.1\n\n")));
        }
        return out;
    }

    private static String status(CompletableFuture<byte[]> f) throws Exception {
        String text = new String(f.get(30, TimeUnit.SECONDS), StandardCharsets.ISO_8859_1);
        return text.substring(0, Math.min(15, text.length()));
    }

    @Test
    void twentyConcurrentTriggersShareOneMacroRunAndEachRetriesOnceWithItsValue() throws Exception {
        try (Target target = new Target(); SessionAwareSender sender = new SessionAwareSender(upstream, rules())) {
            for (CompletableFuture<byte[]> f : burst(sender, "127.0.0.1", target.port(), 20)) {
                assertEquals("HTTP/1.1 200 OK", status(f));
            }
            assertEquals(1, target.logins.get(), "one macro run for the whole burst");
            assertEquals(20, target.originals.get());
            assertEquals(Collections.nCopies(20, "t1"), target.retryTokens(), "each request retried once, with the run's value");
        }
    }

    @Test
    void theValueIsReusedBrieflyAndATriggerAfterTheFreshnessWindowRunsTheMacroAgain() throws Exception {
        try (Target target = new Target(); SessionAwareSender sender = new SessionAwareSender(upstream, rules())) {
            assertEquals("HTTP/1.1 200 OK", status(burst(sender, "127.0.0.1", target.port(), 1).get(0)));
            assertEquals("HTTP/1.1 200 OK", status(burst(sender, "127.0.0.1", target.port(), 1).get(0)));
            assertEquals(1, target.logins.get(), "a value extracted a moment ago is reused");

            Thread.sleep(SessionAwareSender.FRESHNESS_MILLIS + 300);
            assertEquals("HTTP/1.1 200 OK", status(burst(sender, "127.0.0.1", target.port(), 1).get(0)));
            assertEquals(2, target.logins.get(), "after the window the next trigger runs the macro again");
            assertEquals(List.of("t1", "t1", "t2"), target.retryTokens());
        }
    }

    @Test
    void aFailingMacroReturnsTheOriginalResponsesAndIsNotKept() throws Exception {
        try (Target target = new Target(); SessionAwareSender sender = new SessionAwareSender(upstream, rules())) {
            target.loginFails = true;
            for (CompletableFuture<byte[]> f : burst(sender, "127.0.0.1", target.port(), 20)) {
                assertEquals("HTTP/1.1 401 Un", status(f), "the original response comes back");
            }
            assertEquals(1, target.logins.get(), "the burst shares the one failed run");
            assertTrue(target.retryTokens().isEmpty(), "nothing is retried without a value");

            target.loginFails = false;
            assertEquals("HTTP/1.1 200 OK", status(burst(sender, "127.0.0.1", target.port(), 1).get(0)));
            assertEquals(2, target.logins.get(), "the failure was not kept: the next trigger runs the macro again");
            assertEquals(List.of("t2"), target.retryTokens());
        }
    }

    @Test
    void requestsToADifferentHostDoNotShareARun() throws Exception {
        try (Target target = new Target(); SessionAwareSender sender = new SessionAwareSender(upstream, rules())) {
            // Two host names for the same local server, both matched by the rule's ".0.0.1" pattern.
            List<CompletableFuture<byte[]>> all = new ArrayList<>(burst(sender, "127.0.0.1", target.port(), 5));
            all.addAll(burst(sender, "::ffff:127.0.0.1", target.port(), 5));
            for (CompletableFuture<byte[]> f : all) {
                assertEquals("HTTP/1.1 200 OK", status(f));
            }
            assertEquals(2, target.logins.get(), "one run per host");
            List<String> tokens = new ArrayList<>(target.retryTokens());
            Collections.sort(tokens);
            assertEquals(List.of("t1", "t1", "t1", "t1", "t1", "t2", "t2", "t2", "t2", "t2"), tokens);
        }
    }

    private static byte[] wire(String text) {
        return text.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    /** A local target: 401 without X-Token, 200 with it; POST /login answers "token=t<n>" after a delay. */
    private static final class Target implements AutoCloseable {
        private final ServerSocket server;
        final AtomicInteger logins = new AtomicInteger();
        final AtomicInteger originals = new AtomicInteger();
        private final List<String> retryTokens = Collections.synchronizedList(new ArrayList<>());
        volatile boolean loginFails;

        Target() throws IOException {
            server = new ServerSocket(0, 200, InetAddress.getByName("127.0.0.1"));
            Thread t = new Thread(this::acceptLoop, "single-flight-target");
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return server.getLocalPort();
        }

        List<String> retryTokens() {
            synchronized (retryTokens) {
                return List.copyOf(retryTokens);
            }
        }

        private void acceptLoop() {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    Thread h = new Thread(() -> handle(s), "single-flight-conn");
                    h.setDaemon(true);
                    h.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket s) {
            try (s) {
                String request = read(s.getInputStream());
                String response;
                if (request.startsWith("POST /login")) {
                    int n = logins.incrementAndGet();
                    Thread.sleep(LOGIN_MILLIS);
                    if (loginFails) {
                        return;   // closed without a response: the macro step fails
                    }
                    response = ok("token=t" + n);
                } else {
                    String token = header(request, "X-Token");
                    if (token != null) {
                        retryTokens.add(token);
                        response = ok("ok");
                    } else {
                        originals.incrementAndGet();
                        response = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope";
                    }
                }
                OutputStream out = s.getOutputStream();
                out.write(response.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (IOException | InterruptedException ignored) {
                // the client went away
            }
        }

        private static String ok(String body) {
            return "HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        }

        private static String header(String request, String name) {
            for (String line : request.split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase(name)) {
                    return line.substring(colon + 1).strip();
                }
            }
            return null;
        }

        private static String read(InputStream in) throws IOException {
            StringBuilder sb = new StringBuilder();
            while (!sb.toString().endsWith("\r\n\r\n")) {
                int c = in.read();
                if (c < 0) {
                    return sb.toString();
                }
                sb.append((char) c);
            }
            String length = header(sb.toString(), "Content-Length");
            int n = length == null ? 0 : Integer.parseInt(length);
            for (int i = 0; i < n; i++) {
                int c = in.read();
                if (c < 0) {
                    break;
                }
                sb.append((char) c);
            }
            return sb.toString();
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
