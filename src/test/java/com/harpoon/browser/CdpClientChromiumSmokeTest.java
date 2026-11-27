package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * İsteğe bağlı GERÇEK tarayıcı duman testi: sahte sunucu yerine gerçek bir Chromium'a karşı CdpClient/CdpTargets'ı
 * sınar. Varsayılan olarak ATLANIR; çalıştırmak için bir Chromium/Chrome yürütülebilirinin yolunu verin:
 *
 * <pre>HARPOON_CDP_SMOKE_BROWSER="/path/to/chrome-headless-shell" ./gradlew test --offline --tests '*CdpClientChromiumSmokeTest'</pre>
 *
 * Tarayıcı başsız çalışır (ekran gerekmez), yalıtılmış geçici bir profil ve yalnızca loopback hata ayıklama
 * portu kullanır, yalnızca bu testin yerel (127.0.0.1) sayfasını açar ve test bitince süreç ağacı kapatılır.
 * Sayfaya gitmek ürünün değil yalnızca bu testin işidir (ürün sekmesi hiçbir yere gitmez).
 */
class CdpClientChromiumSmokeTest {

    private static final Pattern LISTENING = Pattern.compile("DevTools listening on ws://127\\.0\\.0\\.1:(\\d+)/");

    @TempDir
    Path profile;

    @Test
    void recordsNavigationNetworkAndConsoleEventsFromARealBrowser() throws Exception {
        String browser = System.getenv("HARPOON_CDP_SMOKE_BROWSER");
        assumeTrue(browser != null && Files.isExecutable(Path.of(browser)),
                "set HARPOON_CDP_SMOKE_BROWSER to a Chromium/Chrome executable to run this test");

        HttpServer origin = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        origin.createContext("/page", exchange -> respond(exchange, "text/html",
                "<!doctype html><title>Smoke page</title><script>"
                        + "console.log('hello-from-page', 42);"
                        + "fetch('/api/ping').then(r => console.warn('ping-status', r.status));"
                        + "</script>"));
        origin.createContext("/api/ping", exchange -> respond(exchange, "text/plain", "pong"));
        origin.start();

        Process process = launch(browser, profile);
        CdpClient client = null;
        try {
            int port = awaitDebuggingPort(process);

            List<CdpTargets.Target> pages = CdpTargets.list("127.0.0.1", port).stream()
                    .filter(CdpTargets.Target::isPage).toList();
            assertTrue(!pages.isEmpty(), "the browser should start with one blank page");
            assertTrue(Loopback.isLoopbackUrl(CdpTargets.browserWebSocketUrl("127.0.0.1", port), "ws"));

            client = CdpClient.connect(CdpTargets.browserWebSocketUrl("127.0.0.1", port));
            List<CdpEvent> events = new CopyOnWriteArrayList<>();
            client.subscribeAll(events::add);

            String session = client.attachToTarget(pages.get(0).id()).get(20, TimeUnit.SECONDS);
            for (String enable : List.of("Network.enable", "Page.enable", "Runtime.enable")) {
                client.sendToSession(session, enable, Map.of()).get(20, TimeUnit.SECONDS);
            }
            String pageUrl = "http://127.0.0.1:" + origin.getAddress().getPort() + "/page";
            client.sendToSession(session, "Page.navigate", Map.of("url", pageUrl)).get(20, TimeUnit.SECONDS);

            await(() -> hasEvent(events, session, "Network.requestWillBeSent", e -> urlOf(e).endsWith("/page")), "page request");
            await(() -> hasEvent(events, session, "Network.requestWillBeSent", e -> urlOf(e).endsWith("/api/ping")), "fetch request");
            await(() -> hasEvent(events, session, "Network.responseReceived",
                    e -> e.params().path("response").path("url").asText().endsWith("/page")
                            && e.params().path("response").path("status").asInt() == 200), "page response 200");
            await(() -> hasEvent(events, session, "Page.frameNavigated",
                    e -> !e.params().path("frame").has("parentId")
                            && e.params().path("frame").path("url").asText().equals(pageUrl)), "main-frame navigation");
            await(() -> hasEvent(events, session, "Runtime.consoleAPICalled",
                    e -> e.params().path("args").toString().contains("hello-from-page")), "console.log");
            await(() -> hasEvent(events, session, "Runtime.consoleAPICalled",
                    e -> e.params().path("type").asText().equals("warning")
                            && e.params().path("args").toString().contains("ping-status")), "console.warn after fetch");

            JsonNode firstRequest = events.stream().filter(e -> e.method().equals("Network.requestWillBeSent"))
                    .findFirst().orElseThrow().params();
            assertEquals("GET", firstRequest.path("request").path("method").asText());
            // Every event of the attached tab carries its session id (and nothing of ours was sent to the page).
            assertTrue(events.stream().filter(e -> e.method().startsWith("Network.") || e.method().startsWith("Runtime."))
                    .allMatch(e -> session.equals(e.sessionId())));
        } finally {
            if (client != null) {
                client.close();
            }
            origin.stop(0);
            shutDown(process);
        }
    }

    private static boolean hasEvent(List<CdpEvent> events, String session, String method,
                                    java.util.function.Predicate<CdpEvent> match) {
        return events.stream().anyMatch(e -> e.method().equals(method) && session.equals(e.sessionId()) && match.test(e));
    }

    private static String urlOf(CdpEvent e) {
        return e.params().path("request").path("url").asText();
    }

    static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 30_000;
        while (!condition.getAsBoolean() && System.currentTimeMillis() < deadline) {
            Thread.sleep(50);
        }
        assertTrue(condition.getAsBoolean(), "did not observe: " + what);
    }

    static void respond(com.sun.net.httpserver.HttpExchange exchange, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    static Process launch(String browser, Path profile) throws IOException {
        List<String> command = new ArrayList<>();
        command.add(browser);
        if (!Path.of(browser).getFileName().toString().toLowerCase().contains("headless")) {
            command.add("--headless=new");   // a full Chrome/Chromium needs the headless switch; the headless shell does not
        }
        command.addAll(List.of("--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                "--disable-extensions", "--user-data-dir=" + profile.toAbsolutePath(),
                "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "about:blank"));
        return new ProcessBuilder(command).redirectErrorStream(true).start();
    }

    /** Tarayıcının "DevTools listening on ws://127.0.0.1:PORT/..." satırını bekler; çıktı okumaya devam eder. */
    static int awaitDebuggingPort(Process process) throws Exception {
        CompletableFuture<Integer> port = new CompletableFuture<>();
        Thread reader = new Thread(() -> {
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    Matcher m = LISTENING.matcher(line);
                    if (m.find()) {
                        port.complete(Integer.parseInt(m.group(1)));
                    }
                }
            } catch (IOException ignored) {
                // süreç kapandı
            }
            port.completeExceptionally(new IOException("the browser exited before reporting a DevTools port"));
        }, "chromium-smoke-output");
        reader.setDaemon(true);
        reader.start();
        return port.get(40, TimeUnit.SECONDS);
    }

    static void shutDown(Process process) throws InterruptedException {
        List<ProcessHandle> family = new ArrayList<>(process.descendants().toList());
        process.destroy();
        if (!process.waitFor(5, TimeUnit.SECONDS)) {
            process.destroyForcibly();
        }
        family.forEach(ProcessHandle::destroyForcibly);
    }
}
