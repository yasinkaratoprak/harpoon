package com.harpoon.browser;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Optional REAL browser check of {@link PostMessageLogger} and {@link CspEvidence}, skipped unless a Chromium is given:
 *
 * <pre>HARPOON_CDP_SMOKE_BROWSER="/path/to/chrome-headless-shell" ./gradlew test --offline --tests '*BrowserEvidenceChromiumSmokeTest'</pre>
 */
class BrowserEvidenceChromiumSmokeTest {
    @TempDir Path profile;
    @TempDir Path project;

    @Test
    void capturesPostMessagesReplaysSafelyAndCorrelatesTrustedTypesViolation() throws Exception {
        String browser = System.getenv("HARPOON_CDP_SMOKE_BROWSER");
        assumeTrue(browser != null && Files.isExecutable(Path.of(browser)),
                "set HARPOON_CDP_SMOKE_BROWSER to a Chromium/Chrome executable to run this test");

        String csp = "script-src 'self'; require-trusted-types-for 'script'; trusted-types default";
        String html = "<!doctype html><title>Evidence</title><body><script src=\"/app.js\"></script></body>";
        String js = "window.addEventListener('message', e => { document.title = 'replayed:' + JSON.stringify(e.data); });\n"
                + "window.postMessage({seed: 'hello'}, '*');\n"
                + "try { document.body.innerHTML = '<b>unsafe</b>'; } catch (_) {}\n";

        HttpServer site = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        site.createContext("/page", exchange -> {
            exchange.getResponseHeaders().set("Content-Security-Policy", csp);
            CdpClientChromiumSmokeTest.respond(exchange, "text/html", html);
        });
        site.createContext("/app.js", exchange -> CdpClientChromiumSmokeTest.respond(exchange, "text/javascript", js));
        site.start();

        int sitePort = site.getAddress().getPort();
        String origin = "http://127.0.0.1:" + sitePort;
        List<PostMessageLogger.Message> messages = new CopyOnWriteArrayList<>();
        List<Issue> issues = new CopyOnWriteArrayList<>();

        Process process = CdpClientChromiumSmokeTest.launch(browser, profile);
        CdpClient client = null;
        try (HistoryStore history = new HistoryStore(project.resolve("history.db"))) {
            byte[] recordedRes = ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    + "Content-Security-Policy: " + csp + "\r\n\r\n" + html).getBytes(StandardCharsets.ISO_8859_1);
            CompletableFuture<Entry> stored = new CompletableFuture<>();
            history.add(new Entry(0, System.currentTimeMillis(), false, "127.0.0.1", sitePort, "GET", "/page", 200,
                    null, recordedRes, 1), stored::complete);
            stored.get(10, TimeUnit.SECONDS);

            int cdpPort = CdpClientChromiumSmokeTest.awaitDebuggingPort(process);
            var page = CdpTargets.list("127.0.0.1", cdpPort).stream().filter(CdpTargets.Target::isPage).findFirst().orElseThrow();
            client = CdpClient.connect(CdpTargets.browserWebSocketUrl("127.0.0.1", cdpPort));
            String session = client.attachToTarget(page.id()).get(20, TimeUnit.SECONDS);
            client.sendToSession(session, "Page.enable", Map.of()).get(20, TimeUnit.SECONDS);
            client.sendToSession(session, "Page.navigate", Map.of("url", origin + "/page")).get(20, TimeUnit.SECONDS);
            CdpClient cdp = client;
            CdpClientChromiumSmokeTest.await(() -> {
                try {
                    return origin.equals(evalString(cdp, session, "location.origin"));
                } catch (Exception e) { return false; }
            }, "page origin");

            try (PostMessageLogger logger = new PostMessageLogger(client, session, origin, messages::add);
                 CspEvidence cspEvidence = CspEvidence.start(client, session, origin, history, (issue, entry) -> issues.add(issue))
                         .get(20, TimeUnit.SECONDS)) {
                assertNotNull(cspEvidence);
                logger.start().get(20, TimeUnit.SECONDS);
                client.sendToSession(session, "Page.reload", Map.of()).get(20, TimeUnit.SECONDS);

                CdpClientChromiumSmokeTest.await(
                        () -> messages.stream().anyMatch(m -> m.replayable() && m.payload().contains("\"seed\":\"hello\"")),
                        "captured postMessage");
                PostMessageLogger.Message captured = messages.stream()
                        .filter(m -> m.replayable() && m.payload().contains("\"seed\":\"hello\""))
                        .findFirst().orElseThrow();

                int before = messages.size();
                logger.replay(captured, origin).get(20, TimeUnit.SECONDS);
                CdpClientChromiumSmokeTest.await(() -> messages.size() > before, "replayed postMessage");
                assertEquals("replayed:{\"seed\":\"hello\"}", evalString(client, session, "document.title"));

                CdpClientChromiumSmokeTest.await(
                        () -> issues.stream().anyMatch(i -> i.title().contains("Trusted Types")),
                        "Trusted Types violation correlated with HistoryStore");
                Issue tt = issues.stream().filter(i -> i.title().contains("Trusted Types")).findFirst().orElseThrow();
                assertTrue(tt.detail().contains("require-trusted-types-for 'script'"), tt.detail());
            }
        } finally {
            if (client != null) client.close();
            site.stop(0);
            CdpClientChromiumSmokeTest.shutDown(process);
        }
    }

    private static String evalString(CdpClient client, String session, String expression) throws Exception {
        return client.sendToSession(session, "Runtime.evaluate", Map.of("expression", expression, "returnByValue", true))
                .get(10, TimeUnit.SECONDS)
                .path("result").path("value").asText("");
    }
}
