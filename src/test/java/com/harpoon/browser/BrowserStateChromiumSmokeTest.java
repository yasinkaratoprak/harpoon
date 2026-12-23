package com.harpoon.browser;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Optional REAL browser check of {@link BrowserStateInspector}, skipped unless a Chromium is given:
 *
 * <pre>HARPOON_CDP_SMOKE_BROWSER="/path/to/chrome-headless-shell" ./gradlew test --offline --tests '*BrowserStateChromiumSmokeTest'</pre>
 *
 * Headless, throwaway profile, loopback debugging port, and only this test's own 127.0.0.1 page.
 */
class BrowserStateChromiumSmokeTest {
    @TempDir Path profile;

    @Test
    void readsEditsAndReappliesCookiesAndStorageInARealBrowser() throws Exception {
        String browser = System.getenv("HARPOON_CDP_SMOKE_BROWSER");
        assumeTrue(browser != null && Files.isExecutable(Path.of(browser)),
                "set HARPOON_CDP_SMOKE_BROWSER to a Chromium/Chrome executable to run this test");
        HttpServer site = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        site.createContext("/app", exchange -> {
            exchange.getResponseHeaders().add("Set-Cookie", "sid=server-session; Path=/; HttpOnly");
            CdpClientChromiumSmokeTest.respond(exchange, "text/html",
                    "<!doctype html><title>State</title><script>localStorage.setItem('key','abc');localStorage.setItem('length','9');localStorage.setItem('seed','1');sessionStorage.setItem('tab','a');</script>");
        });
        site.start();
        String origin = "http://127.0.0.1:" + site.getAddress().getPort();
        Process process = CdpClientChromiumSmokeTest.launch(browser, profile);
        CdpClient client = null;
        try {
            int port = CdpClientChromiumSmokeTest.awaitDebuggingPort(process);
            var page = CdpTargets.list("127.0.0.1", port).stream().filter(CdpTargets.Target::isPage).findFirst().orElseThrow();
            client = CdpClient.connect(CdpTargets.browserWebSocketUrl("127.0.0.1", port));
            String session = client.attachToTarget(page.id()).get(20, TimeUnit.SECONDS);
            client.sendToSession(session, "Page.enable", Map.of()).get(20, TimeUnit.SECONDS);
            client.sendToSession(session, "Page.navigate", Map.of("url", origin + "/app")).get(20, TimeUnit.SECONDS);
            BrowserStateInspector inspector = new BrowserStateInspector(client, session);
            BrowserStateInspector.State state = null;
            for (long end = System.currentTimeMillis() + 20_000; System.currentTimeMillis() < end; Thread.sleep(100)) {
                state = inspector.read().get(20, TimeUnit.SECONDS);
                if (state.local().stream().anyMatch(i -> i.key().equals("seed"))) break;
            }
            assertNotNull(state);
            assertEquals(origin, state.origin());
            assertTrue(state.local().contains(new BrowserStateInspector.Item("key", "abc"))
                    && state.local().contains(new BrowserStateInspector.Item("length", "9")),
                    "items named like a member of Storage are read too: " + state.local());
            assertTrue(state.cookies().stream().anyMatch(c -> c.name().equals("sid") && c.httpOnly()), state.cookies().toString());
            assertEquals(List.of(new BrowserStateInspector.Item("tab", "a")), state.session());

            String key = "k\"'\\\n </script>", value = "v'); alert(1); //\"\\ ✓";
            inspector.setItem(origin, BrowserStateInspector.Area.LOCAL, key, value).get(20, TimeUnit.SECONDS);
            inspector.setCookie(origin, new BrowserStateInspector.Cookie("added", "c1", "", "/", -1, false, false, "Lax")).get(20, TimeUnit.SECONDS);
            state = inspector.read().get(20, TimeUnit.SECONDS);
            final var after = state;
            assertTrue(after.local().contains(new BrowserStateInspector.Item(key, value)), "the real page stored the exact strings");
            assertTrue(after.cookies().stream().anyMatch(c -> c.name().equals("added") && c.value().equals("c1")));

            var snapshot = BrowserStateInspector.Snapshot.of(after);
            byte[] sealed = BrowserStateInspector.seal(snapshot, "smoke password".toCharArray());
            inspector.clear(origin, BrowserStateInspector.Area.LOCAL).get(20, TimeUnit.SECONDS);
            inspector.clear(origin, BrowserStateInspector.Area.SESSION).get(20, TimeUnit.SECONDS);
            for (var c : after.cookies()) inspector.deleteCookie(origin, c).get(20, TimeUnit.SECONDS);
            var cleared = inspector.read().get(20, TimeUnit.SECONDS);
            assertTrue(cleared.local().isEmpty() && cleared.session().isEmpty() && cleared.cookies().isEmpty(), cleared.toString());

            inspector.apply(BrowserStateInspector.open(sealed, "smoke password".toCharArray()), origin).get(20, TimeUnit.SECONDS);
            var restored = inspector.read().get(20, TimeUnit.SECONDS);
            assertEquals(after.local().size(), restored.local().size());
            assertTrue(restored.local().contains(new BrowserStateInspector.Item(key, value)));
            assertTrue(restored.cookies().stream().anyMatch(c -> c.name().equals("sid") && c.value().equals("server-session") && c.httpOnly()),
                    "an HttpOnly cookie comes back through Network.setCookie");
            assertEquals(after.session(), restored.session());
        } finally {
            if (client != null) client.close();
            site.stop(0);
            CdpClientChromiumSmokeTest.shutDown(process);
        }
    }
}
