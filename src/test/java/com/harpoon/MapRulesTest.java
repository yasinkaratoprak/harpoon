package com.harpoon;

import static org.junit.jupiter.api.Assertions.assertFalse;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.MapRules;
import com.harpoon.core.MapRules.Kind;
import com.harpoon.core.MapRules.Rule;
import com.harpoon.core.ScopeGuard;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class MapRulesTest {
    @TempDir Path tmp;
    private Engine engine;
    private HttpServer target;
    private final AtomicInteger targetHits = new AtomicInteger();
    private final List<String> targetSaw = Collections.synchronizedList(new ArrayList<>());
    private final List<Entry> history = Collections.synchronizedList(new ArrayList<>());
    private int proxy;

    @BeforeEach
    void setUp() throws Exception {
        target = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        target.createContext("/", exchange -> {
            targetHits.incrementAndGet();
            targetSaw.add(exchange.getRequestURI() + " Host=" + exchange.getRequestHeaders().getFirst("Host"));
            byte[] body = ("real target " + exchange.getRequestURI()).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        target.start();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), history::add);
        try (ServerSocket s = new ServerSocket(0)) { proxy = s.getLocalPort(); }
        engine.startProxy("127.0.0.1", proxy);
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        target.stop(0);
    }

    private int targetPort() {
        return target.getAddress().getPort();
    }

    private byte[] viaProxy(String method, String url, String host) throws Exception {
        try (Socket s = new Socket("127.0.0.1", proxy)) {
            s.setSoTimeout(10_000);
            s.getOutputStream().write((method + " " + url + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            InputStream in = s.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            in.transferTo(out);
            return out.toByteArray();
        }
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static byte[] body(byte[] response) {
        String t = text(response);
        return java.util.Arrays.copyOfRange(response, t.indexOf("\r\n\r\n") + 4, response.length);
    }

    private static Rule mock(String name, boolean on, String host, String path, int status, String headers, String body) {
        return new Rule(on, Kind.MOCK_RESPONSE, name, host, path, "", status, "", "", "", "", 0, "", "", false, headers, body);
    }

    private Entry awaitHistory(int n) throws InterruptedException {
        for (long end = System.currentTimeMillis() + 10_000; history.size() < n && System.currentTimeMillis() < end; ) Thread.sleep(20);
        assertTrue(history.size() >= n, "history entries: " + history.size());
        return history.get(n - 1);
    }

    @Test
    void withoutRulesProxyingIsUnchanged() throws Exception {
        assertFalse(engine.mapRules.active());
        byte[] res = viaProxy("GET", "http://127.0.0.1:" + targetPort() + "/plain?x=1", "127.0.0.1:" + targetPort());
        assertTrue(text(res).startsWith("HTTP/1.1 200"), text(res));
        assertEquals("real target /plain?x=1", new String(body(res), StandardCharsets.UTF_8));
        assertFalse(text(res).contains(MapRules.RULE_HEADER));
        assertEquals(1, targetHits.get());
        Entry e = awaitHistory(1);
        assertEquals("127.0.0.1", e.host());
        assertEquals("/plain?x=1", e.path());
    }

    @Test
    void mapLocalServesTheExactFileBytesWithoutAnyConnection() throws Exception {
        byte[] content = "console.log('ü');\0ÿ binary tail".getBytes(StandardCharsets.UTF_8);
        Path js = Files.write(tmp.resolve("app.js"), content);
        engine.mapRules.setRules(List.of(new Rule(true, Kind.MAP_LOCAL, "local js", "*.harpoon.test", "/static/*", "", 200, "",
                js.toString(), "", "", 0, "", "", false, "Cache-Control: no-store", "")));
        // an unresolvable name: any connection attempt would fail the request
        byte[] res = viaProxy("GET", "http://cdn.harpoon.test/static/app.js?v=3", "cdn.harpoon.test");
        assertTrue(text(res).startsWith("HTTP/1.1 200"), text(res));
        assertArrayEquals(content, body(res), "exact file bytes");
        assertTrue(text(res).contains("Content-Type: text/javascript; charset=utf-8"));
        assertTrue(text(res).contains("Cache-Control: no-store"));
        assertTrue(text(res).contains(MapRules.RULE_HEADER + ": Map Local \"local js\""));
        assertEquals(0, targetHits.get());
        Entry e = awaitHistory(1);
        assertEquals("cdn.harpoon.test", e.host());
        assertTrue(text(e.response()).contains(MapRules.RULE_HEADER), "History shows which rule answered");

        Files.delete(js);
        byte[] missing = viaProxy("GET", "http://cdn.harpoon.test/static/app.js", "cdn.harpoon.test");
        assertTrue(text(missing).startsWith("HTTP/1.1 502") && text(missing).contains("Map Local file not found"), text(missing));
    }

    @Test
    void mapRemoteChangesTheConnectionTargetWhileHistoryKeepsTheOriginalUrl() throws Exception {
        engine.mapRules.setRules(List.of(new Rule(true, Kind.MAP_REMOTE, "to staging", "prod.harpoon.test", "/api/*", "", 200, "", "",
                "http", "127.0.0.1", targetPort(), "/api", "/v2", false, "", "")));
        byte[] res = viaProxy("GET", "http://prod.harpoon.test/api/users?q=1", "prod.harpoon.test");
        assertTrue(text(res).startsWith("HTTP/1.1 200"), text(res));
        assertEquals("real target /v2/users?q=1", new String(body(res), StandardCharsets.UTF_8));
        assertTrue(text(res).contains(MapRules.RULE_HEADER + ": Map Remote \"to staging\" -> http://127.0.0.1:" + targetPort()));
        assertEquals(List.of("/v2/users?q=1 Host=127.0.0.1:" + targetPort()), targetSaw, "the real connection went to the mapped target");
        Entry e = awaitHistory(1);
        assertEquals("prod.harpoon.test", e.host());
        assertEquals(80, e.port());
        assertEquals("/api/users?q=1", e.path(), "History keeps the browser's URL");
        assertTrue(text(e.request()).startsWith("GET /api/users?q=1") && text(e.request()).contains("Host: prod.harpoon.test"),
                "History keeps the browser-facing request bytes");

        engine.mapRules.setRules(List.of(new Rule(true, Kind.MAP_REMOTE, "", "prod.harpoon.test", "", "", 200, "", "",
                "http", "127.0.0.1", targetPort(), "", "", true, "", "")));
        viaProxy("GET", "http://prod.harpoon.test/keep", "prod.harpoon.test");
        assertEquals("/keep Host=prod.harpoon.test", targetSaw.get(1), "the Host header can be kept");
        assertTrue(viaProxy("GET", "http://other.harpoon.test/x", "other.harpoon.test").length > 0);
        assertEquals(2, targetHits.get(), "a host the rule does not match is not rerouted");
    }

    @Test
    void mapRemoteTargetIsCheckedByScopeGuard() throws Exception {
        engine.scope.add("prod.harpoon.test");
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        engine.scopeGuard.setBlockProxyTraffic(true);
        engine.mapRules.setRules(List.of(new Rule(true, Kind.MAP_REMOTE, "to Staging", "prod.harpoon.test", "/api/*", "", 200, "", "",
                "http", "127.0.0.1", targetPort(), "/api", "/v2", false, "", "")));

        byte[] blocked = viaProxy("GET", "http://prod.harpoon.test/api/users", "prod.harpoon.test");
        assertTrue(text(blocked).startsWith("HTTP/1.1 502"), text(blocked));
        assertTrue(text(blocked).toLowerCase().contains("scope"), text(blocked));
        assertEquals(0, targetHits.get(), "out-of-scope mapped target must not be contacted");

        engine.scope.add("127.0.0.1");
        byte[] allowed = viaProxy("GET", "http://prod.harpoon.test/api/users", "prod.harpoon.test");
        assertTrue(text(allowed).startsWith("HTTP/1.1 200"), text(allowed));
        assertEquals("real target /v2/users", new String(body(allowed), StandardCharsets.UTF_8));
        assertEquals(1, targetHits.get());
    }

    @Test
    void mockResponsesShortCircuitAndTheFirstEnabledMatchWins() throws Exception {
        engine.mapRules.setRules(List.of(
                mock("off", false, "*", "/mock", 500, "", "disabled"),
                mock("first", true, "*.harpoon.test", "/mock", 418, "Content-Type: application/json\nX-A: 1", "{\"ok\":true}"),
                mock("second", true, "*", "/mock*", 201, "", "second")));
        byte[] res = viaProxy("GET", "http://api.harpoon.test/mock", "api.harpoon.test");
        assertTrue(text(res).startsWith("HTTP/1.1 418"), text(res));
        assertTrue(text(res).contains("X-A: 1") && text(res).contains("Content-Length: 11"));
        assertEquals("{\"ok\":true}", new String(body(res), StandardCharsets.UTF_8));
        assertEquals(418, awaitHistory(1).status());
        assertTrue(text(viaProxy("GET", "http://127.0.0.1:" + targetPort() + "/mock2", "127.0.0.1")).contains("second"),
                "the more specific rule does not match this host, the next one does");
        List<Rule> reordered = new ArrayList<>(engine.mapRules.rules());
        Collections.swap(reordered, 1, 2);
        engine.mapRules.setRules(reordered);
        assertTrue(text(viaProxy("GET", "http://api.harpoon.test/mock", "api.harpoon.test")).startsWith("HTTP/1.1 201"), "order decides");
        assertTrue(text(viaProxy("POST", "http://api.harpoon.test/real", "api.harpoon.test")).startsWith("HTTP/1.1 502"),
                "a request no rule matches still goes to its (here unresolvable) real target");
        assertEquals(0, targetHits.get());
    }

    @Test
    void rulesPersistWithTabsNewlinesAndBackslashes() {
        Path file = tmp.resolve(MapRules.FILE_NAME);
        MapRules rules = MapRules.loadOrCreate(file);
        rules.setRules(List.of(mock("a\tb", true, "*.x.test", "/p/*", 404, "X-One: 1\nX-Two: \\2", "line1\nline2\t\\end"),
                new Rule(false, Kind.MAP_REMOTE, "", "h.test", "", "post", 200, "", "", "https", "10.0.0.5", 8443, "/a", "/b", true, "", "")));
        rules.save(file);
        assertEquals(rules.rules(), MapRules.loadOrCreate(file).rules());
        assertEquals("POST", rules.rules().get(1).method());
        assertThrows(IllegalArgumentException.class, () -> mock("", true, "", "", 200, "", ""), "a host pattern is required");
        assertThrows(IllegalArgumentException.class, () -> new Rule(true, Kind.MAP_LOCAL, "", "*", "", "", 200, "", "", "", "", 0, "", "", false, "", ""));
        assertThrows(IllegalArgumentException.class, () -> mock("", true, "*", "", 200, "no colon line", ""));
    }

    @Test
    void mapRemoteKeepsTheSlashBetweenTheNewPrefixAndTheRest() {
        for (String[] c : new String[][] {{"/api/", "/v2", "/api/users", "/v2/users"}, {"/api/", "/v2", "/api/", "/v2"},
                {"/api/", "/v2", "/api/?q=1", "/v2?q=1"}, {"/api", "/v2", "/api/users", "/v2/users"},
                {"/api", "/v2/", "/api/users", "/v2/users"}, {"/api", "/v2", "/api2", "/v22"}, {"/api/", "", "/api/users", "/users"}}) {
            Rule r = new Rule(true, Kind.MAP_REMOTE, "", "*", "", "", 200, "", "", "http", "h.test", 80, c[0], c[1], true, "", "");
            byte[] out = MapRules.remote(r, ("GET " + c[2] + " HTTP/1.1\r\nHost: a\r\n\r\n").getBytes(StandardCharsets.UTF_8)).wire();
            assertTrue(text(out).startsWith("GET " + c[3] + " HTTP/1.1"), String.join(" ", c) + ": " + text(out));
        }
    }

    @Test
    void responsesThatCannotHaveABodyAreMockedWithoutOne() {
        for (int status : new int[] {101, 204, 304}) {
            String out = text(MapRules.mock(mock("", true, "*", "", status, "X-A: 1", "ok")));
            assertTrue(out.endsWith("X-A: 1\r\n\r\n") || out.endsWith("\r\n\r\n") && out.contains("X-A: 1"), out);
            assertFalse(out.contains("Content-Length"), out);
        }
        assertTrue(text(MapRules.mock(mock("", true, "*", "", 200, "", ""))).contains("Content-Length: 0"));
    }
}
