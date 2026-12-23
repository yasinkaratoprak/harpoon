package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CdpClient'ı gerçek bir tarayıcı olmadan, küçük bir gömülü WebSocket sunucusuna ({@link FakeChromium}) karşı sınar. */
class CdpClientTest {

    private FakeChromium chromium;
    private final List<CdpClient> opened = new ArrayList<>();

    @BeforeEach
    void startServer() throws Exception {
        chromium = new FakeChromium();
    }

    @AfterEach
    void stopServer() throws Exception {
        for (CdpClient c : opened) {
            c.close();
        }
        chromium.close();
    }

    private CdpClient connect() throws IOException {
        return connect(Duration.ofSeconds(5));
    }

    private CdpClient connect(Duration timeout) throws IOException {
        CdpClient client = CdpClient.connect(chromium.browserUrl(), timeout);
        opened.add(client);
        return client;
    }

    @Test
    void repliesAreMatchedToTheirCommandsByIdEvenWhenTheyArriveOutOfOrder() throws Exception {
        CdpClient client = connect();
        CompletableFuture<JsonNode> first = client.send("Test.slow", Map.of("delayMs", 400, "tag", "first"));
        CompletableFuture<JsonNode> second = client.send("Test.slow", Map.of("delayMs", 20, "tag", "second"));

        // The second command is answered first, yet each future gets exactly its own reply.
        assertEquals("second", second.get(5, TimeUnit.SECONDS).path("echo").path("tag").asText());
        assertEquals("first", first.get(5, TimeUnit.SECONDS).path("echo").path("tag").asText());
        assertEquals(0, client.pendingCount());

        assertEquals(List.of(1L, 2L), chromium.commands().stream().map(c -> c.path("id").asLong()).sorted().toList(),
                "each command carries its own increasing id");
    }

    @Test
    void aCommandThatIsNeverAnsweredTimesOutAndDoesNotLeakAPendingEntry() throws Exception {
        CdpClient client = connect(Duration.ofMillis(300));
        CompletableFuture<JsonNode> silent = client.send("Test.silent", null);

        ExecutionException error = assertThrows(ExecutionException.class, () -> silent.get(5, TimeUnit.SECONDS));
        assertInstanceOf(TimeoutException.class, error.getCause());
        assertEquals(0, client.pendingCount(), "a timed-out command must not stay registered");

        // The connection is still healthy afterwards.
        assertEquals(7, client.send("Test.echo", Map.of("n", 7)).get(5, TimeUnit.SECONDS).path("echo").path("n").asInt());
    }

    @Test
    void aLateReplyToATimedOutCommandIsIgnoredAndDoesNotDisturbLaterCommands() throws Exception {
        CdpClient client = connect(Duration.ofMillis(200));
        CompletableFuture<JsonNode> late = client.send("Test.slow", Map.of("delayMs", 600, "tag", "late"));
        assertThrows(ExecutionException.class, () -> late.get(5, TimeUnit.SECONDS));

        Thread.sleep(800);   // the stale reply has arrived by now
        assertEquals("fresh", client.send("Test.echo", Map.of("tag", "fresh")).get(5, TimeUnit.SECONDS)
                .path("echo").path("tag").asText());
        assertEquals(0, client.pendingCount());
    }

    @Test
    void aPerCommandTimeoutOverridesTheDefault() throws Exception {
        CdpClient client = connect(Duration.ofSeconds(30));
        CompletableFuture<JsonNode> silent = client.send(null, "Test.silent", null, Duration.ofMillis(200));
        ExecutionException error = assertThrows(ExecutionException.class, () -> silent.get(5, TimeUnit.SECONDS));
        assertInstanceOf(TimeoutException.class, error.getCause());
    }

    @Test
    void protocolErrorsBecomeCdpExceptionsCarryingCodeAndMessage() throws Exception {
        CdpClient client = connect();
        ExecutionException failed = assertThrows(ExecutionException.class,
                () -> client.send("Test.fail", null).get(5, TimeUnit.SECONDS));
        CdpException cause = assertInstanceOf(CdpException.class, failed.getCause());
        assertEquals(-32000, cause.code());
        assertEquals("boom", cause.getMessage());

        ExecutionException unknown = assertThrows(ExecutionException.class,
                () -> client.send("No.suchMethod", null).get(5, TimeUnit.SECONDS));
        assertEquals(-32601, assertInstanceOf(CdpException.class, unknown.getCause()).code());
    }

    @Test
    void eventsAreDispatchedToSubscribersInOrderWithTheirSessionIdUntilUnsubscribed() throws Exception {
        CdpClient client = connect();
        List<CdpEvent> named = new CopyOnWriteArrayList<>();
        List<CdpEvent> everything = new CopyOnWriteArrayList<>();
        CountDownLatch three = new CountDownLatch(3);
        Runnable unsubscribe = client.subscribe("Test.event", e -> {
            named.add(e);
            three.countDown();
        });
        client.subscribeAll(everything::add);
        client.subscribe("Other.event", e -> named.add(e));   // never fires: nothing sends it
        client.subscribe("Test.event", e -> {
            throw new IllegalStateException("a failing listener must not break the others");
        });

        client.send("Test.emit", Map.of("count", 3, "eventSession", "S1")).get(5, TimeUnit.SECONDS);
        assertTrue(three.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(1, 2, 3), named.stream().map(e -> e.params().path("seq").asInt()).toList());
        assertTrue(named.stream().allMatch(e -> "S1".equals(e.sessionId()) && "Test.event".equals(e.method())));

        unsubscribe.run();
        client.send("Test.emit", Map.of("count", 2)).get(5, TimeUnit.SECONDS);
        long deadline = System.currentTimeMillis() + 5_000;
        while (everything.size() < 5 && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(5, everything.size(), "the catch-all subscriber still sees every event");
        assertEquals(3, named.size(), "an unsubscribed listener receives nothing more");
        assertNull(everything.get(3).sessionId(), "a browser-level event has no session");
    }

    @Test
    void attachToTargetOpensASessionAndSessionCommandsAreRoutedWithItsId() throws Exception {
        CdpClient client = connect();
        String s1 = client.attachToTarget("T1").get(5, TimeUnit.SECONDS);
        String s2 = client.attachToTarget("T2").get(5, TimeUnit.SECONDS);
        assertEquals("S-T1", s1);
        assertEquals("S-T2", s2);

        client.sendToSession(s1, "Network.enable", Map.of()).get(5, TimeUnit.SECONDS);
        client.sendToSession(s2, "Runtime.enable", Map.of()).get(5, TimeUnit.SECONDS);

        JsonNode attach = chromium.awaitCommand("Target.attachToTarget", 2_000);
        assertNotNull(attach);
        assertFalse(attach.has("sessionId"), "attaching is a browser-level command");
        assertTrue(attach.path("params").path("flatten").asBoolean(), "flattened sessions are requested");
        assertEquals("S-T1", chromium.awaitCommand("Network.enable", 2_000).path("sessionId").asText());
        assertEquals("S-T2", chromium.awaitCommand("Runtime.enable", 2_000).path("sessionId").asText());
    }

    @Test
    void closeFailsPendingCommandsStopsDeliveryAndIsIdempotent() throws Exception {
        CdpClient client = connect();
        CompletableFuture<JsonNode> pending = client.send("Test.silent", null);
        assertEquals(1, client.pendingCount());

        client.close();
        client.close();

        ExecutionException error = assertThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
        assertInstanceOf(CdpException.class, error.getCause());
        assertEquals(0, client.pendingCount());
        assertFalse(client.isOpen());
        assertTrue(client.whenClosed().isDone());

        ExecutionException after = assertThrows(ExecutionException.class,
                () -> client.send("Test.echo", null).get(1, TimeUnit.SECONDS));
        assertInstanceOf(CdpException.class, after.getCause());
    }

    @Test
    void aCloseInitiatedByTheBrowserFailsPendingCommandsAndCompletesWhenClosed() throws Exception {
        CdpClient client = connect();
        CompletableFuture<JsonNode> pending = client.send("Test.silent", null);
        long deadline = System.currentTimeMillis() + 5_000;
        while (!chromium.hasClient() && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        assertTrue(chromium.awaitCommand("Test.silent", 2_000) != null);

        chromium.closeClients();

        client.whenClosed().get(5, TimeUnit.SECONDS);
        assertFalse(client.isOpen());
        ExecutionException error = assertThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
        assertInstanceOf(CdpException.class, error.getCause());
    }

    @Test
    void malformedAndOversizedMessagesAreIgnoredWithoutBreakingTheConnection() throws Exception {
        CdpClient client = connect();
        List<CdpEvent> events = new CopyOnWriteArrayList<>();
        client.subscribe("Test.event", events::add);
        client.send("Test.echo", Map.of()).get(5, TimeUnit.SECONDS);   // make sure the server registered us

        chromium.pushRaw("this is not json");
        chromium.pushRaw("{\"method\":");
        chromium.pushRaw("x".repeat(CdpClient.MAX_MESSAGE_CHARS + 1_000));   // larger than anything we will parse
        chromium.push(null, "Test.event", Map.of("seq", 99));

        long deadline = System.currentTimeMillis() + 15_000;
        while (events.isEmpty() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertEquals(1, events.size(), "the well-formed event after the garbage still arrives");
        assertEquals(99, events.get(0).params().path("seq").asInt());
        assertEquals("ok", client.send("Test.echo", Map.of("v", "ok")).get(5, TimeUnit.SECONDS)
                .path("echo").path("v").asText());
    }

    @Test
    void theLoopbackGuardRefusesEveryHostExceptTheLiteralLoopbackAddresses() {
        String[] refused = {
                "ws://example.com:9222/devtools/browser/x",
                "ws://192.168.1.10:9222/devtools/browser/x",
                "ws://10.0.0.5/devtools/browser/x",
                "ws://127.0.0.1.evil.com:9222/devtools/browser/x",
                "ws://localhost:9222/devtools/browser/x",
                "ws://127.0.0.2:9222/devtools/browser/x",
                "ws://user@127.0.0.1:9222/devtools/browser/x",
                "ws://127.0.0.1@evil.com:9222/devtools/browser/x",
                "ws://[2001:db8::1]:9222/devtools/browser/x",
                "http://127.0.0.1:9222/devtools/browser/x",
                "wss://127.0.0.1:9222/devtools/browser/x",
                "127.0.0.1:9222",
                "",
                null};
        for (String url : refused) {
            assertThrows(IllegalArgumentException.class, () -> CdpClient.connect(url), "must be refused: " + url);
        }
        assertEquals(0, chromium.httpRequests.get());
        assertFalse(chromium.hasClient(), "a refused URL must never open a connection");
    }

    @Test
    void theLiteralLoopbackAddressesPassTheGuard() throws Exception {
        assertNotNull(connect());   // 127.0.0.1 to a live server
        // ::1 passes the guard and fails later as a plain I/O error (nothing listens there), not as a refusal.
        assertThrows(IOException.class, () -> CdpClient.connect("ws://[::1]:9/devtools/browser/x"));
        assertTrue(Loopback.isLoopbackHost("127.0.0.1"));
        assertTrue(Loopback.isLoopbackHost("::1"));
        assertTrue(Loopback.isLoopbackHost("[::1]"));
        assertFalse(Loopback.isLoopbackHost("localhost"));
        assertFalse(Loopback.isLoopbackHost(null));
    }

    /** A handshake answered after the caller has given up must not leave an open connection behind. */
    @Test
    void aHandshakeAnsweredAfterTheCallerWasInterruptedIsClosed() throws Exception {
        try (var server = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            Thread caller = new Thread(() -> {
                try {
                    CdpClient.connect("ws://127.0.0.1:" + server.getLocalPort() + "/devtools/browser/x").close();
                } catch (java.io.IOException expected) {
                    // interrupted
                }
            });
            caller.start();
            try (var socket = server.accept()) {
                socket.setSoTimeout(10_000);
                var in = new java.io.BufferedReader(new java.io.InputStreamReader(socket.getInputStream(),
                        java.nio.charset.StandardCharsets.ISO_8859_1));
                String key = null;
                for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) {
                    if (line.toLowerCase(java.util.Locale.ROOT).startsWith("sec-websocket-key:")) {
                        key = line.substring(line.indexOf(':') + 1).strip();
                    }
                }
                caller.interrupt();
                caller.join(10_000);
                String accept = java.util.Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-1")
                        .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)));
                socket.getOutputStream().write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
                        .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                int read;
                try {
                    read = in.read();
                } catch (java.net.SocketTimeoutException stillOpen) {
                    read = 0;
                } catch (java.io.IOException reset) {
                    read = -1;
                }
                assertEquals(-1, read, "the client must close the connection");
            }
        }
    }
}
