package com.harpoon.browser;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CdpTargetsTest {

    private FakeChromium chromium;

    @BeforeEach
    void startServer() throws Exception {
        chromium = new FakeChromium();
    }

    @AfterEach
    void stopServer() throws Exception {
        chromium.close();
    }

    @Test
    void listsTheOpenTargetsFromTheDevToolsEndpoint() throws Exception {
        List<CdpTargets.Target> targets = CdpTargets.list("127.0.0.1", chromium.port());

        assertEquals(List.of("T1", "T2", "W1", "X1"), targets.stream().map(CdpTargets.Target::id).toList());
        assertEquals(List.of("T1", "T2", "X1"),
                targets.stream().filter(CdpTargets.Target::isPage).map(CdpTargets.Target::id).toList());
        CdpTargets.Target first = targets.get(0);
        assertEquals("Example", first.title());
        assertEquals("http://127.0.0.1/", first.url());
        assertEquals("ws://127.0.0.1:" + chromium.port() + "/devtools/page/T1", first.webSocketDebuggerUrl());
        assertNull(targets.get(1).webSocketDebuggerUrl(), "a target another client is attached to reports no URL");
    }

    @Test
    void aNonLoopbackWebSocketUrlInTheResponseIsDroppedBecauseItIsUntrustedData() throws Exception {
        CdpTargets.Target hostile = CdpTargets.list("127.0.0.1", chromium.port()).stream()
                .filter(t -> t.id().equals("X1")).findFirst().orElseThrow();
        assertNull(hostile.webSocketDebuggerUrl(), "the list must never hand out a non-loopback URL to connect to");
    }

    @Test
    void readsTheBrowserLevelWebSocketUrl() throws Exception {
        assertEquals(chromium.browserUrl(), CdpTargets.browserWebSocketUrl("127.0.0.1", chromium.port()));
    }

    @Test
    void aBrowserUrlThatPointsOffTheMachineIsRefused() {
        chromium.versionWebSocketUrl = "ws://evil.example:9222/devtools/browser/abc";
        IOException error = assertThrows(IOException.class,
                () -> CdpTargets.browserWebSocketUrl("127.0.0.1", chromium.port()));
        assertTrue(error.getMessage().contains("non-loopback"), error.getMessage());

        chromium.versionWebSocketUrl = "ws://127.0.0.1@evil.example/devtools/browser/abc";
        assertThrows(IOException.class, () -> CdpTargets.browserWebSocketUrl("127.0.0.1", chromium.port()));
    }

    @Test
    void refusedHostsAndPortsSendNothingOverTheNetwork() {
        for (String host : new String[] {"example.com", "192.168.1.5", "localhost", "127.0.0.1.evil.com", "", null}) {
            assertThrows(IllegalArgumentException.class, () -> CdpTargets.list(host, chromium.port()),
                    "must be refused: " + host);
            assertThrows(IllegalArgumentException.class, () -> CdpTargets.browserWebSocketUrl(host, chromium.port()));
        }
        assertThrows(IllegalArgumentException.class, () -> CdpTargets.list("127.0.0.1", 0));
        assertThrows(IllegalArgumentException.class, () -> CdpTargets.list("127.0.0.1", 65536));
        assertEquals(0, chromium.httpRequests.get(), "a refused request must never reach the endpoint");
        assertFalse(chromium.hasClient());
    }

    @Test
    void aPortNobodyListensOnIsAnIoErrorNotARefusal() throws Exception {
        int closedPort;
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            closedPort = probe.getLocalPort();
        }
        int port = closedPort;
        assertThrows(IOException.class, () -> CdpTargets.list("127.0.0.1", port));
    }
}
