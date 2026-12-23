package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.ListenAddress;
import com.harpoon.core.ProxyClientFilter;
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
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/** The opt-in listener beyond loopback: address rules, the client allow-list and the PAC file it serves. */
class ProxyListenerTest {
    @TempDir Path tmp;
    private Engine engine;

    @BeforeEach
    void setUp() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
    }

    @Test
    void onlyIpLiteralsAreListenAddresses() {
        assertEquals("127.0.0.1", ListenAddress.requireLiteral(" 127.0.0.1 "));
        assertEquals("::1", ListenAddress.requireLiteral("[::1]"));
        for (String bad : new String[] {"localhost", "", "10.0.0.0/8", "example.com", null}) {
            assertThrows(IllegalArgumentException.class, () -> ListenAddress.requireLiteral(bad), String.valueOf(bad));
        }
        assertTrue(ListenAddress.isLoopback("127.0.0.1"));
        assertTrue(ListenAddress.isLoopback("::1"));
        assertFalse(ListenAddress.isLoopback("0.0.0.0"));
        assertTrue(ListenAddress.isWildcard("0.0.0.0"));
        assertTrue(ListenAddress.isWildcard("::"));
        assertEquals("127.0.0.1", ListenAddress.localHostFor("0.0.0.0"));
        assertEquals("::1", ListenAddress.localHostFor("::"));
        assertEquals("192.168.1.9", ListenAddress.localHostFor("192.168.1.9"));
    }

    @Test
    void theClientListDefaultsToPrivateNetworksAndAlwaysAllowsLoopback() throws Exception {
        assertSame(ProxyClientFilter.PRIVATE_NETWORKS, ProxyClientFilter.parse("  "));
        ProxyClientFilter priv = ProxyClientFilter.PRIVATE_NETWORKS;
        assertTrue(priv.accepts(InetAddress.ofLiteral("192.168.1.20")));
        assertTrue(priv.accepts(InetAddress.ofLiteral("10.4.5.6")));
        assertTrue(priv.accepts(InetAddress.ofLiteral("172.31.255.1")));
        assertTrue(priv.accepts(InetAddress.ofLiteral("fd00::7")));
        assertFalse(priv.accepts(InetAddress.ofLiteral("172.32.0.1")));
        assertFalse(priv.accepts(InetAddress.ofLiteral("8.8.8.8")));
        assertFalse(priv.accepts(InetAddress.ofLiteral("2001:db8::1")));
        assertFalse(priv.accepts(null));

        ProxyClientFilter one = ProxyClientFilter.parse("203.0.113.7, 198.51.100.0/24");
        assertEquals(List.of("203.0.113.7", "198.51.100.0/24"), one.entries());
        assertTrue(one.accepts(InetAddress.ofLiteral("198.51.100.200")));
        assertTrue(one.accepts(InetAddress.ofLiteral("127.0.0.1")), "loopback is always allowed");
        assertTrue(one.accepts(InetAddress.ofLiteral("::1")));
        assertFalse(one.accepts(InetAddress.ofLiteral("192.168.1.20")));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ProxyClientFilter.parse("10.0.0.1 phone.local 999.1.1.1"));
        assertTrue(e.getMessage().contains("phone.local") && e.getMessage().contains("999.1.1.1"), e.getMessage());
    }

    @Test
    void aHostNameIsRefusedAsBindAddressAndTheRunningListenerStays() throws Exception {
        int port = freePort();
        engine.startProxy("127.0.0.1", port);
        assertThrows(IllegalArgumentException.class, () -> engine.startProxy("localhost", freePort()));
        assertEquals(port, engine.listeningPort());
        assertEquals("127.0.0.1", engine.listenAddress());
        assertFalse(engine.proxyExposed());
        assertNull(engine.proxyClients(), "no client list applies on loopback");
    }

    @Test
    void allInterfacesIsExposedAndStillServesThisComputer() throws Exception {
        int port = freePort();
        engine.startProxy(ListenAddress.ALL_INTERFACES, port, ProxyClientFilter.parse("203.0.113.0/24"));
        assertTrue(engine.proxyExposed());
        assertEquals("0.0.0.0", engine.listenAddress());
        assertEquals(List.of("203.0.113.0/24"), engine.proxyClients().entries());
        assertTrue(get("127.0.0.1", port, "/").startsWith("HTTP/1.1 400"), "loopback clients are always let in");

        engine.setPacEnabled(true);
        assertEquals("http://127.0.0.1:" + port + "/proxy.pac", engine.pacUrl());
        assertTrue(get("127.0.0.1", port, "/proxy.pac").contains("PROXY 127.0.0.1:" + port));

        engine.startProxy(ListenAddress.LOOPBACK, port);
        assertFalse(engine.proxyExposed());
        assertNull(engine.proxyClients());
    }

    @Test
    void aClientOutsideTheListIsCutOffAndLetInOnceListed() throws Exception {
        List<String> lan = ListenAddress.lanAddresses();
        assumeFalse(lan.isEmpty(), "needs a non-loopback IPv4 interface");
        String address = lan.getFirst();
        int port = freePort();
        engine.startProxy(ListenAddress.ALL_INTERFACES, port, ProxyClientFilter.parse("203.0.113.0/24"));
        assertEquals("", get(address, port, "/"), "a client from " + address + " is closed before any reply");

        engine.startProxy(ListenAddress.ALL_INTERFACES, port, ProxyClientFilter.parse(address));
        assertEquals(port, engine.listeningPort(), "changing only the client list keeps the listener");
        assertTrue(get(address, port, "/").startsWith("HTTP/1.1 400"));

        engine.setPacEnabled(true);
        assertTrue(get(address, port, "/proxy.pac").contains("PROXY " + address + ":" + port),
                "the PAC file names the address the device connected to");
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return s.getLocalPort();
        }
    }

    /** Sends a GET from {@code host} to {@code host:port}; an empty string means the proxy closed the connection. */
    private static String get(String host, int port, String path) throws Exception {
        try (Socket s = new Socket()) {
            s.bind(new InetSocketAddress(host, 0));
            s.connect(new InetSocketAddress(host, port), 10_000);
            s.setSoTimeout(10_000);
            s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            InputStream in = s.getInputStream();
            byte[] buf = new byte[4096];
            try {
                for (int n; (n = in.read(buf)) > 0; ) {
                    out.write(buf, 0, n);
                }
            } catch (SocketException reset) {
                // A refused client may see a reset instead of an orderly close.
            }
            return out.toString(StandardCharsets.UTF_8);
        }
    }

    @Test
    void aBracketedAddressWithAPortIsRefused() {
        for (String bad : new String[] {"[::1]:8080", "[[::1]]", "[2001:db8::1]:443"}) {
            assertThrows(IllegalArgumentException.class, () -> ListenAddress.requireLiteral(bad), bad);
            assertThrows(IllegalArgumentException.class, () -> ProxyClientFilter.parse(bad), bad);
        }
    }
}
