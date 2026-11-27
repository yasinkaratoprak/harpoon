package com.harpoon;

import com.harpoon.core.ProxyReachability;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProxyReachabilityTest {

    @Test
    void reportsAnOccupiedLoopbackPortAsReachable() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            ProxyReachability.Result result = ProxyReachability.check("127.0.0.1", listener.getLocalPort());
            assertTrue(result.reachable());
            assertTrue(result.message().contains(result.address()));
        }
    }

    @Test
    void reportsAFreeLoopbackPortWithTheConnectionError() throws Exception {
        int port;
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = listener.getLocalPort();
        }
        ProxyReachability.Result result = ProxyReachability.check("127.0.0.1", port);
        assertFalse(result.reachable());
        assertTrue(result.message().contains(result.address()));
        assertTrue(result.message().contains("connect"));
    }
}
