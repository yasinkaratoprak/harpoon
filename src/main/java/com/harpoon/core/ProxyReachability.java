package com.harpoon.core;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Small loopback-only self-test used by the setup wizard. */
public final class ProxyReachability {

    private static final int CONNECT_TIMEOUT_MILLIS = 1_000;

    private ProxyReachability() {
    }

    public record Result(boolean reachable, String address, String message) {
    }

    /**
     * Attempts a TCP connection to the configured listener and returns the exact failure message.
     * The caller decides whether the host is a loopback address; the wizard only passes 127.0.0.1.
     */
    public static Result check(String host, int port) {
        String address = host + ":" + port;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MILLIS);
            return new Result(true, address, "Connected to " + address + ".");
        } catch (IOException | RuntimeException e) {
            String detail = e.getMessage();
            if (detail == null || detail.isBlank()) {
                detail = e.getClass().getSimpleName();
            }
            return new Result(false, address, "Could not connect to " + address + ": " + detail);
        }
    }
}
