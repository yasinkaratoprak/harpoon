package com.harpoon.core;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Where the HTTP proxy listens. The default is {@value #LOOPBACK}: only programs on this computer can use it.
 * Listening on every interface ({@value #ALL_INTERFACES}) is an explicit opt-in for testing a phone, tablet or VM
 * through Harpoon; it is then reachable by other machines on the network, limited by a {@link ProxyClientFilter}.
 *
 * <p>Only IP literals are accepted. A host name such as {@code localhost} could resolve to a different interface on
 * another machine or after a DNS change, so it never decides what the proxy is exposed to.</p>
 */
public final class ListenAddress {

    /** The default: this computer only. */
    public static final String LOOPBACK = "127.0.0.1";
    /** Every IPv4 interface of this computer. */
    public static final String ALL_INTERFACES = "0.0.0.0";

    private ListenAddress() { }

    /**
     * Returns {@code address} stripped of spaces and brackets.
     *
     * @throws IllegalArgumentException when it is empty or not an IPv4/IPv6 literal
     */
    public static String requireLiteral(String address) {
        String a = address == null ? "" : address.strip();
        if (a.startsWith("[") && a.endsWith("]")) {
            a = a.substring(1, a.length() - 1);
        }
        if (a.isEmpty() || a.startsWith("[") || !Scope.isAddressRule(a) || a.contains("/")) {
            throw new IllegalArgumentException("Listen address must be an IP address such as " + LOOPBACK + " or "
                    + ALL_INTERFACES + ": " + address);
        }
        return a;
    }

    /** True when only this computer can reach a listener bound to {@code address} (127.0.0.0/8 or ::1). */
    public static boolean isLoopback(String address) {
        try {
            return InetAddress.ofLiteral(requireLiteral(address)).isLoopbackAddress();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** True for the wildcard addresses {@code 0.0.0.0} and {@code ::}. */
    public static boolean isWildcard(String address) {
        try {
            return InetAddress.ofLiteral(requireLiteral(address)).isAnyLocalAddress();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * The address a program on this computer uses to reach a listener bound to {@code bindAddress}: loopback for a
     * loopback or wildcard bind, otherwise the bound address itself.
     */
    public static String localHostFor(String bindAddress) {
        String a = requireLiteral(bindAddress);
        if (isLoopback(a)) {
            return a;
        }
        if (isWildcard(a)) {
            return a.contains(":") ? "::1" : LOOPBACK;
        }
        return a;
    }

    /**
     * IPv4 addresses of this computer's interfaces that are up and not loopback, in interface order: the addresses
     * another device would put in its proxy settings. Empty when none can be read.
     */
    public static List<String> lanAddresses() {
        List<String> out = new ArrayList<>();
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nif.isUp() || nif.isLoopback()) {
                    continue;
                }
                for (InetAddress a : Collections.list(nif.getInetAddresses())) {
                    if (a instanceof Inet4Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress()) {
                        out.add(a.getHostAddress());
                    }
                }
            }
        } catch (SocketException | RuntimeException e) {
            return List.of();
        }
        return List.copyOf(out);
    }
}
