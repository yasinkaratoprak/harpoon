package com.harpoon.core;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Which client addresses may use the proxy when it listens beyond loopback. A connection from any other address is
 * closed before a byte is read, so an exposed Harpoon is not an open proxy for whoever can reach the port.
 *
 * <p>Entries are IPv4/IPv6 addresses and CIDRs, matched the way {@link Scope} matches them. The list is never
 * empty: an empty text means {@link #PRIVATE_NETWORKS}. Loopback is always allowed.</p>
 */
public final class ProxyClientFilter {

    /** Declared first: {@link #PRIVATE_NETWORKS} reads it while the class initialises. */
    private static final List<String> LOOPBACK = List.of("127.0.0.0/8", "::1");

    /** Loopback, the RFC 1918 ranges, IPv6 unique-local and link-local: devices on a home or lab network. */
    public static final ProxyClientFilter PRIVATE_NETWORKS = new ProxyClientFilter(List.of(
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"));

    private final List<String> entries;
    private final Scope matcher = new Scope();

    private ProxyClientFilter(List<String> entries) {
        this.entries = List.copyOf(entries);
        for (String e : LOOPBACK) {
            matcher.add(e);
        }
        for (String e : this.entries) {
            matcher.add(e);
        }
    }

    /**
     * Parses the owner's list (entries separated by spaces, commas or line breaks). Blank text gives
     * {@link #PRIVATE_NETWORKS}.
     *
     * @throws IllegalArgumentException naming every entry that is not an address or CIDR
     */
    public static ProxyClientFilter parse(String text) {
        List<String> entries = new ArrayList<>();
        for (String part : (text == null ? "" : text).split("[\\s,]+")) {
            if (!part.isBlank()) {
                entries.add(part.strip().toLowerCase(Locale.ROOT));
            }
        }
        if (entries.isEmpty()) {
            return PRIVATE_NETWORKS;
        }
        List<String> invalid = entries.stream().filter(e -> !Scope.isAddressRule(e)).toList();
        if (!invalid.isEmpty()) {
            throw new IllegalArgumentException("Not an IP address or CIDR: " + String.join(", ", invalid));
        }
        return new ProxyClientFilter(entries);
    }

    /** The entries as written (loopback, always allowed, is not listed). */
    public List<String> entries() {
        return entries;
    }

    /** The entries joined by spaces, for a text field. */
    public String text() {
        return String.join(" ", entries);
    }

    /** May a client at {@code address} use the proxy. */
    public boolean accepts(InetAddress address) {
        if (address == null) {
            return false;
        }
        if (address.isLoopbackAddress()) {
            return true;
        }
        String literal = address.getHostAddress();
        int zone = literal.indexOf('%');
        return matcher.contains(zone >= 0 ? literal.substring(0, zone) : literal);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ProxyClientFilter other && entries.equals(other.entries);
    }

    @Override
    public int hashCode() {
        return entries.hashCode();
    }

    @Override
    public String toString() {
        return text();
    }
}
