package com.harpoon;

import com.harpoon.core.OobAcceptFrom;
import com.harpoon.core.OobEvent;
import com.harpoon.core.OobServer;
import com.harpoon.core.Scope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** SR-10: who may add events to the local OOB listener. Everything runs on loopback. */
class OobAcceptFromTest {

    private static final String DOMAIN = "oob.test.local";

    private static OobServer loopbackServer(String acceptFrom) throws Exception {
        OobServer s = new OobServer(DOMAIN, freeUdp(), freeTcp(), "127.0.0.1", "127.0.0.1");
        s.setAcceptFrom(OobAcceptFrom.parse(acceptFrom));
        s.start();
        return s;
    }

    @Test
    void httpAndDnsFromAnAllowedSourceAreRecorded() throws Exception {
        OobServer s = loopbackServer("127.0.0.0/8 10.0.0.0/24");
        try {
            String token = s.newToken();
            assertEquals(200, httpGet(s.httpUrl("ignored", token)));
            assertNotNull(dns(s.dnsPort(), token + "." + DOMAIN), "the DNS query is answered");
            List<OobEvent> events = waitFor(s, token, 2);
            assertEquals(List.of("http", "dns"), events.stream().map(OobEvent::type).toList());
            assertEquals(0, s.droppedEvents());
        } finally {
            s.stop();
        }
    }

    @Test
    void fromASourceOutsideTheListTheyAreDroppedAndCountedButStillAnswered() throws Exception {
        OobServer s = loopbackServer("10.0.0.0/8");
        try {
            String token = s.newToken();
            assertEquals(200, httpGet(s.httpUrl("ignored", token)), "the answer does not change");
            assertNotNull(dns(s.dnsPort(), token + "." + DOMAIN), "the DNS answer does not change either");
            long deadline = System.currentTimeMillis() + 3000;
            while (s.droppedEvents() < 2 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(2, s.droppedEvents(), "one HTTP and one DNS interaction dropped");
            assertTrue(s.events(token).isEmpty(), "never recorded");
            assertTrue(s.allEvents().isEmpty());

            s.setAcceptFrom(OobAcceptFrom.parse("127.0.0.1"));   // a change applies while running
            assertEquals(200, httpGet(s.httpUrl("ignored", token)));
            assertEquals(1, waitFor(s, token, 1).size());
        } finally {
            s.stop();
        }
    }

    @Test
    void anEmptyListAcceptsEverything() throws Exception {
        assertSame(OobAcceptFrom.ANYONE, OobAcceptFrom.parse("  "));
        assertTrue(OobAcceptFrom.ANYONE.acceptsAnyone());
        assertTrue(OobAcceptFrom.ANYONE.accepts("203.0.113.9"));
        assertTrue(OobAcceptFrom.ANYONE.accepts(null), "even an unknown source, as before");
        OobServer s = new OobServer(DOMAIN, freeUdp(), freeTcp(), "127.0.0.1", "127.0.0.1");
        assertTrue(s.acceptFrom().acceptsAnyone(), "the default is today's behaviour");
        s.start();
        try {
            String token = s.newToken();
            assertEquals(200, httpGet(s.httpUrl("ignored", token)));
            assertEquals(1, waitFor(s, token, 1).size());
        } finally {
            s.stop();
        }
        assertFalse(OobAcceptFrom.parse("10.0.0.1").accepts(null), "a non-empty list never accepts an unknown source");
    }

    @Test
    void ipv4AndIpv6CidrsMatchAddressesNotText() {
        OobAcceptFrom list = OobAcceptFrom.parse("10.1.2.0/24, 2001:db8::/32\nfe80::/10");
        assertTrue(list.accepts("10.1.2.200"));
        assertFalse(list.accepts("10.1.3.1"));
        assertTrue(list.accepts("2001:db8:0:0:0:0:0:5"), "the uncompressed form Java reports");
        assertTrue(list.accepts("2001:DB8::abcd"));
        assertFalse(list.accepts("2001:db9::1"));
        assertTrue(list.accepts("fe80:0:0:0:0:0:0:1%en0"), "a zone id does not matter");
        assertFalse(list.accepts("::1"));
        assertEquals(List.of("10.1.2.0/24", "2001:db8::/32", "fe80::/10"), list.entries());
    }

    @Test
    void anIpv6SourceIsMatchedWhenThisMachineHasIpv6Loopback() throws Exception {
        assumeTrue(ipv6Loopback(), "no IPv6 loopback here");
        OobServer s = new OobServer(DOMAIN, freeUdp(), freeTcp(), "127.0.0.1", "::1");
        s.setAcceptFrom(OobAcceptFrom.parse("::1/128"));
        s.start();
        try {
            String token = s.newToken();
            assertTrue(s.httpUrl("ignored", token).startsWith("http://[::1]:"), s.httpUrl("ignored", token));
            assertEquals(200, httpGet(s.httpUrl("ignored", token)));
            assertEquals(1, waitFor(s, token, 1).size());
            s.setAcceptFrom(OobAcceptFrom.parse("2001:db8::/32"));
            assertEquals(200, httpGet(s.httpUrl("ignored", token)));
            assertEquals(1, s.droppedEvents());
        } finally {
            s.stop();
        }
    }

    @Test
    void onlyAddressesAndCidrsAreAccepted() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> OobAcceptFrom.parse("10.0.0.1 example.com 10.0.0.0/33"));
        assertTrue(e.getMessage().contains("example.com") && e.getMessage().contains("10.0.0.0/33"), e.getMessage());
        assertTrue(Scope.isAddressRule("192.0.2.7"));
        assertTrue(Scope.isAddressRule("[2001:db8::]/32"));
        assertFalse(Scope.isAddressRule("example.com"));
        assertFalse(Scope.isAddressRule("0.0.1"));
    }

    @Test
    void oneClickFromTheScopeTakesItsAddressRulesAndLoopback() {
        Scope scope = new Scope();
        scope.add("example.com");
        scope.add("10.0.0.0/24");
        scope.add("[2001:db8::]/32");
        scope.add("192.0.2.7");
        assertEquals(List.of("10.0.0.0/24", "2001:db8::/32", "192.0.2.7", "127.0.0.1", "::1"),
                OobAcceptFrom.fromScope(scope).entries(), "host names are skipped: a source address is never a name");
        assertEquals(List.of("127.0.0.1", "::1"), OobAcceptFrom.fromScope(new Scope()).entries());
    }

    @Test
    void aLoopbackOnlyScopeBindsLoopbackAndUrlsPointWhereTheListenerIs() {
        Scope scope = new Scope();
        assertEquals("192.168.1.4", OobServer.bindHostFor(scope, "192.168.1.4"), "an empty scope keeps the LAN address");
        scope.add("localhost");
        scope.add("127.0.0.1");
        scope.add("::1");
        scope.add("127.0.0.0/8");
        assertTrue(scope.isLoopbackOnly());
        assertEquals("127.0.0.1", OobServer.bindHostFor(scope, "192.168.1.4"));
        scope.add("10.0.0.5");
        assertFalse(scope.isLoopbackOnly());
        assertEquals("192.168.1.4", OobServer.bindHostFor(scope, "192.168.1.4"));
        Scope wide = new Scope();
        wide.add("127.0.0.0/7");
        assertFalse(wide.isLoopbackOnly(), "a CIDR wider than 127/8 is not loopback only");

        OobServer bound = new OobServer(DOMAIN, 0, 8888, "127.0.0.1", "127.0.0.1");
        assertEquals("http://127.0.0.1:8888/oob/t", bound.httpUrl("192.168.1.4", "t"), "the URL names the bound address");
        assertEquals("127.0.0.1", bound.boundAddress());
        OobServer any = new OobServer(DOMAIN, 0, 8888);
        assertEquals("http://10.0.0.9:8888/oob/t", any.httpUrl("10.0.0.9", "t"), "unbound: the caller's address, as before");
    }

    @Test
    void theListIsKeptPerProject(@TempDir Path project) throws Exception {
        assertSame(OobAcceptFrom.ANYONE, OobAcceptFrom.load(project), "no file: anyone");
        OobAcceptFrom.parse("10.0.0.0/24 ::1").save(project);
        assertTrue(Files.isRegularFile(project.resolve(OobAcceptFrom.FILE_NAME)));
        assertEquals(List.of("10.0.0.0/24", "::1"), OobAcceptFrom.load(project).entries());

        Files.writeString(project.resolve(OobAcceptFrom.FILE_NAME), "acceptFrom=10.0.0.0/24 not-an-address\n");
        assertEquals(List.of("10.0.0.0/24"), OobAcceptFrom.load(project).entries(),
                "a damaged entry is skipped; the rest stays in force");
    }

    // ---- helpers ----

    private static int httpGet(String url) throws Exception {
        HttpURLConnection c = (HttpURLConnection) URI.create(url).toURL().openConnection();
        c.setConnectTimeout(3000);
        c.setReadTimeout(3000);
        try {
            return c.getResponseCode();
        } finally {
            c.disconnect();
        }
    }

    private static List<OobEvent> waitFor(OobServer s, String token, int n) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 3000;
        while (s.events(token).size() < n && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        return s.events(token);
    }

    /** Sends an A query for {@code name} to 127.0.0.1 and returns the answer (null when none arrived). */
    private static byte[] dns(int port, String name) throws Exception {
        ByteArrayOutputStream q = new ByteArrayOutputStream();
        q.write(new byte[] {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
        for (String label : name.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            q.write(b.length);
            q.write(b);
        }
        q.write(new byte[] {0x00, 0x00, 0x01, 0x00, 0x01});
        byte[] packet = q.toByteArray();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(3000);
            socket.send(new DatagramPacket(packet, packet.length, InetAddress.getByName("127.0.0.1"), port));
            byte[] buf = new byte[512];
            DatagramPacket answer = new DatagramPacket(buf, buf.length);
            try {
                socket.receive(answer);
                return java.util.Arrays.copyOf(buf, answer.getLength());
            } catch (java.net.SocketTimeoutException e) {
                return null;
            }
        }
    }

    private static boolean ipv6Loopback() {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("::1"))) {
            return s.getLocalPort() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static int freeTcp() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private static int freeUdp() throws Exception {
        try (DatagramSocket s = new DatagramSocket(0)) {
            return s.getLocalPort();
        }
    }
}
