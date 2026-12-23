package com.harpoon;

import com.harpoon.core.Entry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedInputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A WebSocket upgrade request is recorded together with the target's answer. */
class WebSocketHandshakeHistoryTest {
    private static final String UPGRADE = "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

    @TempDir Path dir;

    @Test
    void aRefusalReachesTheClientAndHistoryInFull() throws Exception {
        String page = "x".repeat(100_000); // more than the 64 KiB that used to end the connection
        String answer = "HTTP/1.1 403 Forbidden\r\nX-Reason: origin\r\nContent-Length: " + page.length() + "\r\n\r\n" + page;
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(answer))) {
            StreamingKeepAliveTest.Response client = proxy.exchange("GET", "/socket", UPGRADE);
            assertTrue(client.head().startsWith("HTTP/1.1 403"), client.head());
            assertEquals(page, client.text());
            Entry entry = proxy.awaitEntry();
            assertEquals(403, entry.status());
            assertEquals(answer, new String(entry.response(), StandardCharsets.ISO_8859_1));
            assertEquals(1, proxy.recorded.size());
        }
    }

    @Test
    void anAcceptedUpgradeIsRecordedWithIts101() throws Exception {
        String answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: ";
        try (ProxyFixture proxy = new ProxyFixture(dir, (head, out) -> {
            out.write(ProxyFixture.latin1(answer + PlainTunnelTest.accept(head) + "\r\n\r\n"));
            out.flush();
            return true;
        }); Socket client = proxy.client()) {
            client.getOutputStream().write(ProxyFixture.latin1("GET http://127.0.0.1:" + proxy.originPort()
                    + "/socket HTTP/1.1\r\nHost: 127.0.0.1\r\n" + UPGRADE + "\r\n"));
            assertTrue(StreamingBodiesTest.readHead(new BufferedInputStream(client.getInputStream())).startsWith("HTTP/1.1 101"));
            Entry entry = proxy.awaitEntry();
            assertEquals(101, entry.status());
            assertTrue(new String(entry.response(), StandardCharsets.ISO_8859_1).startsWith(answer));
        }
    }

    @Test
    void aTargetThatHangsUpIsRecordedWithoutAnAnswer() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, (head, out) -> false)) {
            StreamingKeepAliveTest.Response client = proxy.exchange("GET", "/socket", UPGRADE);
            assertTrue(client.head().startsWith("HTTP/1.1 502"), client.head());
            assertTrue(client.text().contains("closed the connection"), client.text());
            assertNull(proxy.awaitEntry().response());
            assertEquals(1, proxy.recorded.size());
        }
    }

    @Test
    void aTargetThatCannotBeReachedIsAnsweredWith502() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, (head, out) -> false)) {
            proxy.origin.close();
            StreamingKeepAliveTest.Response client = proxy.exchange("GET", "/socket", UPGRADE);
            assertTrue(client.head().startsWith("HTTP/1.1 502"), client.head());
            assertTrue(client.text().contains("Connection refused"), client.text());
            assertNull(proxy.awaitEntry().response());
            assertEquals(1, proxy.recorded.size());
        }
    }

    @Test
    void anInvalidAcceptKeyIsAnsweredWith502() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer("HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bm90IHRoZSBrZXk=\r\n\r\n"))) {
            StreamingKeepAliveTest.Response client = proxy.exchange("GET", "/socket", UPGRADE);
            assertTrue(client.head().startsWith("HTTP/1.1 502"), client.head());
            assertEquals(101, proxy.awaitEntry().status(), "History shows what the target answered");
        }
    }
}
