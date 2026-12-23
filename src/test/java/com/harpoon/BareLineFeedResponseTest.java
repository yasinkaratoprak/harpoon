package com.harpoon;

import com.harpoon.core.RawHttp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.BufferedInputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Some embedded servers end the lines of a response head with a bare LF; browsers and curl read that. */
class BareLineFeedResponseTest {
    @TempDir Path dir;

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theAnswerReachesTheClient(boolean aggregated) throws Exception {
        String wire = "HTTP/1.1 200 OK\nX-Device: camera\nContent-Length: 7\n\na\r\n\r\nb\n";
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(wire))) {
            if (aggregated) {
                proxy.useAggregatedPath();
            }
            StreamingKeepAliveTest.Response client = proxy.exchange("GET", "/", "");
            assertTrue(client.head().startsWith("HTTP/1.1 200 OK\r\nX-Device: camera\r\n"), client.head());
            assertEquals("a\r\n\r\nb\n", client.text());
            byte[] recorded = proxy.awaitEntry().response();
            if (!aggregated) {
                assertEquals(wire, new String(recorded, StandardCharsets.ISO_8859_1), "History keeps the target's bytes");
            }
            RawHttp.View shown = RawHttp.toView(recorded, true);
            assertEquals("a\r\n\r\nb\n", new String(shown.bodyBytes(), StandardCharsets.ISO_8859_1));
            assertTrue(shown.text().startsWith("HTTP/1.1 200 OK\nX-Device: camera\nContent-Length: 7\n\na"), shown.text());
        }
    }

    @Test
    void theHeadOfAChunkedAnswerMayUseBareLineFeeds() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(
                "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n5\r\nhello\r\n0\r\n\r\n"))) {
            assertEquals("hello", proxy.exchange("GET", "/", "").text());
        }
    }

    @Test
    void aWebSocketTargetMayUseBareLineFeedsToo() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, (head, out) -> {
            out.write(ProxyFixture.latin1("HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\n"
                    + "Sec-WebSocket-Accept: " + PlainTunnelTest.accept(head) + "\n\n"));
            out.flush();
            return true;
        }); Socket client = proxy.client()) {
            client.getOutputStream().write(ProxyFixture.latin1("GET http://127.0.0.1:" + proxy.originPort()
                    + "/socket HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"));
            assertTrue(StreamingBodiesTest.readHead(new BufferedInputStream(client.getInputStream())).startsWith("HTTP/1.1 101"));
        }
    }

    /** Two parsers that disagree about where a request ends is how requests are smuggled. */
    @Test
    void aRequestWithBareLineFeedsIsStillRefused() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
             Socket client = proxy.client()) {
            client.getOutputStream().write(ProxyFixture.latin1("GET http://127.0.0.1:" + proxy.originPort()
                    + "/ HTTP/1.1\nHost: 127.0.0.1\n\n"));
            assertTrue(StreamingBodiesTest.readHead(new BufferedInputStream(client.getInputStream())).startsWith("HTTP/1.1 400"));
        }
    }
}
