package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.WsFrame;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.harpoon.ProxyFixture.latin1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CONNECT tunnels that carry plain HTTP: browsers open ws:// through an HTTP proxy this way, curl -p does it for http://. */
class PlainTunnelTest {
    @TempDir
    Path dir;

    private static InputStream connect(ProxyFixture f, Socket s) throws Exception {
        s.getOutputStream().write(latin1("CONNECT 127.0.0.1:" + f.originPort() + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
        assertTrue(StreamingBodiesTest.readHead(s.getInputStream()).startsWith("HTTP/1.1 200"));
        return s.getInputStream();
    }

    /** The Sec-WebSocket-Accept value for an upgrade request. */
    static String accept(String head) throws Exception {
        Matcher key = Pattern.compile("(?i)sec-websocket-key:\\s*(\\S+)").matcher(head);
        assertTrue(key.find(), head);
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                .digest(latin1(key.group(1) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
    }

    @Test
    void plainHttpInsideAConnectTunnelIsProxiedAndRecorded() throws Exception {
        try (ProxyFixture f = new ProxyFixture(dir, ProxyFixture.answer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
             Socket s = f.client()) {
            InputStream in = connect(f, s);
            s.getOutputStream().write(latin1("GET /in-tunnel HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(in).text());
            Entry e = f.awaitEntry();
            assertEquals("/in-tunnel", e.path());
            assertEquals(f.originPort(), e.port());
            assertFalse(e.tls());
        }
    }

    @Test
    void aPlainWebSocketInsideAConnectTunnelIsBridged() throws Exception {
        BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
        StreamingKeepAliveTest.Script webSocket = (head, out) -> {
            String accept = accept(head);
            out.write(latin1("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"));
            out.write(new byte[] {(byte) 0x81, 5, 'h', 'e', 'l', 'l', 'o'});
            out.flush();
            return true;
        };
        try (ProxyFixture f = new ProxyFixture(dir, webSocket); Socket s = f.client()) {
            f.engine.setWsFrameListener(frames::add);
            InputStream in = connect(f, s);
            s.getOutputStream().write(latin1("GET /socket HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"));
            String head = StreamingBodiesTest.readHead(in);
            assertTrue(head.startsWith("HTTP/1.1 101"), head);
            assertEquals("hello", new String(in.readNBytes(7), 2, 5, StandardCharsets.UTF_8));
            WsFrame frame = frames.poll(5, TimeUnit.SECONDS);
            assertNotNull(frame, "the frame reached the WebSocket history");
            assertEquals("hello", new String(frame.payload(), StandardCharsets.UTF_8));
        }
    }
}
