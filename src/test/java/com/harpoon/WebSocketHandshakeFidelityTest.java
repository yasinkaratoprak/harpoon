package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Upstream;
import com.harpoon.core.WebSocketClient;
import com.harpoon.core.WsFrame;
import com.harpoon.core.WsSession;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a WebSocket target sees of the upgrade request, and which of its answers are accepted. */
class WebSocketHandshakeFidelityTest {

    @TempDir Path dir;

    private interface Peer {
        void talk(Socket socket) throws Exception;
    }

    private static String readHead(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        while (!sb.toString().endsWith("\r\n\r\n")) {
            int c = in.read();
            if (c < 0) {
                break;
            }
            sb.append((char) c);
        }
        return sb.toString();
    }

    /** A target that answers one upgrade with 101 and {@code extra} header lines; completes with the request head. */
    private static CompletableFuture<String> target(ServerSocket server, String extra, Peer then) {
        CompletableFuture<String> seen = new CompletableFuture<>();
        Thread t = new Thread(() -> {
            try (Socket s = server.accept()) {
                s.setSoTimeout(10_000);
                String head = readHead(s.getInputStream());
                String key = head.lines().filter(l -> l.toLowerCase(Locale.ROOT).startsWith("sec-websocket-key:"))
                        .findFirst().orElseThrow().split(":", 2)[1].strip();
                String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                        .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
                s.getOutputStream().write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: " + accept + "\r\n" + extra + "\r\n").getBytes(StandardCharsets.US_ASCII));
                then.talk(s);
                seen.complete(head);
            } catch (Exception | AssertionError e) {
                seen.completeExceptionally(e);
            }
        }, "ws-fidelity-target");
        t.setDaemon(true);
        t.start();
        return seen;
    }

    /** The proxy's answer to the upgrade (empty when it only closed the connection) and the head the target got. */
    private String[] throughProxy(String clientHeaders, String targetHeaders) throws Exception {
        Engine engine = new Engine(dir.resolve("global"), dir.resolve("project"), e -> { });
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            int proxy;
            try (ServerSocket s = new ServerSocket(0)) {
                proxy = s.getLocalPort();
            }
            engine.startProxy("127.0.0.1", proxy);
            CompletableFuture<Void> done = new CompletableFuture<>();
            CompletableFuture<String> seen = target(server, targetHeaders, s -> done.get(10, TimeUnit.SECONDS));
            String host = "127.0.0.1:" + server.getLocalPort();
            String answer;
            try (Socket s = new Socket("127.0.0.1", proxy)) {
                s.setSoTimeout(10_000);
                s.getOutputStream().write(("GET http://" + host + "/ws HTTP/1.1\r\nHost: " + host
                        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        + "Sec-WebSocket-Version: 13\r\n" + clientHeaders + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                answer = readHead(s.getInputStream());
            } finally {
                done.complete(null);
            }
            return new String[] {answer.toLowerCase(Locale.ROOT), seen.get(10, TimeUnit.SECONDS).toLowerCase(Locale.ROOT)};
        } finally {
            engine.close();
        }
    }

    @Test
    void anUpgradeWithoutOriginReachesTheTargetWithoutOne() throws Exception {
        String[] r = throughProxy("", "");
        assertTrue(r[0].startsWith("http/1.1 101"), r[0]);
        assertFalse(r[1].contains("origin:"), r[1]);
    }

    @Test
    void anOriginThatWasSentReachesTheTargetUnchanged() throws Exception {
        assertTrue(throughProxy("Origin: https://evil.example\r\n", "")[1].contains("\r\norigin: https://evil.example\r\n"));
    }

    @Test
    void aTargetMayAnswerWithClientNoContextTakeover() throws Exception {
        String[] r = throughProxy("Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n",
                "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n");
        assertTrue(r[0].startsWith("http/1.1 101"), "the tunnel is set up: " + r[0]);
    }

    @Test
    void repeatedProtocolAndExtensionHeadersAreAllUsed() throws Exception {
        String[] r = throughProxy("Sec-WebSocket-Protocol: v1\r\nSec-WebSocket-Protocol: v2\r\n"
                        + "Sec-WebSocket-Extensions: x-other\r\nSec-WebSocket-Extensions: permessage-deflate\r\n",
                "Sec-WebSocket-Protocol: v2\r\nSec-WebSocket-Extensions: permessage-deflate\r\n");
        assertTrue(r[1].replace(" ", "").contains("sec-websocket-protocol:v1,v2\r\n"), r[1]);
        assertTrue(r[0].startsWith("http/1.1 101"), r[0]);
        assertTrue(r[0].contains("sec-websocket-protocol: v2\r\n"), r[0]);
        assertTrue(r[0].contains("sec-websocket-extensions: permessage-deflate"), r[0]);
    }

    @Test
    void theReplayClientSendsOneCloseFrameOnly() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        List<WsFrame> log = new CopyOnWriteArrayList<>();
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            CompletableFuture<Integer> afterClose = new CompletableFuture<>();
            CompletableFuture<String> seen = target(server, "", s -> {
                InputStream in = s.getInputStream();
                assertEquals(0x88, in.read(), "a close frame");
                in.readNBytes((in.read() & 0x7f) + 4);
                s.getOutputStream().write(new byte[] {(byte) 0x88, 2, 3, (byte) 0xe8});
                afterClose.complete(in.readAllBytes().length);
            });
            String host = "127.0.0.1:" + server.getLocalPort();
            byte[] handshake = ("GET /ws HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), log::add)) {
                client.connect(new WsSession("s", "127.0.0.1", server.getLocalPort(), false, handshake, List.of()))
                        .get(10, TimeUnit.SECONDS);
                client.send(new WsSession.Message("CLOSE", new byte[] {3, (byte) 0xe8}, 0)).get(10, TimeUnit.SECONDS);
                seen.get(20, TimeUnit.SECONDS);
            }
            assertEquals(0, afterClose.get(1, TimeUnit.SECONDS), "nothing follows the client's close frame");
            assertEquals(List.of("C2S CLOSE", "S2C CLOSE"),
                    log.stream().map(f -> f.direction() + " " + f.opcode()).toList());
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    /**
     * The browser closes, the target still sends {@code frames} of 64 KiB and its own close frame, all while the
     * browser reads nothing; {@code browser} continues once Harpoon has relayed the target's close frame.
     */
    private void closeWithTrailingFrames(int frames, Peer browser) throws Exception {
        Engine engine = new Engine(dir.resolve("global"), dir.resolve("project"), e -> { });
        CompletableFuture<Void> targetClosed = new CompletableFuture<>();
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            int proxy;
            try (ServerSocket s = new ServerSocket(0)) {
                proxy = s.getLocalPort();
            }
            engine.setWsFrameListener(f -> {
                if (f.direction().equals("S2C") && f.opcode().equals("CLOSE")) {
                    targetClosed.complete(null);
                }
            });
            engine.startProxy("127.0.0.1", proxy);
            CompletableFuture<Void> done = new CompletableFuture<>();
            CompletableFuture<String> seen = target(server, "", s -> {
                assertEquals(0x88, s.getInputStream().read(), "the browser's close frame");
                for (int i = 0; i < frames; i++) {
                    s.getOutputStream().write(new byte[] {(byte) 0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0});
                    s.getOutputStream().write(new byte[65536]);
                }
                s.getOutputStream().write(new byte[] {(byte) 0x88, 2, 3, (byte) 0xe8});
                done.get(30, TimeUnit.SECONDS);
            });
            String host = "127.0.0.1:" + server.getLocalPort();
            try (Socket s = new Socket()) {
                s.setReceiveBufferSize(8192);
                s.connect(new java.net.InetSocketAddress("127.0.0.1", proxy), 10_000);
                s.setSoTimeout(10_000);
                s.getOutputStream().write(("GET http://" + host + "/ws HTTP/1.1\r\nHost: " + host
                        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        + "Sec-WebSocket-Version: 13\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                String head = readHead(s.getInputStream());
                assertTrue(head.startsWith("HTTP/1.1 101"), head);
                s.getOutputStream().write(new byte[] {(byte) 0x88, (byte) 0x82, 0, 0, 0, 0, 3, (byte) 0xe8});
                targetClosed.get(10, TimeUnit.SECONDS);
                browser.talk(s);
            } finally {
                done.complete(null);
            }
            seen.get(10, TimeUnit.SECONDS);
        } finally {
            engine.close();
        }
    }

    @Test
    void framesSentBeforeTheTargetsCloseFrameAllReachABusyBrowser() throws Exception {
        int frames = 14;
        closeWithTrailingFrames(frames, s -> {
            byte[] all = s.getInputStream().readAllBytes();
            assertEquals(frames * (10 + 65536) + 4, all.length, "every frame and the close frame");
            assertEquals((byte) 0x88, all[all.length - 4]);
        });
    }

    @Test
    void aBrowserThatStopsReadingDoesNotKeepTheConnectionOpen() throws Exception {
        closeWithTrailingFrames(14, s -> {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            boolean closed = false;
            while (!closed && System.nanoTime() < deadline) {
                try {
                    s.getOutputStream().write(0);
                    TimeUnit.MILLISECONDS.sleep(50);
                } catch (IOException e) {
                    closed = true;
                }
            }
            assertTrue(closed, "Harpoon gave up on the browser");
        });
    }
}
