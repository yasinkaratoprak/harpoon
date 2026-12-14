package com.harpoon;

import com.harpoon.core.*;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;

/** Regression tests for the WebSocket replay workspace fixes (protocol-error notices, saved-session redaction and tolerance, Origin, sequence rate). */
class WsReplayWorkspaceTest {
    @TempDir Path dir;
    static EventLoopGroup group;
    @BeforeAll static void start() { group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory()); }
    @AfterAll static void stop() { group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly(); }

    // ---- D2: why a connection ended is visible in the log ----

    @Test void protocolErrorsFromTheServerAreShownAsANoticeRow() throws Exception {
        byte[] ping = new byte[4 + 126]; ping[0] = (byte) 0x89; ping[1] = 0x7E; ping[2] = 0; ping[3] = 126;
        Map<String, byte[]> cases = new LinkedHashMap<>();
        cases.put("RSV != 0 and no extension negotiated", new byte[]{(byte) 0xC1, 0});
        cases.put("data frame using reserved opcode 3", new byte[]{(byte) 0x83, 0});
        cases.put("control frame using reserved opcode 11", new byte[]{(byte) 0x8B, 0});
        cases.put("Max frame length of 524288 has been exceeded", new byte[]{(byte) 0x82, 0x7F, 0, 0, 0, 0, 0, 0x09, 0, 0});
        cases.put("Invalid close frame getStatus code: 1005", new byte[]{(byte) 0x88, 2, 0x03, (byte) 0xED});
        cases.put("received close control frame with payload len 1", new byte[]{(byte) 0x88, 1, 0});
        cases.put("control frame with payload length > 125 octets", ping);
        for (var c : cases.entrySet()) {
            try (Raw raw = new Raw((in, out) -> { out.write(c.getValue()); out.flush(); drain(in); })) {
                BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
                try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), frames::add)) {
                    client.connect(session(raw.port(), true)).get(5, TimeUnit.SECONDS);
                    WsFrame notice = notice(frames);
                    String text = new String(notice.payload(), StandardCharsets.UTF_8);
                    assertEquals("INFO", notice.direction());
                    assertTrue(text.startsWith("Protocol error from server: ") && text.contains(c.getKey()) && text.contains("; connection closed (10"), text);
                    awaitDisconnected(client);
                    assertNull(noticeWithin(frames, 400), "a protocol error is explained once, not again as a drop");
                }
            }
        }
    }

    @Test void abnormalDropIsDistinguishedFromCleanAndUserCloses() throws Exception {
        try (Raw raw = new Raw((in, out) -> { })) { // 101, then TCP close without a close frame
            BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
            try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), frames::add)) {
                client.connect(session(raw.port(), true)).get(5, TimeUnit.SECONDS);
                assertEquals("Connection dropped without a close frame (1006)", new String(notice(frames).payload(), StandardCharsets.UTF_8));
            }
        }
        try (Raw raw = new Raw((in, out) -> { out.write(new byte[]{(byte) 0x88, 2, 0x03, (byte) 0xE8}); out.flush(); drain(in); })) {
            BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
            try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), frames::add)) {
                client.connect(session(raw.port(), true)).get(5, TimeUnit.SECONDS);
                awaitDisconnected(client);
                assertNull(noticeWithin(frames, 500), "a clean close needs no notice");
            }
        }
        try (Raw raw = new Raw((in, out) -> drain(in))) {
            BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
            try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), frames::add)) {
                client.connect(session(raw.port(), true)).get(5, TimeUnit.SECONDS);
                client.disconnect();
                assertNull(noticeWithin(frames, 500), "Disconnect is the user's own action");
            }
        }
    }

    @Test void noticeTextIsNeutralisedAndBounded() throws Exception {
        var clean = Class.forName("com.harpoon.core.WebSocketClient").getDeclaredMethod("clean", String.class); clean.setAccessible(true);
        String out = (String) clean.invoke(null, "a\r\nb\u0000c‮d e" + "x".repeat(1000));
        assertTrue(out.startsWith("a??b?c?d?e"), out);
        assertTrue(out.chars().noneMatch(ch -> ch < 0x20 || ch == 0x202E || ch == 0x2028), out);
        assertEquals(301, out.length()); assertTrue(out.endsWith("…"));
        assertTrue(WebSocketClient.isNotice(new WsFrame(1, 0, 0, "INFO", WebSocketClient.NOTICE, new byte[0])));
        assertFalse(WebSocketClient.isNotice(new WsFrame(1, 0, 0, "S2C", "TEXT", new byte[0])));
        assertThrows(IllegalArgumentException.class, () -> new WsSession.Message(WebSocketClient.NOTICE, new byte[0], 0), "a notice can never become a sendable frame");
    }

    // ---- D3: Origin goes out exactly as written ----

    @Test void originIsSentExactlyAsWrittenOrNotAtAll() throws Exception {
        for (boolean withOrigin : new boolean[]{true, false}) {
            try (Raw raw = new Raw((in, out) -> drain(in))) {
                try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), f -> { })) {
                    client.connect(session(raw.port(), withOrigin)).get(5, TimeUnit.SECONDS);
                    List<String> origins = raw.head.get().lines().filter(l -> l.regionMatches(true, 0, "origin:", 0, 7)).toList();
                    assertEquals(withOrigin ? List.of("Origin: https://example.test") : List.of(), origins, raw.head.get());
                }
            }
        }
    }

    // ---- D6: a sequence step that is merely too early waits for the limiter ----

    @Test void sequenceWaitsForTheLimiterInsteadOfFailingAfterAManualSend() throws Exception {
        AtomicInteger echoed = new AtomicInteger();
        try (Raw raw = new Raw((in, out) -> { while (readFrameAndEcho(in, out)) { } })) {
            try (WebSocketClient client = new WebSocketClient(group, new Upstream(group), f -> { if (f.direction().equals("S2C") && new String(f.payload(), StandardCharsets.UTF_8).equals("seq")) echoed.incrementAndGet(); })) {
                client.connect(session(raw.port(), true)).get(5, TimeUnit.SECONDS);
                client.send(new WsSession.Message("TEXT", "m".getBytes(), 0)).get(5, TimeUnit.SECONDS);
                var manual = assertThrows(ExecutionException.class, () -> client.send(new WsSession.Message("TEXT", "m".getBytes(), 0)).get(5, TimeUnit.SECONDS));
                assertTrue(manual.getCause().getMessage().contains("Maximum send rate"), "manual sends still fail immediately");
                List<WsSession.Message> steps = new ArrayList<>(); for (int i = 0; i < 10; i++) steps.add(new WsSession.Message("TEXT", "seq".getBytes(), 50));
                var sequence = client.sequence(steps);
                while (!sequence.isDone()) { client.send(new WsSession.Message("TEXT", "m".getBytes(), 0)); Thread.sleep(7); }
                sequence.get(1, TimeUnit.SECONDS);
                long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5); while (echoed.get() < 10 && System.nanoTime() < end) Thread.sleep(20);
                assertEquals(10, echoed.get());
                var later = client.sequence(List.of(new WsSession.Message("TEXT", "seq".getBytes(), 60000))); client.cancelSequence(); assertTrue(later.isCancelled());
            }
        }
    }

    // ---- D1: saved-session redaction ----

    @Test void ordinarySaveMasksAuthCsrfSessionHeadersAndJsonSecrets() throws Exception {
        byte[] binary = {0, (byte) 255, 't', 'o', 'k'};
        WsSession template = new WsSession("s", "localhost", 80, false, ("GET /session/x?next=http://y HTTP/1.1\r\nHost: localhost\r\nX-Auth: abc\r\nX-CSRF: zzz\r\nSession-Id: qq\r\n"
                + "X-Sid: sidv\r\nProxy-Authorization: Basic pxy\r\nCookie: a=ckv\r\nAuthorization: Bearer authv\r\nX-Api-Key: apikv\r\nOrigin: https://ok.test\r\nSec-Fetch-Site: same\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1),
                List.of(new WsSession.Message("TEXT", "{\"token\":\"tok123\",\"user\":\"bob\"}".getBytes(), 10), new WsSession.Message("BINARY", binary, 10)));
        WsSessionStore store = new WsSessionStore(dir); assertNull(store.save(template, false));
        WsSession loaded = store.load().getFirst();
        String head = new String(loaded.handshake(), StandardCharsets.ISO_8859_1), text = new String(loaded.messages().getFirst().payload(), StandardCharsets.UTF_8);
        for (String secret : List.of("abc", "zzz", "qq", "sidv", "pxy", "ckv", "authv", "apikv", "tok123")) { assertFalse(head.contains(secret), head); assertFalse(text.contains(secret), text); }
        assertTrue(head.startsWith("GET /session/x?next=http://y HTTP/1.1\r\n"), "the request line stays intact: " + head);
        for (String line : List.of("X-Auth: [REDACTED]", "X-CSRF: [REDACTED]", "Session-Id: [REDACTED]", "X-Sid: [REDACTED]", "Proxy-Authorization: [REDACTED]", "Cookie: [REDACTED]", "Authorization: [REDACTED]", "Origin: https://ok.test", "Sec-Fetch-Site: same"))
            assertTrue(head.contains("\r\n" + line + "\r\n"), line + " in " + head);
        assertEquals("{\"token\":\"[REDACTED]\",\"user\":\"bob\"}", new String(loaded.messages().getFirst().payload(), StandardCharsets.UTF_8));
        assertArrayEquals(binary, loaded.messages().get(1).payload(), "binary frames are stored as-is");
        store.save(template, true); assertArrayEquals(template.handshake(), store.load().getFirst().handshake(), "opt-in keeps everything");
    }

    @Test void jsonSecretMaskingIsLinearWellFormedAndLeavesOtherMembersAlone() throws Exception {
        var mask = Class.forName("com.harpoon.core.WsSessionStore").getDeclaredMethod("maskJsonSecrets", String.class); mask.setAccessible(true);
        Map<String, String> cases = new LinkedHashMap<>();
        cases.put("{\"token\":\"tok123\",\"user\":\"bob\"}", "{\"token\":\"[REDACTED]\",\"user\":\"bob\"}");
        cases.put("{\"note\":\"say \\\"token\\\": \\\"x\\\"\", \"password\" : \"p\\\"w\\\\\"}", "{\"note\":\"say \\\"token\\\": \\\"x\\\"\", \"password\" : \"[REDACTED]\"}");
        cases.put("{\"a\":{\"refresh_token\":\"r1\",\"n\":[{\"id_token\":\"i1\"},\"token\",\"x\"]},\"author\":\"ann\",\"sid\":\"s1\",\"connect.sid\":\"c1\",\"inside\":\"keep\",\"X-CSRF-Token\":\"c2\",\"apiKey\":\"k\",\"jwt\":\"j\",\"sessionId\":\"q\"}",
                "{\"a\":{\"refresh_token\":\"[REDACTED]\",\"n\":[{\"id_token\":\"[REDACTED]\"},\"token\",\"x\"]},\"author\":\"ann\",\"sid\":\"[REDACTED]\",\"connect.sid\":\"[REDACTED]\",\"inside\":\"keep\",\"X-CSRF-Token\":\"[REDACTED]\",\"apiKey\":\"[REDACTED]\",\"jwt\":\"[REDACTED]\",\"sessionId\":\"[REDACTED]\"}");
        cases.put("{\"token\":12345,\"secret\":{\"k\":\"v\"},\"password\":null,\"api_key\":\"k1\",\"user\":\"bob\"}", "{\"token\":12345,\"secret\":{\"k\":\"v\"},\"password\":null,\"api_key\":\"[REDACTED]\",\"user\":\"bob\"}");
        cases.put("42[\"auth\",{\"token\":\"t\"}]", "42[\"auth\",{\"token\":\"[REDACTED]\"}]");
        cases.put("{\"token\":\"unterminated", "{\"token\":\"unterminated");
        cases.put("plain text, no JSON", "plain text, no JSON");
        for (var c : cases.entrySet()) assertEquals(c.getValue(), mask.invoke(null, c.getKey()), c.getKey());
        for (var c : cases.entrySet()) if (c.getKey().startsWith("{\"") && !c.getKey().contains("unterminated")) Json.parse(c.getValue()); // still well-formed
        String big = "a\\\"".repeat(170_000); // ~512 KiB string literal with escaped quotes
        assertEquals("{\"token\":\"[REDACTED]\",\"user\":\"bob\"}", mask.invoke(null, "{\"token\":\"" + big + "\",\"user\":\"bob\"}"));
        String keep = "{\"user\":\"" + big + "\",\"password\":\"p\"}";
        assertEquals("{\"user\":\"" + big + "\",\"password\":\"[REDACTED]\"}", mask.invoke(null, keep));
        // the same 512 KiB payload through an ordinary save
        WsSessionStore store = new WsSessionStore(dir);
        store.save(new WsSession("big", "localhost", 80, false, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(), List.of(new WsSession.Message("TEXT", keep.getBytes(StandardCharsets.UTF_8), 0))), false);
        String saved = new String(store.load().getFirst().messages().getFirst().payload(), StandardCharsets.UTF_8);
        assertTrue(saved.endsWith("\",\"password\":\"[REDACTED]\"}") && saved.length() > 500_000);
    }

    // ---- D4: a bad file no longer blocks load and save ----

    @Test void oneBadSessionIsSkippedAndCountedAndTheRewriteKeepsTheOriginal() throws Exception {
        String good = Json.write(new WsSession("good", "localhost", 80, false, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(), List.of(new WsSession.Message("TEXT", "hi".getBytes(), 100))));
        String badOpcode = good.replace("\"good\"", "\"opcode\"").replace("\"TEXT\"", "\"FOO\"");
        String unknownField = "{\"autoConnect\":true," + good.substring(1).replace("\"good\"", "\"unknown\"");
        String original = "{\"version\":1,\"sessions\":[" + good + "," + badOpcode + "," + unknownField + ",null]}";
        Path file = dir.resolve(WsSessionStore.FILE_NAME); Files.writeString(file, original);
        WsSessionStore store = new WsSessionStore(dir);
        var read = store.read();
        assertEquals(List.of("good"), read.sessions().stream().map(WsSession::name).toList()); assertEquals(3, read.skipped()); assertFalse(read.unreadable());
        assertTrue(read.note().startsWith("3 saved session(s) could not be read"), read.note());
        assertEquals(1, store.load().size());
        String note = store.save(new WsSession("new", "localhost", 80, false, new byte[0], List.of()), false);
        assertTrue(note.contains("3 unreadable session(s) were left out") && note.contains(WsSessionStore.BAD_FILE_NAME), note);
        assertEquals(original, Files.readString(dir.resolve(WsSessionStore.BAD_FILE_NAME)));
        assertEquals(List.of("good", "new"), store.load().stream().map(WsSession::name).toList());
        assertNull(store.read().note());
    }

    @Test void unreadableDocumentIsPreservedUnderTheFirstFreeBadNameAndSaveStillWorks() throws Exception {
        Path file = dir.resolve(WsSessionStore.FILE_NAME);
        WsSessionStore store = new WsSessionStore(dir);
        WsSession value = new WsSession("fresh", "localhost", 80, false, new byte[0], List.of());
        String doc = "{\"version\":1,\"sessions\":[]}";
        String hundredOne = "{\"version\":1,\"sessions\":[" + String.join(",", Collections.nCopies(101, Json.write(value))) + "]}";
        for (String broken : List.of("{not json", "{\"version\":2,\"sessions\":[]}", "{\"version\":1,\"sessions\":[],\"extra\":1}", "{\"version\":1,\"sessions\":{}}", hundredOne, doc + doc)) {
            Files.writeString(file, broken);
            assertTrue(store.read().unreadable(), broken); assertThrows(IllegalArgumentException.class, store::load);
        }
        byte[] huge = new byte[Json.MAX_BYTES + 1]; Arrays.fill(huge, (byte) ' '); Files.write(file, huge);
        assertTrue(store.read().unreadable(), "over 8 MiB");
        Files.writeString(file, "first broken");
        assertTrue(store.read().note().contains(WsSessionStore.BAD_FILE_NAME));
        String note = store.save(value, false);
        assertEquals("The unreadable ws-sessions.json was kept as ws-sessions.json.bad and a new ws-sessions.json was started.", note);
        assertEquals(List.of("fresh"), store.load().stream().map(WsSession::name).toList());
        Files.writeString(file, "second broken");
        note = store.save(value, false);
        assertTrue(note.contains("kept as ws-sessions.json.bad.1"), note);
        assertEquals("first broken", Files.readString(dir.resolve("ws-sessions.json.bad")), "an existing copy is never overwritten");
        assertEquals("second broken", Files.readString(dir.resolve("ws-sessions.json.bad.1")));
        Files.writeString(file, "third broken");
        assertTrue(store.remove("fresh").contains("ws-sessions.json.bad.2"));
        assertTrue(store.load().isEmpty());
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix"))
            for (String name : List.of("ws-sessions.json.bad", "ws-sessions.json.bad.1", "ws-sessions.json.bad.2", WsSessionStore.FILE_NAME))
                assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), Files.getPosixFilePermissions(dir.resolve(name)), name);
    }

    // ---- helpers ----

    private static WsSession session(int port, boolean origin) {
        return new WsSession("raw", "localhost", port, false, ("GET /raw HTTP/1.1\r\nHost: localhost\r\n" + (origin ? "Origin: https://example.test\r\n" : "") + "\r\n").getBytes(StandardCharsets.ISO_8859_1), List.of());
    }
    private static WsFrame notice(BlockingQueue<WsFrame> frames) throws Exception { WsFrame f = noticeWithin(frames, 5000); if (f == null) throw new AssertionError("no notice row"); return f; }
    private static WsFrame noticeWithin(BlockingQueue<WsFrame> frames, long millis) throws Exception {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        for (long left; (left = end - System.nanoTime()) > 0; ) { var f = frames.poll(left, TimeUnit.NANOSECONDS); if (f != null && WebSocketClient.isNotice(f)) return f; }
        return null;
    }
    private static void awaitDisconnected(WebSocketClient client) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5); while (client.connected() && System.nanoTime() < end) Thread.sleep(10); assertFalse(client.connected());
    }
    private static void drain(InputStream in) throws IOException { while (in.read() >= 0) { } }
    /** Reads one masked client frame; echoes TEXT/BINARY unmasked; false at close or EOF. */
    private static boolean readFrameAndEcho(InputStream in, OutputStream out) throws IOException {
        int b0 = in.read(), b1 = in.read(); if (b0 < 0 || b1 < 0) return false;
        long len = b1 & 127; if (len == 126) len = (in.read() << 8) | in.read(); else if (len == 127) { len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | in.read(); }
        byte[] key = in.readNBytes(4), payload = in.readNBytes((int) len); for (int i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
        int opcode = b0 & 15; if (opcode == 8) return false;
        if (opcode == 1 || opcode == 2) { out.write(0x80 | opcode); out.write(payload.length); out.write(payload); out.flush(); }
        return true;
    }
    interface Script { void run(InputStream in, OutputStream out) throws IOException; }
    /** A blocking one-connection-at-a-time server: answers the upgrade with 101, then runs a raw-bytes script. */
    private static final class Raw implements AutoCloseable {
        final ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")); final AtomicReference<String> head = new AtomicReference<>(); final Thread thread;
        Raw(Script script) throws IOException {
            thread = Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) try (Socket s = server.accept()) {
                    InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream();
                    var request = new ByteArrayOutputStream(); while (!request.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) { int b = in.read(); if (b < 0) break; request.write(b); }
                    head.set(request.toString(StandardCharsets.ISO_8859_1));
                    String key = head.get().lines().filter(l -> l.regionMatches(true, 0, "sec-websocket-key:", 0, 18)).findFirst().orElse(":").split(":", 2)[1].strip();
                    String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.ISO_8859_1)));
                    out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1)); out.flush();
                    script.run(in, out);
                } catch (Exception ignored) { }
            });
        }
        int port() { return server.getLocalPort(); }
        @Override public void close() throws IOException { server.close(); }
    }
}
