package com.harpoon;

import com.harpoon.core.*;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.websocketx.TextWebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketServerProtocolHandler;
import io.netty.handler.codec.http.websocketx.extensions.compression.WebSocketServerCompressionHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.zip.Deflater;
import java.util.zip.GZIPOutputStream;
import java.util.zip.Inflater;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Fixtures in src/test/resources/encoding were made with the reference tools: brotli 1.2.1 ({@code -q 11}) and
 * zstd 1.5.7 ({@code -19}); the bombs are 64 MiB of zeros (54 and 2077 bytes compressed).
 */
class CompressionDisplayAndWsDeflateTest {
    private static final int CAP = 8 * 1024 * 1024;

    @TempDir Path dir;

    private static byte[] resource(String name) throws Exception {
        try (var in = CompressionDisplayAndWsDeflateTest.class.getResourceAsStream("/encoding/" + name)) {
            assertNotNull(in, name);
            return in.readAllBytes();
        }
    }

    private static byte[] response(String encoding, byte[] body) {
        byte[] head = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + encoding + "Content-Length: " + body.length + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[head.length + body.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }

    // ---- display decoding ----

    @Test
    void brotliAndZstdBodiesDecodeForDisplayOnly() throws Exception {
        byte[] sample = resource("sample.json");
        for (String[] c : new String[][] {{"br", "sample.json.br"}, {"zstd", "sample.json.zst"}}) {
            byte[] wire = response("Content-Encoding: " + c[0] + "\r\n", resource(c[1]));
            byte[] copy = wire.clone();
            RawHttp.View view = RawHttp.toView(wire, true);
            assertArrayEquals(sample, view.bodyBytes(), c[0]);
            assertEquals("Content-Encoding: " + c[0] + " (decoded for display)", view.decoding());
            assertEquals(StandardCharsets.UTF_8, view.bodyCharset());
            assertTrue(view.text().contains("Ünïcode ✓"));
            assertArrayEquals(copy, wire, "the stored bytes are never changed");
            RawHttp.View raw = RawHttp.toView(wire, false);
            assertNull(raw.decoding());
            assertArrayEquals(resource(c[1]), raw.bodyBytes(), "the editable (replay) view keeps the encoded body");
        }
    }

    @Test
    void codingChainsMultipleHeadersAndExistingGzipDeflateStillWork() throws Exception {
        byte[] sample = resource("sample.json");
        byte[] deflated = deflate(sample, false), gz = gzip(deflated);
        RawHttp.View chain = RawHttp.toView(response("Content-Encoding: deflate, gzip\r\n", gz), true);
        assertArrayEquals(sample, chain.bodyBytes(), "codings are undone last-applied first");
        RawHttp.View twoHeaders = RawHttp.toView(response("Content-Encoding: deflate\r\nContent-Encoding: gzip\r\n", gz), true);
        assertArrayEquals(sample, twoHeaders.bodyBytes());
        assertArrayEquals(sample, RawHttp.toView(response("Content-Encoding: gzip\r\n", gzip(sample)), true).bodyBytes());
        assertArrayEquals(sample, RawHttp.toView(response("Content-Encoding: deflate\r\n", deflated), true).bodyBytes());
        assertArrayEquals(sample, RawHttp.toView(response("Content-Encoding: deflate\r\n", deflate(sample, true)), true).bodyBytes(),
                "raw deflate without the zlib wrapper, as some servers send it");
        assertArrayEquals(sample, RawHttp.toView(response("Content-Encoding: identity\r\n", sample), true).bodyBytes());
        assertNull(RawHttp.toView(response("Content-Encoding: identity\r\n", sample), true).decoding());

        byte[] junk = "not brotli at all".getBytes(StandardCharsets.US_ASCII);
        RawHttp.View invalid = RawHttp.toView(response("Content-Encoding: br\r\n", junk), true);
        assertArrayEquals(junk, invalid.bodyBytes(), "invalid data is shown as received");
        assertTrue(invalid.decoding().contains("not decoded: invalid br data"), invalid.decoding());
        RawHttp.View unknown = RawHttp.toView(response("Content-Encoding: compress\r\n", junk), true);
        assertArrayEquals(junk, unknown.bodyBytes());
        assertTrue(unknown.decoding().contains("unsupported coding compress"), unknown.decoding());
    }

    @Test
    void decompressionBombsStopAtTheEightMebibyteCap() throws Exception {
        byte[] gzBomb;
        try (var buf = new ByteArrayOutputStream(); var gz = new GZIPOutputStream(buf)) {
            byte[] zeros = new byte[1024 * 1024];
            for (int i = 0; i < 64; i++) gz.write(zeros);
            gz.finish();
            gzBomb = buf.toByteArray();
        }
        for (Object[] c : new Object[][] {{"br", resource("bomb-64m.br")}, {"zstd", resource("bomb-64m.zst")}, {"gzip", gzBomb}}) {
            byte[] body = (byte[]) c[1];
            assertTrue(body.length < 70_000, "a tiny fixture: " + body.length);
            long t0 = System.nanoTime();
            RawHttp.View view = RawHttp.toView(response("Content-Encoding: " + c[0] + "\r\n", body), true);
            assertEquals(CAP, view.bodyBytes().length, c[0] + ": never more than 8 MiB");
            assertTrue(view.decoding().endsWith("(decoded for display, stopped at 8 MiB)"), view.decoding());
            assertTrue(System.nanoTime() - t0 < TimeUnit.SECONDS.toNanos(10));
        }
    }

    private static byte[] gzip(byte[] data) throws Exception {
        try (var buf = new ByteArrayOutputStream(); var gz = new GZIPOutputStream(buf)) {
            gz.write(data);
            gz.finish();
            return buf.toByteArray();
        }
    }

    private static byte[] deflate(byte[] data, boolean raw) {
        Deflater d = new Deflater(Deflater.DEFAULT_COMPRESSION, raw);
        d.setInput(data);
        d.finish();
        byte[] buf = new byte[data.length + 1024];
        int n = d.deflate(buf);
        d.end();
        return java.util.Arrays.copyOf(buf, n);
    }

    // ---- WebSocket permessage-deflate ----

    /** RFC 7692 §7.2.1: deflate with a sync flush, then drop the trailing 0x00 0x00 0xff 0xff. */
    private static byte[] wsCompress(String text) {
        Deflater d = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        d.setInput(text.getBytes(StandardCharsets.UTF_8));
        byte[] buf = new byte[1024];
        int n = d.deflate(buf, 0, buf.length, Deflater.SYNC_FLUSH);
        d.end();
        return java.util.Arrays.copyOf(buf, n - 4);
    }

    private static String wsInflate(byte[] payload) throws Exception {
        Inflater inf = new Inflater(true);
        byte[] in = java.util.Arrays.copyOf(payload, payload.length + 4);
        in[payload.length + 2] = (byte) 0xff;
        in[payload.length + 3] = (byte) 0xff;
        inf.setInput(in);
        byte[] out = new byte[4096];
        int n = inf.inflate(out);
        inf.end();
        return new String(out, 0, n, StandardCharsets.UTF_8);
    }

    private static void writeMaskedFrame(OutputStream out, int firstByte, byte[] payload) throws Exception {
        byte[] mask = {0x11, 0x22, 0x33, 0x44};
        ByteArrayOutputStream f = new ByteArrayOutputStream();
        f.write(firstByte);
        f.write(0x80 | payload.length);
        f.write(mask);
        for (int i = 0; i < payload.length; i++) f.write(payload[i] ^ mask[i % 4]);
        out.write(f.toByteArray());
        out.flush();
    }

    private record Frame(int firstByte, byte[] payload) { }

    private static Frame readFrame(InputStream in) throws Exception {
        int b0 = in.read(), b1 = in.read();
        int len = b1 & 0x7f;
        if (len == 126) len = (in.read() << 8) | in.read();
        assertTrue(len < 65536);
        return new Frame(b0, in.readNBytes(len));
    }

    private static String readHead(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        while (!sb.toString().endsWith("\r\n\r\n")) {
            int c = in.read();
            if (c < 0) break;
            sb.append((char) c);
        }
        return sb.toString();
    }

    @Test
    void permessageDeflateRoundTripEditsDecompressedTextAndRecompressesEachLeg() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        List<String> serverGot = Collections.synchronizedList(new ArrayList<>());
        List<String> serverExtensions = Collections.synchronizedList(new ArrayList<>());
        Engine engine = new Engine(dir.resolve("global"), dir.resolve("project"), e -> { });
        List<WsFrame> history = Collections.synchronizedList(new ArrayList<>());
        try {
            Channel server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(65536),
                                    new ChannelInboundHandlerAdapter() {
                                        @Override public void channelRead(ChannelHandlerContext ctx, Object msg) {
                                            if (msg instanceof io.netty.handler.codec.http.HttpRequest r) {
                                                serverExtensions.add(String.valueOf(r.headers().get("Sec-WebSocket-Extensions")));
                                            }
                                            ctx.fireChannelRead(msg);
                                        }
                                    },
                                    new WebSocketServerCompressionHandler(0), new WebSocketServerProtocolHandler("/ws", null, true),
                                    new SimpleChannelInboundHandler<TextWebSocketFrame>() {
                                        @Override protected void channelRead0(ChannelHandlerContext ctx, TextWebSocketFrame f) {
                                            serverGot.add(f.text());
                                            ctx.writeAndFlush(new TextWebSocketFrame("server saw " + f.text()));
                                        }
                                    });
                        }
                    }).bind("127.0.0.1", 0).sync().channel();
            int target = ((java.net.InetSocketAddress) server.localAddress()).getPort();
            int proxy;
            try (ServerSocket s = new ServerSocket(0)) { proxy = s.getLocalPort(); }
            engine.startProxy("127.0.0.1", proxy);
            engine.setWsFrameListener(history::add);
            engine.wsIntercept.setListener(held -> held.forward("C2S".equals(held.direction)
                    ? ("edited:" + new String(held.payload, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8) : held.payload));
            engine.wsIntercept.setEnabled(true);

            String upgrade = "GET http://127.0.0.1:" + target + "/ws HTTP/1.1\r\nHost: 127.0.0.1:" + target
                    + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n";
            try (Socket s = new Socket("127.0.0.1", proxy)) {
                s.setSoTimeout(10_000);
                s.getOutputStream().write(upgrade.getBytes(StandardCharsets.ISO_8859_1));
                String head = readHead(s.getInputStream());
                assertTrue(head.startsWith("HTTP/1.1 101"), head);
                assertTrue(head.toLowerCase().contains("sec-websocket-extensions: permessage-deflate"), "browser leg negotiated: " + head);
                writeMaskedFrame(s.getOutputStream(), 0xC1, wsCompress("hello harpoon")); // FIN | RSV1 | text
                Frame reply = readFrame(s.getInputStream());
                assertEquals(0x40, reply.firstByte() & 0x40, "Harpoon compresses toward the browser");
                assertEquals("server saw edited:hello harpoon", wsInflate(reply.payload()), "byte-correct recompressed frame");
            }
            assertEquals(List.of("edited:hello harpoon"), serverGot, "the target inflated Harpoon's recompressed edit");
            assertTrue(serverExtensions.getFirst().startsWith("permessage-deflate"), "target leg offered: " + serverExtensions);
            assertTrue(history.stream().anyMatch(f -> f.direction().equals("C2S") && new String(f.payload(), StandardCharsets.UTF_8).equals("edited:hello harpoon")));
            assertTrue(history.stream().anyMatch(f -> f.direction().equals("S2C") && new String(f.payload(), StandardCharsets.UTF_8).equals("server saw edited:hello harpoon")),
                    "History holds decompressed text");

            // Setting off: the previous behaviour, no extension on either leg.
            engine.wsIntercept.setEnabled(false);
            engine.setWebSocketDeflate(false);
            try (Socket s = new Socket("127.0.0.1", proxy)) {
                s.setSoTimeout(10_000);
                s.getOutputStream().write(upgrade.getBytes(StandardCharsets.ISO_8859_1));
                String head = readHead(s.getInputStream());
                assertTrue(head.startsWith("HTTP/1.1 101"), head);
                assertFalse(head.toLowerCase().contains("sec-websocket-extensions"), head);
                writeMaskedFrame(s.getOutputStream(), 0x81, "plain".getBytes(StandardCharsets.UTF_8));
                Frame reply = readFrame(s.getInputStream());
                assertEquals(0, reply.firstByte() & 0x40);
                assertEquals("server saw plain", new String(reply.payload(), StandardCharsets.UTF_8));
            }
            assertEquals("null", serverExtensions.get(1), "nothing offered to the target");
            server.close().sync();
        } finally {
            engine.close();
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    @Test
    void aFrameThatCannotBeInflatedPassesUnchangedAndIsFlagged() {
        var ext = WsDeflateAccess.serverExtension("permessage-deflate");
        assertNotNull(ext);
        EmbeddedChannel ch = new EmbeddedChannel();
        ch.pipeline().addLast(new io.netty.handler.codec.http.websocketx.WebSocket13FrameEncoder(false));
        WsDeflateAccess.install(ch.pipeline(), ext.newExtensionEncoder(), ext.newExtensionDecoder());

        TextWebSocketFrame good = new TextWebSocketFrame(true, 0x4, Unpooled.wrappedBuffer(wsCompress("fine")));
        ch.writeInbound(good);
        WebSocketFrame decoded = ch.readInbound();
        assertEquals("fine", ((TextWebSocketFrame) decoded).text());
        assertEquals(0, decoded.rsv() & 0x4);
        decoded.release();

        byte[] garbage = {(byte) 0xff, 0x00, 0x13, 0x37, 0x42};
        ch.writeInbound(new TextWebSocketFrame(true, 0x4, Unpooled.wrappedBuffer(garbage)));
        WebSocketFrame passed = ch.readInbound();
        assertEquals(0x4, passed.rsv() & 0x4, "still marked compressed");
        assertArrayEquals(garbage, io.netty.buffer.ByteBufUtil.getBytes(passed.content()), "exactly as received");
        assertTrue(WsDeflateAccess.undecoded(ch, passed));
        passed.release();
        ch.finishAndReleaseAll();
        assertTrue(WsDeflateAccess.offered("x-webkit-deflate-frame, permessage-deflate; client_max_window_bits"));
        assertFalse(WsDeflateAccess.offered("x-webkit-deflate-frame"));
    }
}
