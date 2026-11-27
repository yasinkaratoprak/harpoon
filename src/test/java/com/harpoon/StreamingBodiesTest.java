package com.harpoon;

import com.harpoon.core.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

class StreamingBodiesTest {
    @TempDir Path dir;
    @Test void spoolRoundTripsRawChunksTrailersAndHistory() throws Exception {
        try (HistoryStore history = new HistoryStore(dir.resolve("history.db"))) {
            history.bodies.configure(65536, 8 * 1024 * 1024);
            byte[] payload = new byte[70000]; Arrays.fill(payload, (byte)'q');
            ByteArrayOutputStream wire = new ByteArrayOutputStream();
            wire.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n".getBytes());
            wire.write((Integer.toHexString(payload.length) + ";example=yes\r\n").getBytes()); wire.write(payload);
            wire.write("\r\n3\r\nabc\r\n0\r\nX-Checksum: yes\r\n\r\n".getBytes());
            BodyStore.Stored stored;
            try (var capture = history.bodies.capture()) {
                byte[] raw = wire.toByteArray(); for (int i=0; i<raw.length; i+=17) capture.append(Arrays.copyOfRange(raw,i,Math.min(raw.length,i+17)));
                stored = capture.finish();
            }
            assertNotNull(stored.reference()); assertEquals(65536, stored.preview().length);
            assertArrayEquals(wire.toByteArray(), history.bodies.load(stored.reference()));
            assertEquals(List.of(70000L,3L,0L), history.bodies.chunkSizes(stored.reference(), 10));
            CompletableFuture<Entry> added = new CompletableFuture<>();
            history.add(new Entry(0,0,false,"test",80,"GET","/",200,new byte[]{1},stored.preview(),1,null,stored.reference()), added::complete);
            Entry saved = added.get(3,TimeUnit.SECONDS);
            assertEquals(stored.reference(), history.getPreview(saved.id()).join().responseBody());
            assertArrayEquals(wire.toByteArray(), history.getFull(saved.id()).join().response());
            assertArrayEquals(wire.toByteArray(), history.loadAll().getFirst().response());
            assertEquals(3, history.schemaVersion());
            history.clearAsync().join(); assertEquals(0, history.bodies.used());
            assertEquals(0, Files.list(dir.resolve("bodies")).count());
        }
    }
    @Test void quotasClearAndTruncatedCapturesAreSafe() throws Exception {
        BodyStore store = new BodyStore(dir); store.configure(65536,70000);
        try (var capture = store.capture()) {
            assertThrows(IOException.class, () -> capture.append(new byte[71000]));
        }
        assertEquals(0,store.used());
        try (var capture = store.capture()) { capture.append(new byte[66000]); store.clear(); assertThrows(IOException.class,capture::finish); }
        assertEquals(0,store.used());
        assertThrows(IllegalArgumentException.class, () -> new BodyStore.Ref("../outside", 10));
    }
    @Test void sseArrivesBeforeCompletionAndCanBeCancelled() throws Exception {
        CountDownLatch release = new CountDownLatch(1), sent = new CountDownLatch(1);
        try (ServerSocket origin = new ServerSocket(0); Engine engine = new Engine(dir.resolve("global"),dir.resolve("project"),e -> {})) {
            Thread server = Thread.ofVirtual().start(() -> {
                try (Socket socket = origin.accept()) {
                    readHead(socket.getInputStream());
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nd\r\ndata: hello\n\n\r\n".getBytes()); socket.getOutputStream().flush(); sent.countDown(); release.await(5,TimeUnit.SECONDS);
                } catch (Exception ignored) { }
            });
            int proxy = freePort(); engine.startProxy("127.0.0.1",proxy);
            try (Socket browser = new Socket("127.0.0.1",proxy)) {
                browser.setSoTimeout(5000);
                browser.getOutputStream().write(("GET http://127.0.0.1:"+origin.getLocalPort()+"/events HTTP/1.1\r\nHost: localhost\r\n\r\n").getBytes());
                readHead(browser.getInputStream()); assertTrue(sent.await(3,TimeUnit.SECONDS));
                long deadline = System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
                while ((engine.liveStreams.snapshot().isEmpty() || !engine.liveStreams.snapshot().getFirst().preview().contains("data: hello")) && System.nanoTime()<deadline) Thread.sleep(10);
                var live = engine.liveStreams.snapshot().getFirst(); assertTrue(live.preview().contains("data: hello")); assertFalse(live.complete());
                live.cancel(); assertTrue(live.complete()); assertEquals("Cancelled",live.status());
            } finally { release.countDown(); server.join(3000); }
        }
    }
    @Test @Tag("large-body") void oneGiBThroughProxyUnder128MiBHeap() throws Exception {
        assertTrue(Runtime.getRuntime().maxMemory()<200L*1024*1024,"Run this test with streamingTest (-Xmx128m)");
        long length = 1024L*1024*1024;
        CompletableFuture<Entry> recorded = new CompletableFuture<>();
        try (ServerSocket origin = new ServerSocket(0); Engine engine = new Engine(dir.resolve("global"),dir.resolve("project"),recorded::complete)) {
            Thread server = Thread.ofVirtual().start(() -> {
                try (Socket socket = origin.accept()) {
                    readHead(socket.getInputStream()); var output=socket.getOutputStream();
                    output.write(("HTTP/1.1 200 OK\r\nContent-Length: "+length+"\r\nConnection: close\r\n\r\n").getBytes());
                    byte[] chunk = new byte[65536]; Arrays.fill(chunk,(byte)90); for (long sent=0;sent<length;sent+=chunk.length) output.write(chunk);
                } catch(IOException ex) { recorded.completeExceptionally(ex); }
            });
            int proxy=freePort();engine.startProxy("127.0.0.1",proxy);
            try(Socket browser=new Socket("127.0.0.1",proxy)) {
                browser.setSoTimeout(30000);browser.getOutputStream().write(("GET http://127.0.0.1:"+origin.getLocalPort()+"/large HTTP/1.1\r\nHost: localhost\r\n\r\n").getBytes());
                String head=readHead(browser.getInputStream());assertTrue(head.contains("200"),head);
                byte[] buffer=new byte[65536];long received=0;int n;while((n=browser.getInputStream().read(buffer))>=0) { received+=n;assertEquals(90,buffer[0]);assertEquals(90,buffer[n-1]); }
                assertEquals(length,received);
            }
            Entry entry=recorded.get(20,TimeUnit.SECONDS);assertNotNull(entry.responseBody());assertTrue(entry.responseSize()>=length);assertEquals(65536,entry.response().length);
            assertEquals(entry.responseSize(),Files.size(engine.projectDir().resolve("bodies").resolve(entry.responseBody().file())));
            server.join(5000);
        }
    }
    static int freePort() throws IOException { try(ServerSocket s=new ServerSocket(0)){return s.getLocalPort();} }
    static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head=new ByteArrayOutputStream();int c;while((c=in.read())>=0) {head.write(c);byte[] bytes=head.toByteArray();int n=bytes.length;if(n>=4&&bytes[n-4]==13&&bytes[n-3]==10&&bytes[n-2]==13&&bytes[n-1]==10)return head.toString(StandardCharsets.ISO_8859_1);if(n>65536)throw new IOException("Header limit");}throw new EOFException();
    }
}
