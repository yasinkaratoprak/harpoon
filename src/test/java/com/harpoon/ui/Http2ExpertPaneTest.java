package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Http2ExpertSender;
import com.harpoon.core.Http2ExpertSender.Header;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.ToggleButton;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Requester's HTTP/2 expert view: byte-exact body, edits kept across view switches, Cancel, truncation note. */
@Tag("ui")
class Http2ExpertPaneTest {

    @TempDir
    static Path tmp;

    private static MultiThreadIoEventLoopGroup group;

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    }

    @AfterAll
    static void shutdown() throws Exception {
        group.shutdownGracefully(0, 1, TimeUnit.SECONDS).sync();
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(20, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(target);
    }

    private static byte[] binaryBody() {
        byte[] b = new byte[256];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) i; // every byte value, including NUL, CR, 0x7F and invalid UTF-8
        }
        return b;
    }

    private static byte[] wire(String head, byte[] body) {
        byte[] h = head.getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[h.length + body.length];
        System.arraycopy(h, 0, out, 0, h.length);
        System.arraycopy(body, 0, out, h.length, body.length);
        return out;
    }

    @Test
    void payloadIsTheOriginalBytesUntilEditedThenTheLoadedCharset() {
        byte[] original = {0, (byte) 0xff, '\r', 0x7f, (byte) 0xc3};
        String shown = new String(original, StandardCharsets.ISO_8859_1);
        assertArrayEquals(original, Http2ExpertPane.payload(shown, shown, original, StandardCharsets.ISO_8859_1));
        // The text control dropped characters but the user did not edit: callers compare against what was loaded.
        assertArrayEquals(new byte[] {'a', (byte) 0xe9},
                Http2ExpertPane.payload("aé", shown, original, StandardCharsets.ISO_8859_1));
        assertArrayEquals("aé".getBytes(StandardCharsets.UTF_8),
                Http2ExpertPane.payload("aé", "x", new byte[] {'x'}, StandardCharsets.UTF_8));
        assertArrayEquals(new byte[] {1, 2}, Http2ExpertPane.bodyOf(new byte[] {'G', '\r', '\n', '\r', '\n', 1, 2}));
        assertEquals(0, Http2ExpertPane.bodyOf("GET / HTTP/1.1\r\n".getBytes(StandardCharsets.ISO_8859_1)).length);
    }

    @Test
    void aBinaryRequesterBodyIsSentByteExactAndEditsAreKeptUntilTheRequestChanges() throws Exception {
        byte[] body = binaryBody();
        byte[] req = wire("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 256\r\n\r\n", body);
        Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        try {
            Entry entry = new Entry(7, System.currentTimeMillis(), true, "example.com", 443, "POST", "/upload", 200, req,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1), 1);
            RequesterTab tab = fx(() -> new RequesterTab(engine, "h2", entry, s -> { }));
            ToggleButton toggle = field(tab, "h2Toggle");
            fx(() -> {
                toggle.fire();
                return null;
            });
            Http2ExpertPane pane = field(tab, "h2Pane");
            assertArrayEquals(body, fx(pane::payload), "the unedited body goes out exactly as in the Requester request");

            // Edit the header block and leave / reopen the view: the edits stay.
            fx(() -> {
                pane.rows().get(3).value.set("/edited-in-h2");
                pane.rows().add(new Http2ExpertPane.Row("x-added", "1"));
                toggle.fire();
                toggle.fire();
                return null;
            });
            assertTrue(fx(toggle::isSelected));
            List<Header> kept = fx(pane::headerList);
            assertTrue(kept.contains(new Header(":path", "/edited-in-h2")) && kept.contains(new Header("x-added", "1")),
                    kept.toString());
            assertArrayEquals(body, fx(pane::payload));

            // An edited body is encoded with the charset it was shown in (ISO-8859-1 for this non-UTF-8 body).
            fx(() -> {
                pane.bodyPane().area().setText("café");
                return null;
            });
            assertArrayEquals(new byte[] {'c', 'a', 'f', (byte) 0xe9}, fx(pane::payload));
            fx(() -> {
                toggle.fire();
                toggle.fire();
                return null;
            });
            assertArrayEquals(new byte[] {'c', 'a', 'f', (byte) 0xe9}, fx(pane::payload), "the body edit is kept too");

            // "Reload from request" deliberately resyncs.
            Button reload = field(pane, "reload");
            fx(() -> {
                reload.fire();
                return null;
            });
            List<Header> reloaded = fx(pane::headerList);
            assertTrue(reloaded.contains(new Header(":path", "/upload")), reloaded.toString());
            assertFalse(reloaded.stream().anyMatch(h -> h.name().equals("x-added")), reloaded.toString());
            assertArrayEquals(body, fx(pane::payload));

            // A changed TLS flag is a changed request: the view is refilled when it is opened again.
            javafx.scene.control.CheckBox tls = field(tab, "tls");
            fx(() -> {
                pane.rows().add(new Http2ExpertPane.Row("x-added", "2"));
                toggle.fire();
                tls.setSelected(!tls.isSelected());
                toggle.fire();
                return null;
            });
            List<Header> afterTls = fx(pane::headerList);
            assertFalse(afterTls.stream().anyMatch(h -> h.name().equals("x-added")), afterTls.toString());
            assertTrue(afterTls.contains(new Header(":scheme", "http")), afterTls.toString());
        } finally {
            engine.close();
        }
    }

    @Test
    void cancelClosesTheConnectionReenablesSendAndIgnoresTheLateResult() throws Exception {
        try (ServerSocket silent = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Socket> accepted = new CompletableFuture<>();
            Thread t = new Thread(() -> {
                try {
                    accepted.complete(silent.accept());
                } catch (Exception e) {
                    accepted.completeExceptionally(e);
                }
            }, "silent-h2-server");
            t.setDaemon(true);
            t.start();
            Http2ExpertSender sender = new Http2ExpertSender(group, null);
            Http2ExpertPane pane = fx(() -> {
                Http2ExpertPane p = new Http2ExpertPane(sender,
                        () -> new Http2ExpertPane.Target("127.0.0.1", silent.getLocalPort(), false));
                p.load("GET /hang HTTP/1.1\r\nHost: a\r\n\r\n", null, StandardCharsets.UTF_8, false);
                return p;
            });
            Button send = field(pane, "send");
            Button cancel = field(pane, "cancel");
            javafx.scene.control.CheckBox prior = field(pane, "priorKnowledge");
            assertTrue(fx(cancel::isDisabled), "Cancel is off while idle");
            long seq = fx(() -> {
                prior.setSelected(true);
                send.fire();
                return pane.sendSeq();
            });
            assertTrue(fx(() -> send.isDisabled() && !cancel.isDisabled()), "in flight: Send off, Cancel on");
            Socket server = accepted.get(10, TimeUnit.SECONDS);
            server.setSoTimeout(10_000);
            long t0 = System.nanoTime();
            fx(() -> {
                cancel.fire();
                return null;
            });
            assertEquals("Cancelled", fx(pane::statusText));
            assertTrue(fx(() -> !send.isDisabled() && cancel.isDisabled()));
            // The server reads the client preface and frames, then EOF: the connection was closed by the cancel.
            var in = server.getInputStream();
            while (in.read() >= 0) {
                // drain
            }
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < 5000, "closed promptly");
            server.close();

            // The cancelled send's own completion and any late result are ignored: no exception text, no overwrite.
            fx(() -> null);
            fx(() -> {
                pane.completed(seq, new Http2ExpertSender.Result(200, List.of(), new byte[0], List.of(), List.of(), Map.of(),
                        Map.of(), null, null, null, null, 1), null);
                return null;
            });
            assertEquals("Cancelled", fx(pane::statusText));
            assertEquals("", fx(pane::responseText));
        }
    }

    @Test
    void truncationAndTheUpstreamProxyAreShown() throws Exception {
        Http2ExpertSender sender = new Http2ExpertSender(group, null);
        Http2ExpertPane pane = fx(() -> new Http2ExpertPane(sender, () -> null));
        String[] seen = fx(() -> {
            pane.show(new Http2ExpertSender.Result(200, List.of(new Header(":status", "200")), new byte[16 * 1024 * 1024],
                    List.of(), List.of(), Map.of(), Map.of(), null, null, null, null, 5, true, "proxy.local:8080"));
            return new String[] {pane.statusText(), pane.responseText()};
        });
        assertTrue(seen[0].contains("truncated at 16 MiB") && seen[0].contains("via upstream proxy proxy.local:8080"), seen[0]);
        assertTrue(seen[1].contains("--- response body truncated at 16 MiB ---"));
        String failed = fx(() -> {
            pane.show(new Http2ExpertSender.Result(0, List.of(), new byte[0], List.of(), List.of(), Map.of(), Map.of(), null,
                    null, null, "Upstream proxy connect failed: 403", 5, false, "proxy.local:8080"));
            return pane.statusText();
        });
        assertEquals("Upstream proxy connect failed: 403 (via upstream proxy proxy.local:8080)", failed);
    }
}
