package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.RawH1Sender;
import com.harpoon.core.WireText;
import javafx.application.Platform;
import javafx.scene.control.Button;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Headless JavaFX regression tests for Requester's Raw (byte-exact HTTP/1.1) view: a hostile chunked response does not
 * wedge the pane (A), the view is seeded without a Content-Length fix (B), a write plan the server cut short is shown
 * (F) and leaving the view closes a kept-open connection (G). Sends go to loopback servers on ephemeral ports; the
 * engine lives in a {@link TempDir}.
 */
@Tag("ui")
class RawH1RequesterUiTest {

    private static final char CR = WireText.CR_MARK;
    private static final char LF = WireText.LF_MARK;
    private static final long WAIT_MS = 15_000;

    @TempDir
    static Path tmp;

    private static Engine engine;
    private static final List<Throwable> fxErrors = new CopyOnWriteArrayList<>();
    private static Thread.UncaughtExceptionHandler previousFxHandler;
    private final List<AutoCloseable> closeAfter = new ArrayList<>();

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
        fx(() -> {
            previousFxHandler = Thread.currentThread().getUncaughtExceptionHandler();
            Thread.currentThread().setUncaughtExceptionHandler((t, e) -> fxErrors.add(e));
            return null;
        });
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterAll
    static void shutdown() throws Exception {
        try {
            if (engine != null) {
                engine.close();
            }
        } finally {
            fx(() -> {
                Thread.currentThread().setUncaughtExceptionHandler(previousFxHandler);
                return null;
            });
        }
    }

    @BeforeEach
    void clearFxErrors() {
        fxErrors.clear();
    }

    @AfterEach
    void closeServers() throws Exception {
        for (int i = closeAfter.size() - 1; i >= 0; i--) {
            closeAfter.get(i).close();
        }
        fx(() -> null); // pending runLater work
        assertTrue(fxErrors.isEmpty(), "uncaught exceptions on the FX thread: " + fxErrors);
    }

    private <T extends AutoCloseable> T closing(T resource) {
        closeAfter.add(resource);
        return resource;
    }

    // ---- A: a negative chunk size in the response ----

    @Test
    void aNegativeChunkSizeInTheResponseDoesNotWedgeTheRawView() throws Exception {
        byte[] request = b("GET /chunked HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] response = b("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n");
        Server server = closing(new Server(c -> {
            c.readExactly(request.length);
            c.write(response);
        }));
        RawH1Pane pane = fx(() -> {
            RawH1Pane p = new RawH1Pane(engine.rawH1, () -> new RawH1Sender.Target("127.0.0.1", server.port(), false));
            p.load(request);
            return p;
        });
        Button send = field(pane, "send");
        Button cancel = field(pane, "cancel");
        Label status = field(pane, "status");
        BodyPane responseRaw = field(pane, "responseRaw");

        for (int round = 0; round < 2; round++) {
            String sending = fx(() -> {
                send.fire();
                return status.getText();
            });
            assertTrue(sending.startsWith("Sending"), sending);
            String done = awaitStatus(status, s -> !s.startsWith("Sending"));
            assertEquals("Done - connection closed", done, "round " + round);
            assertFalse(fx(send::isDisabled), "round " + round + ": Send is enabled again");
            assertTrue(fx(cancel::isDisabled), "round " + round + ": nothing in flight");
            assertEquals(WireText.encode(response), fx(() -> responseRaw.area().getText()),
                    "round " + round + ": the raw response bytes are shown");
            List<String> items = fx(() -> List.copyOf(pane.messagePicker().getItems()));
            assertFalse(items.isEmpty(), "round " + round + ": the Parsed tab lists the messages");
            assertTrue(items.get(0).contains("bad chunk size \"-5\""), "round " + round + ": " + items);
            assertArrayEquals(request, server.conn(round).received());
        }
    }

    // ---- B: the Raw view is seeded without a Content-Length fix ----

    @Test
    void theRawViewKeepsADeliberatelyWrongContentLength() throws Exception {
        byte[] wire = b("POST /b HTTP/1.1\r\nHost: example.com\r\nContent-Length: 999\r\n\r\nabcd");
        byte[] reply = b("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        Server server = closing(new Server(c -> {
            c.readExactly(wire.length);
            c.write(reply);
        }));
        Entry entry = new Entry(41, System.currentTimeMillis(), false, "127.0.0.1", server.port(), "POST", "/b", 400, wire,
                null, 1);
        RequesterTab tab = fx(() -> new RequesterTab(engine, "raw-cl", entry, s -> { }));
        ToggleButton raw = field(tab, "rawToggle");
        fx(() -> {
            raw.fire();
            return null;
        });
        RawH1Pane pane = field(tab, "rawPane");
        String text = fx(() -> pane.requestPane().area().getText());
        assertTrue(text.contains("Content-Length: 999" + CR + LF + "\n"), text);
        assertFalse(text.contains("Content-Length: 4"), text);
        assertArrayEquals(wire, fx(() -> pane.decoded().bytes()), "the Raw view would send Content-Length 999 and 4 body bytes");

        // And it does: the target receives those exact bytes.
        Button send = field(pane, "send");
        Label status = field(pane, "status");
        fx(() -> {
            send.fire();
            return null;
        });
        awaitStatus(status, s -> !s.startsWith("Sending"));
        assertArrayEquals(wire, server.conn(0).received());

        // An edited Requester request reloads the view, still without fixing the length.
        BodyPane request = field(tab, "request");
        fx(() -> {
            raw.fire();
            request.showHeadAndBody("POST /b2 HTTP/1.1\nHost: example.com\nContent-Length: 999\n\nabcdef", StandardCharsets.UTF_8);
            raw.fire();
            return null;
        });
        assertEquals("POST /b2 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 999\r\n\r\nabcdef",
                new String(fx(() -> pane.decoded().bytes()), StandardCharsets.ISO_8859_1));
    }

    // ---- F: the server closes while a write is pending ----

    @Test
    void aServerClosingDuringAWriteDelayShowsWhatWasNotSent() throws Exception {
        byte[] wire = b("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n0123456789");
        int head = wire.length - 10;
        byte[] reject = b("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        Server server = closing(new Server(c -> {
            c.readExactly(head);
            c.write(reject);
        }));
        RawH1Pane pane = fx(() -> {
            RawH1Pane p = new RawH1Pane(engine.rawH1, () -> new RawH1Sender.Target("127.0.0.1", server.port(), false));
            p.load(wire);
            // A write split after the head, as "Insert write split" puts it at the caret.
            TextArea a = p.requestPane().area();
            a.insertText(WireText.encode(Arrays.copyOf(wire, head)).length(), String.valueOf(WireText.SPLIT_MARK));
            return p;
        });
        assertEquals(List.of(head), fx(() -> pane.decoded().splits()));
        assertArrayEquals(wire, fx(() -> pane.decoded().bytes()));
        Button send = field(pane, "send");
        Label status = field(pane, "status");
        Label responseInfo = field(pane, "responseInfo");
        TextField delay = field(pane, "chunkDelay");
        BodyPane responseRaw = field(pane, "responseRaw");

        long t0 = System.nanoTime();
        fx(() -> {
            delay.setText("5000");
            send.fire();
            return null;
        });
        String done = awaitStatus(status, s -> !s.startsWith("Sending"));
        long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);

        assertEquals("Server closed after " + head + " of " + wire.length + " bytes sent", done);
        String info = fx(responseInfo::getText);
        assertTrue(info.contains("only " + head + " of " + wire.length + " bytes sent"), info);
        assertTrue(info.contains("ended: " + RawH1Sender.End.CLOSED.text()), info);
        assertTrue(ms < 5_000, "shown before the pending write was due (" + ms + " ms)");
        assertEquals(WireText.encode(reject), fx(() -> responseRaw.area().getText()));
        assertFalse(fx(send::isDisabled));
        assertArrayEquals(Arrays.copyOf(wire, head), server.conn(0).received());
    }

    // ---- G: leaving the Raw view closes a kept-open connection ----

    @Test
    void togglingTheRawViewOffClosesAKeptOpenConnection() throws Exception {
        keepOpenThenLeave(tab -> toggle(tab, "rawToggle"));
    }

    @Test
    void switchingToTheHttp2ViewClosesAKeptOpenRawConnection() throws Exception {
        keepOpenThenLeave(tab -> toggle(tab, "h2Toggle"));
    }

    /** Ctrl/Cmd+W and "Close tab" take the tab out of its TabPane; no close event is sent for that. */
    @Test
    void removingTheTabClosesAKeptOpenRawConnection() throws Exception {
        keepOpenThenLeave(tab -> tab.getTabPane().getTabs().remove(tab));
    }

    /** Leaves the Raw view; runs on the JavaFX thread. */
    private interface Leave {
        void run(RequesterTab tab) throws Exception;
    }

    private static void toggle(RequesterTab tab, String name) throws Exception {
        ToggleButton other = field(tab, name);
        other.fire();
        ToggleButton raw = field(tab, "rawToggle");
        assertFalse(raw.isSelected(), "the Raw view was left");
    }

    private void keepOpenThenLeave(Leave leave) throws Exception {
        byte[] wire = b("GET /keep HTTP/1.1\r\nHost: x\r\n\r\n");
        byte[] ok = b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        Server server = closing(new Server(c -> {
            c.readExactly(wire.length);
            c.write(ok);
            c.drainToEof();
        }));
        Entry entry = new Entry(42, System.currentTimeMillis(), false, "127.0.0.1", server.port(), "GET", "/keep", 200, wire,
                null, 1);
        RequesterTab tab = fx(() -> new RequesterTab(engine, "raw-keep", entry, s -> { }));
        fx(() -> new TabPane(tab));
        ToggleButton raw = field(tab, "rawToggle");
        fx(() -> {
            raw.fire();
            return null;
        });
        RawH1Pane pane = field(tab, "rawPane");
        ChoiceBox<String> mode = field(pane, "connectionMode");
        TextField idle = field(pane, "idleTimeout");
        Button send = field(pane, "send");
        Label status = field(pane, "status");
        Label connectionInfo = field(pane, "connectionInfo");

        fx(() -> {
            mode.setValue(RawH1Pane.KEEP_OPEN);
            idle.setText("200");
            send.fire();
            return null;
        });
        assertEquals("Done - connection kept open", awaitStatus(status, s -> !s.startsWith("Sending")));
        Server.Conn conn = server.conn(0);
        assertArrayEquals(wire, conn.received());
        String open = fx(connectionInfo::getText);
        assertTrue(open.startsWith("Open: 127.0.0.1:" + server.port()), open);
        assertFalse(conn.eof.await(250, TimeUnit.MILLISECONDS), "the connection stays open while the Raw view is shown");

        fx(() -> {
            leave.run(tab);
            return null;
        });
        assertTrue(conn.eof.await(5, TimeUnit.SECONDS), "the server saw the kept-open connection close");
        assertEquals("No open connection", fx(connectionInfo::getText));
    }

    // ---- helpers ----

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Polls the status label until {@code done} accepts it; fails naming the text still shown. */
    private static String awaitStatus(Label status, Predicate<String> done) throws Exception {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MS);
        String s = fx(status::getText);
        while (!done.test(s)) {
            if (System.nanoTime() > end) {
                throw new AssertionError("the Raw view still shows \"" + s + "\" after " + WAIT_MS + " ms");
            }
            Thread.sleep(20);
            s = fx(status::getText);
        }
        return s;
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

    /** A loopback TCP server; each connection is recorded and handled on its own daemon thread, then closed. */
    private static final class Server implements AutoCloseable {
        interface Behaviour {
            void serve(Conn c) throws Exception;
        }

        static final class Conn {
            private final Socket socket;
            private final InputStream in;
            private final ByteArrayOutputStream got = new ByteArrayOutputStream();
            /** Counted down when the client closed its side. */
            final CountDownLatch eof = new CountDownLatch(1);

            Conn(Socket socket) throws IOException {
                this.socket = socket;
                this.in = socket.getInputStream();
            }

            void readExactly(int n) throws IOException {
                byte[] buf = new byte[8192];
                int left = n;
                while (left > 0) {
                    int r = in.read(buf, 0, Math.min(buf.length, left));
                    if (r < 0) {
                        eof.countDown();
                        throw new EOFException("client closed after " + (n - left) + " of " + n + " bytes");
                    }
                    synchronized (got) {
                        got.write(buf, 0, r);
                    }
                    left -= r;
                }
            }

            void drainToEof() throws IOException {
                byte[] buf = new byte[8192];
                int r;
                while ((r = in.read(buf)) >= 0) {
                    synchronized (got) {
                        got.write(buf, 0, r);
                    }
                }
                eof.countDown();
            }

            void write(byte[] bytes) throws IOException {
                socket.getOutputStream().write(bytes);
                socket.getOutputStream().flush();
            }

            byte[] received() {
                synchronized (got) {
                    return got.toByteArray();
                }
            }
        }

        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final List<Conn> conns = new CopyOnWriteArrayList<>();
        private final List<Socket> sockets = new CopyOnWriteArrayList<>();
        private final Thread acceptor;

        Server(Behaviour behaviour) throws IOException {
            acceptor = new Thread(() -> {
                while (!socket.isClosed()) {
                    try {
                        Socket s = socket.accept();
                        sockets.add(s);
                        Conn c = new Conn(s);
                        conns.add(c);
                        Thread t = new Thread(() -> {
                            try (s) {
                                behaviour.serve(c);
                            } catch (Exception closed) {
                                c.eof.countDown();
                            }
                        }, "rawfix-ui-conn");
                        t.setDaemon(true);
                        t.start();
                    } catch (IOException e) {
                        return;
                    }
                }
            }, "rawfix-ui-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        Conn conn(int i) throws InterruptedException {
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (conns.size() <= i) {
                if (System.nanoTime() > end) {
                    throw new AssertionError("connection " + i + " was never accepted (" + conns.size() + " were)");
                }
                Thread.sleep(5);
            }
            return conns.get(i);
        }

        @Override
        public void close() throws IOException {
            socket.close();
            for (Socket s : sockets) {
                s.close();
            }
            try {
                acceptor.join(2_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
