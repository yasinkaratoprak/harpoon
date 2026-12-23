package com.harpoon;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.RewriteRule;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

/** A running proxy in front of a scripted loopback origin, for tests that look at the exact bytes on both sides. */
final class ProxyFixture implements AutoCloseable {
    final Engine engine;
    final int proxyPort;
    final StreamingKeepAliveTest.Origin origin;
    final List<Entry> recorded = new CopyOnWriteArrayList<>();

    ProxyFixture(Path dir, StreamingKeepAliveTest.Script script) throws Exception {
        engine = new Engine(dir.resolve("global"), dir.resolve("project"), recorded::add);
        proxyPort = StreamingBodiesTest.freePort();
        engine.startProxy("127.0.0.1", proxyPort);
        origin = new StreamingKeepAliveTest.Origin(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), script);
    }

    /** An origin that gives every request the same answer. */
    static StreamingKeepAliveTest.Script answer(String wire) {
        return (head, out) -> {
            out.write(latin1(wire));
            out.flush();
            return true;
        };
    }

    int originPort() {
        return origin.server.getLocalPort();
    }

    /** Any response rewrite rule sends proxied traffic down the aggregated path instead of the streamed one. */
    void useAggregatedPath() {
        engine.rewriteRules.add(new RewriteRule(true, RewriteRule.Target.RESPONSE, "matches-nothing-at-all", "x"));
    }

    Socket client() throws IOException {
        Socket s = new Socket("127.0.0.1", proxyPort);
        s.setSoTimeout(10_000);
        return s;
    }

    /** Sends one absolute-form request through the proxy and reads the answer. */
    StreamingKeepAliveTest.Response exchange(String method, String path, String extraHeaders) throws IOException {
        try (Socket s = client()) {
            s.getOutputStream().write(latin1(method + " http://127.0.0.1:" + originPort() + path
                    + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + extraHeaders + "\r\n"));
            return StreamingKeepAliveTest.read(new BufferedInputStream(s.getInputStream()));
        }
    }

    Entry awaitEntry() throws InterruptedException {
        for (long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10); recorded.isEmpty() && System.nanoTime() < end; ) {
            Thread.sleep(10);
        }
        if (recorded.isEmpty()) {
            throw new AssertionError("nothing was recorded in History");
        }
        return recorded.get(0);
    }

    static byte[] latin1(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Override
    public void close() throws Exception {
        origin.close();
        engine.close();
    }
}
