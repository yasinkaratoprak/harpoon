package com.harpoon;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ProxyFixture.latin1;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the client sends through the proxy is what the target receives, on the streamed and the aggregated path. */
class RequestFidelityTest {
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    /** UTF-8 for a Turkish s-cedilla as raw bytes, then a lone 0xE9: neither may be re-encoded. */
    private static final String RAW_TARGET = "/\u00c5\u009f?q=\u00e9";

    @TempDir
    Path dir;

    private ProxyFixture fixture(boolean aggregated, String answer) throws Exception {
        ProxyFixture f = new ProxyFixture(dir, ProxyFixture.answer(answer));
        if (aggregated) {
            f.useAggregatedPath();
        }
        return f;
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void rawNonAsciiBytesInTheRequestTargetAreNotEncodedAgain(boolean aggregated) throws Exception {
        try (ProxyFixture f = fixture(aggregated, OK)) {
            assertEquals("ok", f.exchange("GET", RAW_TARGET, "X-Raw: \u00e9\r\n").text());
            String head = f.origin.heads.get(0);
            assertEquals("GET " + RAW_TARGET + " HTTP/1.1", head.split("\r\n")[0]);
            assertTrue(head.contains("X-Raw: \u00e9\r\n"), head);
        }
    }

    @Test
    void rawNonAsciiBytesInAPostTargetLeaveTheRestOfTheMessageAlone() throws Exception {
        byte[] wire = latin1("POST " + RAW_TARGET + " HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n\u00c5\u009f \u00e9");
        CompletableFuture<byte[]> seen = new CompletableFuture<>();
        try (ProxyFixture f = fixture(false, OK); ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try (Socket s = server.accept()) {
                    s.setSoTimeout(10_000);
                    seen.complete(s.getInputStream().readNBytes(wire.length));
                    s.getOutputStream().write(latin1(OK));
                } catch (IOException e) {
                    seen.completeExceptionally(e);
                }
            });
            f.engine.upstream.send("127.0.0.1", server.getLocalPort(), false, wire).get(10, TimeUnit.SECONDS);
            assertArrayEquals(wire, seen.get(10, TimeUnit.SECONDS));
        }
    }
}
