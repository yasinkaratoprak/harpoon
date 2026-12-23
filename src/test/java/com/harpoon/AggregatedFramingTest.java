package com.harpoon;

import com.harpoon.core.RewriteRule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** With a response rule, an extension or intercept on, the framing the target chose still reaches the client. */
class AggregatedFramingTest {
    @TempDir Path dir;

    /** Everything the proxy sends for one "Connection: close" request. */
    private static String raw(ProxyFixture proxy, String method) throws Exception {
        try (Socket s = proxy.client()) {
            s.getOutputStream().write(ProxyFixture.latin1(method + " http://127.0.0.1:" + proxy.originPort()
                    + "/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
            InputStream in = s.getInputStream();
            return new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    @Test
    void trailersReachTheClient() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer("HTTP/1.1 200 OK\r\nTrailer: X-Sum\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: abc\r\n\r\n"))) {
            proxy.engine.rewriteRules.add(new RewriteRule(true, RewriteRule.Target.RESPONSE, "hello", "goodbye"));
            String answer = raw(proxy, "GET");
            assertTrue(answer.toLowerCase(Locale.ROOT).contains("transfer-encoding: chunked"), answer);
            assertFalse(answer.toLowerCase(Locale.ROOT).contains("content-length"), answer);
            assertTrue(answer.endsWith("\r\n7\r\ngoodbye\r\n0\r\nX-Sum: abc\r\n\r\n"), answer);
        }
    }

    @Test
    void aNotModifiedAnswerGetsNoContentLength() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(
                "HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n"))) {
            proxy.useAggregatedPath();
            String answer = raw(proxy, "GET");
            assertEquals("HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n", answer);
            assertEquals(answer, new String(proxy.awaitEntry().response(), StandardCharsets.ISO_8859_1));
        }
    }

    @Test
    void aChunkedHeadAnswerDoesNotClaimAnEmptyBody() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"))) {
            proxy.useAggregatedPath();
            String answer = raw(proxy, "HEAD");
            assertTrue(answer.startsWith("HTTP/1.1 200 OK\r\n"), answer);
            assertFalse(answer.toLowerCase(Locale.ROOT).contains("content-length"), answer);
        }
    }

    @Test
    void aBodyWhoseLengthARuleRemovedEndsWithTheConnection() throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, ProxyFixture.answer(
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))) {
            proxy.engine.rewriteRules.add(new RewriteRule(true, RewriteRule.Target.RESPONSE,
                    "(?i)content-length: 5\r\n", ""));
            assertEquals("hello", proxy.exchange("GET", "/", "").text());
        }
    }
}
