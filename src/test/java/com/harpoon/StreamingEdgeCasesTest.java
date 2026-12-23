package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.RewriteRule;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ProxyFixture.latin1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Proxied exchanges that do not follow the plain "request, then one response" order. */
class StreamingEdgeCasesTest {
    private static final String EMPTY_OK = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    @TempDir
    Path dir;

    /** The interim answers arrive byte by byte once, and in one piece with the final answer once. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void interimResponsesAreNotRecordedAsTheResponse(boolean byteByByte) throws Exception {
        String interim = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
        String last = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nContent-Length: 2\r\n\r\nok";
        StreamingKeepAliveTest.Script script = (head, out) -> {
            byte[] all = latin1(interim + last);
            int step = byteByByte ? 1 : all.length;
            for (int i = 0; i < all.length; i += step) {
                out.write(all, i, step);
                out.flush();
            }
            return true;
        };
        try (ProxyFixture f = new ProxyFixture(dir, script)) {
            assertEquals("ok", f.exchange("GET", "/hints", "").text());
            Entry e = f.awaitEntry();
            assertEquals(200, e.status());
            assertEquals(last, new String(e.response(), StandardCharsets.ISO_8859_1));
            for (long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                 f.engine.cookies.all().isEmpty() && System.nanoTime() < end; ) {
                Thread.sleep(10);
            }
            assertEquals(1, f.engine.cookies.all().size(), "the cookie jar saw the final response");
        }
    }

    private void assertRuleGives502(RewriteRule rule) throws Exception {
        try (ProxyFixture f = new ProxyFixture(dir, ProxyFixture.answer(EMPTY_OK))) {
            f.engine.rewriteRules.add(rule);
            var response = f.exchange("GET", "/broken", "");
            assertTrue(response.head().startsWith("HTTP/1.1 502"), response.head());
            f.awaitEntry();
        }
    }
}
