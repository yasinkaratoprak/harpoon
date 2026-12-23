package com.harpoon;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code curl --http2 http://...}: the offer to switch to clear-text HTTP/2 ends at the proxy. */
class H2cUpgradeTest {
    @TempDir Path dir;

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theTargetIsNotAskedToSwitchToHttp2(boolean aggregated) throws Exception {
        try (ProxyFixture proxy = new ProxyFixture(dir, (head, out) -> {
            out.write(ProxyFixture.latin1(head.toLowerCase(Locale.ROOT).contains("upgrade: h2c")
                    ? "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n\0\0\0\4\0\0\0\0\0"
                    : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
            out.flush();
            return true;
        })) {
            if (aggregated) {
                proxy.useAggregatedPath();
            }
            StreamingKeepAliveTest.Response answer = proxy.exchange("GET", "/", "User-Agent: curl/8\r\n"
                    + "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n");
            assertTrue(answer.head().startsWith("HTTP/1.1 200"), answer.head());
            assertEquals("ok", answer.text());
            String sent = proxy.origin.heads.get(0).toLowerCase(Locale.ROOT);
            assertFalse(sent.contains("upgrade") || sent.contains("http2-settings"), sent);
            assertTrue(sent.contains("user-agent: curl/8"), sent);
        }
    }
}
