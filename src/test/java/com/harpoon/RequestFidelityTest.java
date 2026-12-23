package com.harpoon;

import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;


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
}
