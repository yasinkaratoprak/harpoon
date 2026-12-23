package com.harpoon.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ToolInputEdgeCasesTest {

    @Test
    void numberRangesAtTheEndsOfLongAreCountedCorrectly() {
        assertThrows(IllegalArgumentException.class, () -> PayloadGenerators.numberRange(0, Long.MAX_VALUE, 1));
        assertThrows(IllegalArgumentException.class,
                () -> PayloadGenerators.numberRange(-5_000_000_000_000_000_000L, 5_000_000_000_000_000_000L, 1));
        assertEquals(List.of(), PayloadGenerators.numberRange(5_000_000_000_000_000_000L, -5_000_000_000_000_000_000L, 1));
        assertEquals(List.of("" + (Long.MAX_VALUE - 1), "" + Long.MAX_VALUE),
                PayloadGenerators.numberRange(Long.MAX_VALUE - 1, Long.MAX_VALUE, 1));
        assertEquals(List.of("0", "" + Long.MIN_VALUE), PayloadGenerators.numberRange(0, Long.MIN_VALUE, Long.MIN_VALUE));
        assertEquals(List.of("5", "3", "1"), PayloadGenerators.numberRange(5, 0, -2));
        assertEquals(List.of("1", "3", "5"), PayloadGenerators.numberRange(1, 6, 2));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void anEmptyPayloadSetEndsTheCartesianProductAtOnce() {
        List<String> many = Collections.nCopies(10_000, "x");
        assertEquals(List.of(), AttackType.CARTESIAN.combinations(4, List.of(many, many, many, List.of()),
                List.of("a", "b", "c", "d")));
    }

    @Test
    void markersThatContainLineBreaksDoNotMoveTheHeaderBoundary() {
        FuzzerTemplate header = FuzzerTemplate.parse("POST / HTTP/1.1\r\n§X-Custom: a§\r\nContent-Length: §5§\r\n\r\nhello");
        assertTrue(header.hasFuzzedContentLength());
        assertFalse(header.build(List.of("X-Custom: a", "5\r\n\r\nINJECT")).startsWith(
                "POST / HTTP/1.1\r\nX-Custom: a\r\nContent-Length: 5\r\n\r\nINJECT"));

        FuzzerTemplate body = FuzzerTemplate.parse("POST / HTTP/1.1\r\nHost: a§\r\n\r\nfoo§&bar=§baz§");
        assertTrue(body.build(List.of("\r\n\r\nfoo", "x\ny")).endsWith("&bar=x\ny"));
    }

    @Test
    void curlKeepsThePortOfAHostWithAnUnderscore() {
        var parsed = CurlCommandParser.parse("curl http://api_gateway:8080/health");
        assertEquals("api_gateway", parsed.host());
        assertEquals(8080, parsed.port());
        assertTrue(new String(parsed.request(), java.nio.charset.StandardCharsets.ISO_8859_1)
                .contains("\r\nHost: api_gateway:8080\r\n"));
        assertEquals(443, CurlCommandParser.parse("curl https://dev_app.internal/v1").port());
        assertThrows(IllegalArgumentException.class, () -> CurlCommandParser.parse("curl http://dev_app:99999/"));
    }

    @Test
    void curlContinuesAWordAcrossAWindowsLineBreak() {
        assertArrayEquals(CurlCommandParser.parse("curl https://example.com/foo\\\nbar").request(),
                CurlCommandParser.parse("curl https://example.com/foo\\\r\nbar").request());
    }

    @Test
    void readersNeverSeeAHalfFinishedMoveOfAPayloadRule() throws Exception {
        PayloadTransforms rules = new PayloadTransforms();
        var a = new PayloadTransform(PayloadTransform.Type.values()[0], "a");
        var b = new PayloadTransform(PayloadTransform.Type.values()[0], "b");
        rules.add(a);
        rules.add(b);
        Thread mover = Thread.ofPlatform().start(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                rules.moveUp(1);
            }
        });
        try {
            for (int i = 0; i < 300_000; i++) {
                List<PayloadTransform> seen = rules.rules();
                assertTrue(seen.contains(a) && seen.contains(b), () -> "a rule was missing: " + seen);
            }
        } finally {
            mover.interrupt();
            mover.join();
        }
    }

    @Test
    void anAttackNameCannotNameAnotherWindowsDrive() {
        assertThrows(IllegalArgumentException.class, () -> FuzzerAttackDefinition.pathForName(Path.of("p"), "D:probe"));
    }
}
