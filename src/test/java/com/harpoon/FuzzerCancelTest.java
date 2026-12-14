package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Cancelling a fuzzer run stops its loop and still reports it as done. */
class FuzzerCancelTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void fuzzerCancelStopsLoopAndReportsDone() throws Exception {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /§a§ HTTP/1.1\r\nHost: x\r\n\r\n");
        List<List<String>> combos = new ArrayList<>();
        for (int i = 0; i < 200_000; i++) {
            combos.add(List.of(Integer.toString(i)));
        }
        AtomicInteger sent = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(1);
        FuzzerEngine.Handle[] h = new FuzzerEngine.Handle[1];
        CountDownLatch handleReady = new CountDownLatch(1);
        h[0] = FuzzerEngine.run((host, port, tls, wire) -> {
            sent.incrementAndGet();
            return CompletableFuture.completedFuture(bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
        }, "x", 80, false, t, StandardCharsets.ISO_8859_1, combos, 1, result -> {
            try {
                handleReady.await();
            } catch (InterruptedException ignored) {
            }
            h[0].cancel();
        }, done::countDown);
        handleReady.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS), "onDone must fire after cancel");
        assertTrue(sent.get() < combos.size(), "cancel must stop sending");
    }
}
