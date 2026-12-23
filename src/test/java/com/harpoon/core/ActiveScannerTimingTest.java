package com.harpoon.core;

import com.harpoon.core.scan.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** The timing check, with a shorter threshold than the real one so that a delay costs a second and not five. */
class ActiveScannerTimingTest {

    private static final long DELAY_MS = 1_200;
    private static final long THRESHOLD_MS = 900;
    private final AtomicInteger delayed = new AtomicInteger();

    @Test
    void aDelayThatFollowsTheRequestedTimeIsReported() {
        List<Issue> issues = scan(v -> v.contains("' AND (SELECT 1 FROM (SELECT SLEEP(5))x)"));
        Issue issue = issues.stream().filter(ActiveScannerTimingTest::timing).findFirst()
                .orElseThrow(() -> new AssertionError(issues.toString()));
        assertTrue(issue.evidence().stream().anyMatch(e -> e.label().equals("zero delay")), issue.evidence().toString());
    }

    @Test
    void aTargetThatDelaysThePayloadTextIsNotReported() {
        List<Issue> issues = scan(v -> v.contains("SELECT") || v.contains("WAITFOR"));
        assertTrue(issues.stream().noneMatch(ActiveScannerTimingTest::timing), "the same payload with a zero delay "
                + "is as slow: " + issues);
        assertTrue(delayed.get() <= 5, "no other payload is worth trying after that: " + delayed);
    }

    private static boolean timing(Issue issue) {
        return issue.title().startsWith("Time-based injection indicator");
    }

    private List<Issue> scan(Predicate<String> slow) {
        RequestSender sender = (host, port, tls, request) -> {
            String target = new String(request, StandardCharsets.ISO_8859_1).split(" ")[1];
            byte[] answer = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
            if (!slow.test(URLDecoder.decode(target, StandardCharsets.UTF_8))) {
                return CompletableFuture.completedFuture(answer);
            }
            delayed.incrementAndGet();
            return CompletableFuture.supplyAsync(() -> answer,
                    CompletableFuture.delayedExecutor(DELAY_MS, TimeUnit.MILLISECONDS));
        };
        Scope scope = new Scope();
        scope.addTransient("127.0.0.1");
        byte[] request = "GET /a?q=books HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        return new ActiveScanner(sender, scope).withDelayThreshold(THRESHOLD_MS)
                .scanBlocking(new Entry(1, 0, false, "127.0.0.1", 80, "GET", "/a?q=books", 200, request, null, 0),
                        ScanControl.politeDelay(0), List.of("GET"), 0);
    }
}
