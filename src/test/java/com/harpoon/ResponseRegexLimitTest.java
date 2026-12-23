package com.harpoon;

import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.Macro;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.TokenAnalyzerEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A regex the user wrote may backtrack for years on some answer; the tool that runs it must go on. */
@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ResponseRegexLimitTest {
    private static final String SLOW = "((.*,){12}P)";
    private static final byte[] ANSWER = ("HTTP/1.1 200 OK\r\n\r\n" + ",".repeat(60)).getBytes(StandardCharsets.ISO_8859_1);
    private static final RequestSender TARGET = (host, port, tls, wire) -> CompletableFuture.completedFuture(ANSWER);

    @Test
    void aFuzzerRegexIsStoppedAndKeptOffTheNetworkThread() throws Exception {
        for (FuzzerEngine.GrepConfig.Mode mode : FuzzerEngine.GrepConfig.Mode.values()) {
            CompletableFuture<byte[]> answer = new CompletableFuture<>();
            CountDownLatch sent = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);
            AtomicReference<FuzzerEngine.Result> result = new AtomicReference<>();
            AtomicReference<Thread> regexThread = new AtomicReference<>();
            FuzzerEngine.run((host, port, tls, wire) -> {
                sent.countDown();
                return answer;
            }, "example.com", 80, false, FuzzerTemplate.parse("GET /?q=§x§ HTTP/1.1\r\n\r\n"), StandardCharsets.UTF_8,
                    List.of(List.of("1")), 1, new FuzzerEngine.GrepConfig(Pattern.compile(SLOW), mode), r -> {
                        result.set(r);
                        regexThread.set(Thread.currentThread());
                    }, done::countDown);
            assertTrue(sent.await(10, TimeUnit.SECONDS));
            while (answer.getNumberOfDependents() == 0) {
                Thread.onSpinWait(); // the callback is attached right after the send returns
            }
            Thread network = new Thread(() -> answer.complete(ANSWER), "network");
            network.setDaemon(true);
            network.start();
            assertTrue(done.await(10, TimeUnit.SECONDS), "the run must end");
            assertNotEquals(network, regexThread.get());
            assertEquals(200, result.get().status(), "the answer itself is kept");
            assertNotNull(result.get().error());
            assertTrue(result.get().error().contains("took longer than"), result.get().error());
        }
    }

    @Test
    void aTokenAnalyzerRegexIsStopped() {
        Scope scope = new Scope();
        scope.add("example.com");
        ExecutionException failure = assertThrows(ExecutionException.class, () -> TokenAnalyzerEngine.run(TARGET, scope,
                "example.com", 80, false, "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                Pattern.compile(SLOW), 2).get(20, TimeUnit.SECONDS));
        assertTrue(failure.getMessage().contains("Could not extract enough tokens"), failure.getMessage());
    }

    @Test
    void aMacroRegexIsStopped() {
        Macro macro = new Macro("login", List.of(new Macro.Step("GET / HTTP/1.1\r\n\r\n", SLOW, "token")));
        assertEquals("", macro.run(TARGET, "example.com", 80, false).get("token"));
    }
}
