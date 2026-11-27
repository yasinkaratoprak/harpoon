package com.harpoon;

import com.harpoon.core.Scope;
import com.harpoon.core.TokenAnalysis;
import com.harpoon.core.TokenAnalyzerEngine;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenAnalyzerEngineTest {

    private static byte[] httpRequest() {
        String req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        return req.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void runFailsWhenScopeIsEmpty() {
        Scope emptyScope = new Scope();
        byte[] request = httpRequest();
        Pattern regex = Pattern.compile("token=([a-zA-Z0-9]+)");

        // Upstream is not used since scope check happens first, so null is safe here
        // The scope validation happens synchronously before any upstream call
        CompletableFuture<TokenAnalysis.Result> future = TokenAnalyzerEngine.run(null, emptyScope, "example.com", 443, true,
                request, regex, 10);

        assertTrue(future.isCompletedExceptionally(), "Should complete exceptionally");
        try {
            future.join();
        } catch (Exception e) {
            assertTrue(e.getMessage().contains("Scope"), "Should mention Scope in error message");
        }
    }

    @Test
    void runFailsWhenHostNotInScope() {
        Scope scope = new Scope();
        scope.add("other.com");
        byte[] request = httpRequest();
        Pattern regex = Pattern.compile("token=([a-zA-Z0-9]+)");

        // Host "example.com" is not in scope (only "other.com" is)
        CompletableFuture<TokenAnalysis.Result> future = TokenAnalyzerEngine.run(null, scope, "example.com", 443, true,
                request, regex, 10);

        assertTrue(future.isCompletedExceptionally(), "Should complete exceptionally");
        try {
            future.join();
        } catch (Exception e) {
            assertTrue(e.getMessage().contains("Scope"), "Should mention Scope in error message");
        }
    }

    @Test
    void runFailsWhenScopeContainsButSubdomainNotRequired() {
        Scope scope = new Scope();
        scope.add(".example.com"); // Only allows subdomains, not root
        byte[] request = httpRequest();
        Pattern regex = Pattern.compile("token=([a-zA-Z0-9]+)");

        // The root "example.com" should NOT be in scope (only .example.com subdomains)
        CompletableFuture<TokenAnalysis.Result> future = TokenAnalyzerEngine.run(null, scope, "example.com", 443, true,
                request, regex, 10);

        assertTrue(future.isCompletedExceptionally(), "Should complete exceptionally");
        try {
            future.join();
        } catch (Exception e) {
            assertTrue(e.getMessage().contains("Scope"), "Should mention Scope in error message");
        }
    }

    @Test
    void runFailsWhenSampleCountZero() {
        Scope scope = new Scope();
        scope.add("example.com");
        byte[] request = httpRequest();
        Pattern regex = Pattern.compile("token=([a-zA-Z0-9]+)");

        CompletableFuture<TokenAnalysis.Result> future = TokenAnalyzerEngine.run(null, scope, "example.com", 443, true,
                request, regex, 0);

        Exception ex = org.junit.jupiter.api.Assertions.assertThrows(Exception.class,
                () -> future.get(5, java.util.concurrent.TimeUnit.SECONDS));
        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
        assertTrue(cause.getMessage().contains("at least 2"),
                "0 samples should fail with 'at least 2 required', got: " + cause.getMessage());
    }

    @Test
    void startCanBeCancelledAndReportsProgress() throws Exception {
        Scope scope = new Scope();
        scope.add("example.com");
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        // Upstream sınıfı yerine gerçek ağ olmadan çalışmak için iptal, ilk örnekten önce istenir.
        TokenAnalyzerEngine.Handle handle = TokenAnalyzerEngine.start(null, scope, "example.com", 443, true,
                httpRequest(), Pattern.compile("t=(\\w+)"), 500);
        handle.cancel();
        try {
            handle.future().get(10, java.util.concurrent.TimeUnit.SECONDS);
            org.junit.jupiter.api.Assertions.fail("expected cancellation");
        } catch (java.util.concurrent.ExecutionException e) {
            assertTrue(e.getCause() instanceof java.util.concurrent.CancellationException
                    || e.getCause() instanceof java.util.concurrent.CompletionException, String.valueOf(e.getCause()));
        } catch (java.util.concurrent.CancellationException e) {
            // future doğrudan iptal edildi: kabul
        }
        assertTrue(handle.isCancelled());
        assertTrue(handle.sent() <= 1, "no more than one sample may start after cancel");
        assertTrue(handle.total() == 500);
    }
}
