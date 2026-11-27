package com.harpoon.browser;

import com.harpoon.core.Entry;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class CspEvidenceTest {
    private static Entry entry(String headers) {
        byte[] response = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + headers + "\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(1, System.currentTimeMillis(), true, "example.test", 443, "GET", "/page?q=1", 200, null, response, 1);
    }
    private static CspEvidence.Violation violation(String directive, String disposition) {
        return new CspEvidence.Violation("https://example.test/page?q=1#anchor", directive, directive,
                "https://blocked.test/path?token=secret", disposition, "script-src 'none'", "https://example.test/a.js?key=secret", 42);
    }

    @Test void readsBothHeaderTypesAndRespectsDisposition() {
        Entry e = entry("Content-Security-Policy: default-src 'self'\r\nContent-Security-Policy-Report-Only: script-src 'none'\r\n");
        assertEquals(2, CspEvidence.policies(e).size());
        assertTrue(CspEvidence.correlate(e, violation("script-src-elem", "enforce")).isEmpty());
        assertTrue(CspEvidence.correlate(e, violation("script-src-elem", "report")).isEmpty());
        assertTrue(CspEvidence.correlate(e, violation("img-src", "report")).isPresent());
        assertTrue(CspEvidence.correlate(e, violation("img-src", "unknown")).isEmpty());
    }

    @Test void recognizesTrustedTypesAndIncludesBothEvidenceWithoutQuerySecrets() {
        Entry e = entry("Content-Security-Policy: require-trusted-types-for 'script'; trusted-types default\r\n");
        var result = CspEvidence.correlate(e, violation("require-trusted-types-for", "enforce")).orElseThrow();
        assertTrue(result.title().contains("Trusted Types"));
        assertTrue(result.detail().contains("require-trusted-types-for 'script'"));
        assertTrue(result.detail().contains("blocked=https://blocked.test/path"));
        assertFalse(result.detail().contains("token=secret"));
        assertFalse(result.detail().contains("key=secret"));
    }

    @Test void wrongDocumentNoHeaderOrUnsupportedDirectiveDoesNotProduceFinding() {
        Entry e = entry("Content-Security-Policy: img-src 'none'\r\n");
        assertTrue(CspEvidence.correlate(e, new CspEvidence.Violation("https://example.test/other", "script-src", "", "", "enforce", "", "", 0)).isEmpty());
        assertTrue(CspEvidence.correlate(entry(""), violation("script-src", "enforce")).isEmpty());
        assertTrue(CspEvidence.correlate(e, violation("unrecognized", "enforce")).isEmpty());
        assertTrue(CspEvidence.correlate(e, violation("script-src", "enforce")).isPresent());
    }

    @Test void fallbackDirectivesPreventFalseMismatches() {
        assertTrue(CspEvidence.correlate(entry("Content-Security-Policy: script-src 'self'\r\n"), violation("worker-src", "enforce")).isEmpty());
        assertTrue(CspEvidence.correlate(entry("Content-Security-Policy: child-src 'self'\r\n"), violation("frame-src", "enforce")).isEmpty());
    }

    @Test void historySpoolPreviewStillContainsPolicy(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        try (var history = new com.harpoon.core.HistoryStore(dir.resolve("history.db"))) {
            String header = "HTTP/1.1 200 OK\r\nContent-Security-Policy: script-src 'none'\r\n\r\n";
            byte[] response = (header + "x".repeat(1_200_000)).getBytes(StandardCharsets.ISO_8859_1);
            Entry input = new Entry(0, System.currentTimeMillis(), true, "example.test", 443, "GET", "/page?q=1", 200, null, response, 1);
            var saved = new java.util.concurrent.CompletableFuture<Entry>();
            history.add(input, saved::complete);
            Entry preview = history.getPreview(saved.get(10, java.util.concurrent.TimeUnit.SECONDS).id()).get();
            assertNotNull(preview.responseBody());
            assertEquals("script-src 'none'", CspEvidence.policies(preview).getFirst().text());
        }
    }

    @Test void incompleteHeadersAreIgnored() {
        Entry e = new Entry(1, 0, true, "example.test", 443, "GET", "/", 200, null,
                "HTTP/1.1 200 OK\r\nContent-Security-Policy: script-src 'none'".getBytes(StandardCharsets.ISO_8859_1), 0);
        assertTrue(CspEvidence.policies(e).isEmpty());
    }

    @Test void hookRestrictsOriginAndMainFrameAndRequiresTrustedEvent() {
        String hook = CspEvidence.hook("https://example.test");
        assertTrue(hook.contains("window !== window.top"));
        assertTrue(hook.contains("location.origin !== \"https://example.test\""));
        assertTrue(hook.contains("!e.isTrusted"));
    }
}
