package com.harpoon.report;

import com.harpoon.core.*;
import com.harpoon.core.classify.FindingClassification;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.LocalDate;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class ReportGeneratorTest {
    private static final LocalDate DATE = LocalDate.of(2026, 11, 3);
    private static byte[] wire(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    static List<Finding> fixture() {
        Finding high = new Finding(7, "high", "reflected-input", "Reflected <input> & \"quotes\"", Severity.HIGH,
                Finding.Confidence.CERTAIN, Finding.Status.CONFIRMED, "Untrusted <script>alert('description')</script> is reflected.\nVerify the output context.",
                "Encode < and >; avoid document.write().",
                List.of(new Finding.Instance("app.example", "/search?q=marker", "query", "q", 12),
                        new Finding.Instance("api.example", "/search", "", "", 13)),
                List.of(new Finding.Evidence(3,
                        wire("GET /search?q=marker HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer top-secret\r\nCookie: sid=private\r\nX-API-Key: hidden\r\n\r\n"),
                        wire("HTTP/1.1 200 OK\r\nX-Proof: <script>alert('header')</script>\r\nContent-Type: text/html\r\n\r\n</pre><script>alert('evidence')</script>\n~~~\n![x](https://outside.example/x)"),
                        List.of(), 15, "", 1793664000000L)), List.of(), List.of(), FindingClassification.EMPTY,
                1793577600000L, 1793664000000L);
        Finding info = new Finding(2, "info", "manual-note", "Review headers", Severity.INFO, Finding.Confidence.FIRM,
                Finding.Status.ACCEPTED, "", "", List.of(new Finding.Instance("app.example", "/", "", "", 0)),
                List.of(), List.of(), List.of(), FindingClassification.EMPTY, 0, 0);
        return List.of(info, high);
    }
    private static ReportModel model(boolean sensitive) { return ReportMapper.map(fixture(), "Assessment <demo>", DATE, sensitive); }
    private static String golden(String name) throws Exception {
        try (var in = ReportGeneratorTest.class.getResourceAsStream("/report/" + name)) {
            assertNotNull(in, name); return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
    @Test void markdownMatchesGolden() throws Exception { assertEquals(golden("assessment.md"), ReportGenerator.markdown(model(false))); }
    @Test void htmlMatchesGolden() throws Exception { assertEquals(golden("assessment.html"), ReportGenerator.html(model(false))); }
    @Test void xssAndFenceBreakoutsStayDataEvenWhenFullEvidenceIsRequested() {
        String html = ReportGenerator.html(model(true)), markdown = ReportGenerator.markdown(model(true));
        assertFalse(html.contains("<script>")); assertFalse(html.contains("<input>"));
        assertFalse(html.contains("<img")); assertFalse(html.contains("<script src"));
        assertTrue(html.contains("&lt;/pre&gt;&lt;script&gt;alert(&#39;evidence&#39;)&lt;/script&gt;"));
        assertTrue(html.contains("default-src 'none'"));
        assertTrue(markdown.contains("~~~~text\nHTTP/1.1"));
        assertTrue(markdown.contains("![x](https://outside.example/x)\n~~~~")); // remains inside the code fence
        assertTrue(markdown.contains("&lt;script&gt;alert")); // descriptions never become raw HTML
        assertFalse(html.contains("href=\"https://outside.example"));
    }
    @Test void maskedEvidenceOmitsBodiesAndCredentialsWithoutMutatingStoredProof() {
        String report = ReportGenerator.html(model(false));
        for (String secret : List.of("top-secret", "sid=private", "hidden", "q=marker", "alert(&#39;evidence&#39;)")) assertFalse(report.contains(secret), secret);
        assertTrue(report.contains("X-Proof: &lt;script&gt;"));
        assertTrue(report.contains("[Body omitted in masked report]"));
        assertTrue(ReportGenerator.html(model(true)).contains("top-secret"));
        assertTrue(new String(fixture().get(1).evidence().getFirst().request(), StandardCharsets.ISO_8859_1).contains("top-secret"));
    }
    @Test void deterministicAcrossOrderAndDefaultTimezoneAndEmptyInput() {
        var reversed = new ArrayList<>(fixture()); Collections.reverse(reversed);
        TimeZone previous = TimeZone.getDefault();
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Pacific/Honolulu"));
            var a = ReportMapper.map(fixture(), null, ReportMapper.defaultDate(fixture()), false);
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Tokyo"));
            var b = ReportMapper.map(reversed, null, ReportMapper.defaultDate(reversed), false);
            assertEquals(ReportGenerator.html(a), ReportGenerator.html(b));
            assertEquals(ReportGenerator.markdown(a), ReportGenerator.markdown(b));
            assertEquals(DATE, a.asOf());
        } finally { TimeZone.setDefault(previous); }
        var empty = ReportMapper.map(List.of(), null, ReportMapper.defaultDate(List.of()), false);
        assertEquals(LocalDate.ofEpochDay(0), empty.asOf());
        assertTrue(ReportGenerator.html(empty).contains("No findings included."));
        assertTrue(ReportGenerator.markdown(empty).contains("| Medium | 0 |"));
    }
    @Test void excerptsAreBoundedAndIncompleteOrFoldedHeadersDoNotLeak() {
        Finding base = fixture().get(1);
        Finding.Evidence evidence = new Finding.Evidence(1,
                wire("GET / HTTP/1.1\r\nAuthorization: value\r\n secret-folded\r\n\r\npassword=body-secret"),
                wire("HTTP/1.1 200 OK\r\n\r\n" + "x".repeat(100000)), List.of(), 0, "", 0);
        Finding f = new Finding(base.id(), base.dedupeKey(), base.ruleId(), base.title(), base.severity(), base.confidence(), base.status(),
                base.description(), base.remediation(), base.instances(), List.of(evidence), List.of(), List.of(), base.classification(), 0, 0);
        String masked = ReportGenerator.markdown(ReportMapper.map(List.of(f), "Test", DATE, false));
        assertFalse(masked.contains("secret-folded")); assertFalse(masked.contains("body-secret"));
        String full = ReportGenerator.html(ReportMapper.map(List.of(f), "Test", DATE, true));
        assertTrue(full.contains("[Excerpt truncated]")); assertTrue(full.length() < 15000);
    }
    @Test void credentialJsonAndUrlUserInfoAreMaskedInDescriptions() {
        Finding base = fixture().get(1);
        Finding f = new Finding(base.id(), base.dedupeKey(), base.ruleId(), base.title(), base.severity(), base.confidence(), base.status(),
                "{\"password\":\"json-secret\",\"api_key\":\"api-secret\"} https://user:private-pass@example.test/?key=url-secret",
                base.remediation(), base.instances(), List.of(), List.of(), List.of(), base.classification(), 0, 0);
        String masked = ReportGenerator.html(ReportMapper.map(List.of(f), "Test", DATE, false));
        for (String secret : List.of("json-secret", "api-secret", "private-pass", "url-secret")) assertFalse(masked.contains(secret), secret);
    }
    @Test void aLineOfEqualsSignsDoesNotTurnTextIntoAHeading() {
        Finding base = fixture().get(1);
        Finding f = new Finding(base.id(), base.dedupeKey(), base.ruleId(), base.title(), base.severity(), base.confidence(), base.status(),
                "The page says a=b:\nInjected title\n  =====\nend", base.remediation(), base.instances(), List.of(), List.of(), List.of(),
                base.classification(), 0, 0);
        String markdown = ReportGenerator.markdown(ReportMapper.map(List.of(f), "Test", DATE, false));
        assertTrue(markdown.contains("The page says a=b:\nInjected title\n  \\=====\nend"), markdown);
    }
    @Test void eachSnapshotIsListedWithItsRole() {
        Finding base = fixture().get(1);
        Finding.Evidence baseline = new Finding.Evidence(4, wire("GET /a HTTP/1.1\r\nHost: app.example\r\n\r\n"),
                wire("HTTP/1.1 200 OK\r\n\r\nok"), List.of(), 9, "", 0, "baseline");
        Finding.Evidence mutation = new Finding.Evidence(5, wire("GET /a?x=1 HTTP/1.1\r\nHost: app.example\r\n\r\n"),
                wire("HTTP/1.1 200 OK\r\n\r\nok"), List.of(), 4012, "", 0, "mutation");
        Finding.Evidence manual = new Finding.Evidence(6, wire("GET /m HTTP/1.1\r\n\r\n"), null, List.of(), 1, "", 0);
        Finding f = new Finding(base.id(), base.dedupeKey(), base.ruleId(), base.title(), base.severity(), base.confidence(), base.status(),
                base.description(), base.remediation(), base.instances(), List.of(baseline, mutation, manual), List.of(), List.of(),
                base.classification(), 0, 0);
        String html = ReportGenerator.html(ReportMapper.map(List.of(f), "Test", DATE, false));
        assertTrue(html.contains("Role: baseline | Captured:"), html);
        assertTrue(html.contains("Role: mutation | Captured:"));
        assertTrue(html.contains("<p class=\"prose\">Captured: 1970-01-01T00:00:00Z | Duration: 1 ms</p>"),
                "a snapshot without a role is listed as before");
        assertTrue(ReportGenerator.markdown(ReportMapper.map(List.of(f), "Test", DATE, false)).contains("Role: mutation \\| Captured:"));
    }
    /** Explicit developer utility: regenerate, then inspect and review both golden artifacts. */
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]); Files.createDirectories(dir);
        Files.writeString(dir.resolve("assessment.md"), ReportGenerator.markdown(model(false)));
        Files.writeString(dir.resolve("assessment.html"), ReportGenerator.html(model(false)));
    }
}
