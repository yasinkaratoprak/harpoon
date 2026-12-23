package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import com.harpoon.core.Upstream;
import com.harpoon.core.scan.ScanControl;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** False positives and false negatives of the active scanner, each against a small local application. */
class ActiveScannerAccuracyTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private int port;
    private final List<String> queries = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    // ---- reflection: what the page does with markup characters decides how serious it is ----

    @Test
    void aReflectionThatIsNotEncodedIsMedium() throws Exception {
        page("/raw", "text/html", q -> "<p>You searched for " + q + "</p>");
        Issue i = reflection(scan("/raw?q=shoes"));
        assertEquals(Severity.MEDIUM, i.severity(), i.detail());
        assertTrue(i.evidence().stream().anyMatch(e -> e.label().equals("markup probe")), i.evidence().toString());
    }

    @Test
    void anEncodedReflectionIsOnlyLow() throws Exception {
        page("/enc", "text/html", q -> "<p>You searched for " + escape(q) + "</p>"
                + "<input name=\"q\" value=\"" + escape(q) + "\">");
        Issue i = reflection(scan("/enc?q=shoes"));
        assertEquals(Severity.LOW, i.severity(), i.detail());
    }

    @Test
    void theContextDecidesWhetherAQuoteMatters() throws Exception {
        page("/attr", "text/html", q -> "<input value=\"" + q.replace("<", "&lt;").replace(">", "&gt;") + "\">");
        assertEquals(Severity.MEDIUM, reflection(scan("/attr?q=shoes")).severity(), "the attribute can be closed");
        page("/text", "text/html", q -> "<p class=\"r\">" + q.replace("<", "&lt;").replace(">", "&gt;") + "</p>");
        assertEquals(Severity.LOW, reflection(scan("/text?q=shoes")).severity(), "a quote is harmless between tags");
        page("/href", "text/html", q -> "<a href=\"" + escape(q) + "\">back</a>");
        assertEquals(Severity.MEDIUM, reflection(scan("/href?q=shoes")).severity(), "javascript: needs no quote");
    }

    @Test
    void aReflectionInAJsonAnswerIsOnlyLow() throws Exception {
        page("/json", "application/json", q -> "{\"q\":\"" + q.replace("\"", "\\\"") + "\"}");
        Issue i = reflection(scan("/json?q=shoes"));
        assertEquals(Severity.LOW, i.severity(), i.detail());
        assertTrue(i.detail().contains("application/json"), i.detail());
    }

    @Test
    void anEncodedReflectionInsideALinkAddressIsOnlyLow() throws Exception {
        page("/pager", "text/html", q -> "<a href=\"/pager?q=" + URLEncoder.encode(q, StandardCharsets.UTF_8)
                + "&amp;page=2\">next</a>");
        assertEquals(Severity.LOW, reflection(scan("/pager?q=shoes")).severity(), "the '=' belongs to the address");
        page("/data", "text/html", q -> "<div data-href=\"" + escape(q) + "\">x</div>");
        assertEquals(Severity.LOW, reflection(scan("/data?q=shoes")).severity(), "data-href is not followed");
        page("/comment", "text/html", q -> "<!-- q=\"" + q.replace("<", "").replace(">", "") + "\" -->");
        assertEquals(Severity.LOW, reflection(scan("/comment?q=shoes")).severity(), "a quote does not end a comment");
    }

    @Test
    void aReflectionThatIsScriptCodeOrLeavesItsStringIsMedium() throws Exception {
        page("/code", "text/html", q -> "<script>var a = 'x', q = " + escape(q) + ";</script>");
        assertEquals(Severity.MEDIUM, reflection(scan("/code?q=1")).severity(), "outside a string no quote is needed");
        page("/string", "text/html", q -> "<script>load('/api?q=" + q.replace("<", "") + "');</script>");
        assertEquals(Severity.MEDIUM, reflection(scan("/string?q=1")).severity(), "the string can be closed");
        page("/escaped", "text/html", q -> "<script>load('/api?q=" + q.replace("'", "\\'").replace("\"", "\\\"")
                .replace("<", "") + "');</script>");
        assertEquals(Severity.LOW, reflection(scan("/escaped?q=1")).severity(), "both quotes are escaped");
        page("/handler", "text/html", q -> "<a onclick=\"go('" + escape(q) + "')\">x</a>");
        assertEquals(Severity.MEDIUM, reflection(scan("/handler?q=1")).severity(),
                "the browser decodes &#39; before it runs the handler");
    }

    @Test
    void aCachedPageIsStillScanned() throws Exception {
        server.createContext("/cached", ex -> {
            if (ex.getRequestHeaders().containsKey("If-Modified-Since")) {
                ex.sendResponseHeaders(304, -1);
                ex.close();
                return;
            }
            String q = URLDecoder.decode(ex.getRequestURI().getRawQuery().substring(2), StandardCharsets.UTF_8);
            respond(ex, "text/html", "<p>" + q + "</p>");
        });
        assertEquals(Severity.MEDIUM, reflection(scan("/cached?q=shoes",
                "If-Modified-Since: Wed, 21 Oct 2026 07:28:00 GMT\r\n")).severity());
    }

    // ---- database errors ----

    @Test
    void databaseErrorsOfMoreEnginesAreRecognised() throws Exception {
        List<String> errors = List.of(
                "sqlite3.OperationalError: unrecognized token: \"1'\"",
                "java.sql.SQLSyntaxErrorException: ORA-00907: missing right parenthesis",
                "org.h2.jdbc.JdbcSQLSyntaxErrorException: Syntax error in SQL statement",
                "[Microsoft][ODBC Microsoft Access Driver] Syntax error in string in query expression 'id=1''",
                "org.hibernate.exception.SQLGrammarException: could not extract ResultSet");
        for (int i = 0; i < errors.size(); i++) {
            String error = errors.get(i);
            page("/sql" + i, "text/html", q -> q.contains("'") ? escape(error) : "item");
            List<Issue> issues = scan("/sql" + i + "?q=1");
            assertTrue(issues.stream().anyMatch(ActiveScannerAccuracyTest::sqlError), error + ": " + issues);
        }
    }

    @Test
    void aPageThatOnlyMentionsSqlIsNotADatabaseError() throws Exception {
        page("/help", "text/html", q -> q.equals("1") ? "item" : "Not found. Popular: <a href=\"/docs\">SQL syntax guide</a>");
        assertTrue(scan("/help?q=1").stream().noneMatch(ActiveScannerAccuracyTest::sqlError),
                "every unknown value shows that link");
        AtomicInteger views = new AtomicInteger();
        page("/news", "text/html", q -> views.incrementAndGet() % 2 == 0 ? "How to fix 'incorrect syntax near'" : "Hats");
        assertTrue(scan("/news?q=1").stream().noneMatch(ActiveScannerAccuracyTest::sqlError),
                "the headline changes on every view");
    }

    @Test
    void aSortColumnThatFailsDifferentlyForAnyUnknownNameIsStillReported() throws Exception {
        page("/sorted", "text/html", q -> q.equals("name") ? "list" : q.contains("'")
                ? "SQLSTATE[42601]: Syntax error: 7 ERROR: unterminated quoted string" : "SQLSTATE[42703]: Undefined column: " + q);
        List<Issue> issues = scan("/sorted?q=name");
        assertTrue(issues.stream().anyMatch(ActiveScannerAccuracyTest::sqlError), issues.toString());
    }

    // ---- directory traversal ----

    @Test
    void aFileReadOutsideTheDirectoryIsFound() throws Exception {
        // A download script that joins the value to its folder: it serves /etc/passwd only when asked for it.
        page("/download", "text/plain", q -> q.startsWith("../") && q.endsWith("/etc/passwd")
                ? "root:x:0:0:root:/root:/bin/sh\n" : q.equals("report.pdf") ? "the report" : "no such file");
        List<Issue> issues = scan("/download?q=report.pdf");
        assertTrue(issues.stream().anyMatch(i -> i.title().equals("Directory traversal indicator: q")
                && i.severity() == Severity.HIGH), issues.toString());
    }

    @Test
    void aPageThatTreatsAnyUnknownValueTheSameIsNotTraversal() throws Exception {
        // Anything that is not a known section falls back to an empty list, with status 200.
        page("/articles", "text/html", q -> q.equals("news/today")
                ? "<ul>" + "<li>article</li>".repeat(20) + "</ul>" : "<ul></ul>");
        List<Issue> issues = scan("/articles?q=news/today");
        assertTrue(issues.stream().noneMatch(i -> i.title().toLowerCase(Locale.ROOT).contains("directory traversal")),
                issues.toString());
    }

    @Test
    void aDirectoryListingReachedOnlyByTraversalIsStillReported() throws Exception {
        page("/browse", "text/html", q -> q.startsWith("../../") ? "<pre>" + "bin etc home ".repeat(20) + "</pre>"
                : "<pre>a.txt</pre>");
        List<Issue> issues = scan("/browse?q=docs/");
        assertTrue(issues.stream().anyMatch(i -> i.title().startsWith("Possible directory traversal")), issues.toString());
    }

    @Test
    void aBlockPageForDotDotIsNotTraversal() throws Exception {
        page("/waf", "text/html", q -> q.contains("../") ? "Your request was stopped by the firewall. ".repeat(5)
                : q.equals("report.pdf") ? "the report" : "none");
        List<Issue> issues = scan("/waf?q=report.pdf");
        assertTrue(issues.stream().noneMatch(i -> i.title().contains("irectory traversal")), issues.toString());
    }

    @Test
    void traversalIsFoundBehindCommonFilters() throws Exception {
        String passwd = "root:x:0:0:root:/root:/bin/sh\n";
        page("/absolute", "text/plain", q -> q.equals("/etc/passwd") ? passwd : "none");
        page("/stripped", "text/plain", q -> q.replace("../", "").matches("(\\.\\./){4,}etc/passwd") ? passwd : "none");
        page("/prefix", "text/plain", q -> q.matches("images/(\\.\\./){4,}etc/passwd") ? passwd : "none");
        page("/bsd", "text/plain", q -> q.matches("(\\.\\./){4,}etc/passwd") ? "root:*:0:0:System Administrator:" : "none");
        for (String target : List.of("/absolute?q=a.txt", "/stripped?q=a.txt", "/prefix?q=images/a.png", "/bsd?q=a.txt")) {
            List<Issue> issues = scan(target);
            assertTrue(issues.stream().anyMatch(i -> i.title().equals("Directory traversal indicator: q")), target + ": " + issues);
        }
    }

    // ---- open redirect ----

    @Test
    void aRedirectThatOnlyTakesASchemeRelativeAddressIsFound() throws Exception {
        location("/local", 302, q -> q.startsWith("/") ? q : "/");
        assertTrue(scan("/local?q=/home").stream().anyMatch(i -> i.title().equals("Open redirect: q")));
    }

    @Test
    void aLocationWithoutARedirectStatusIsNotARedirect() throws Exception {
        location("/created", 201, q -> q);
        List<Issue> issues = scan("/created?q=http://a.example/");
        assertTrue(issues.stream().noneMatch(i -> i.title().startsWith("Open redirect")), issues.toString());
    }

    // ---- which parameter is probed ----

    @Test
    void aProbeGoesIntoItsOwnParameterEvenWhenAnotherNameEndsTheSame() throws Exception {
        page("/item", "text/html", q -> "ok");
        // %31 is "1" written in a form the scanner would not write itself, so the value is not found as text.
        scan("/item?xid=1&id=%31");
        assertEquals(1, queries.stream().filter(q -> q.matches("xid=1&id=mzk[0-9a-f]+")).count() / 2,
                "id must get its own reflection pair: " + queries);
        assertEquals(1, queries.stream().filter(q -> q.matches("xid=mzk[0-9a-f]+&id=%31")).count() / 2,
                "xid must not receive the probes meant for id: " + queries);
    }

    // ---- helpers ----

    private void page(String path, String type, UnaryOperator<String> body) {
        server.createContext(path, ex -> {
            String raw = ex.getRequestURI().getRawQuery();
            queries.add(String.valueOf(raw));
            String q = raw == null || !raw.startsWith("q=") ? "" : URLDecoder.decode(raw.substring(2), StandardCharsets.UTF_8);
            respond(ex, type, body.apply(q));
        });
    }

    private void location(String path, int status, UnaryOperator<String> location) {
        server.createContext(path, ex -> {
            ex.getResponseHeaders().set("Location", location.apply(
                    URLDecoder.decode(ex.getRequestURI().getRawQuery().substring(2), StandardCharsets.UTF_8)));
            ex.sendResponseHeaders(status, -1);
            ex.close();
        });
    }

    private static boolean sqlError(Issue issue) {
        return issue.title().startsWith("Error-based injection indicator");
    }

    private static Issue reflection(List<Issue> issues) {
        return issues.stream().filter(i -> i.title().equals("Reflected parameter: q")).findFirst()
                .orElseThrow(() -> new AssertionError("expected a reflection finding: " + issues));
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private List<Issue> scan(String target) throws Exception {
        return scan(target, "");
    }

    private List<Issue> scan(String target, String headers) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        byte[] req = ("GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers + "Connection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, 0, false, "127.0.0.1", port, "GET", target, 200, req, null, 0);
        return new ActiveScanner(new Upstream(group), scope)
                .scanBlocking(entry, ScanControl.politeDelay(0), List.of("GET"), 0);
    }

    private static void respond(HttpExchange ex, String type, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(200, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
