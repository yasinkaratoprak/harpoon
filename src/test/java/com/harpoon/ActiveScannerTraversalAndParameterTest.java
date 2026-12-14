package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import com.harpoon.core.Upstream;
import com.sun.net.httpserver.HttpServer;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** QA taraması, Alan 5: ActiveScanner'ın dizin-gezinme imzası, hata-sayfası yanlış-pozitifi ve tekrar eden parametre düzeltmeleri. */
class ActiveScannerTraversalAndParameterTest {

    private HttpServer server;
    private MultiThreadIoEventLoopGroup group;
    private Upstream upstream;
    private int port;
    private final List<String> dupQueries = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        // /file: gezinme dizisi gelirse sistem dosyası içeriği döner
        server.createContext("/file", ex -> {
            String q = ex.getRequestURI().getRawQuery();
            respond(ex, 200, q != null && q.contains("..") ? "root:x:0:0:root:/root:/bin/bash" : "hello");
        });
        // /missing: gezinme dizisi gelirse sıradan bir 404 hata sayfası döner
        server.createContext("/missing", ex -> {
            String q = ex.getRequestURI().getRawQuery();
            if (q != null && q.contains("..")) {
                respond(ex, 404, "<html>page that was never here, at all, ever</html>");
            } else {
                respond(ex, 200, "hello");
            }
        });
        server.createContext("/dup", ex -> {
            dupQueries.add(String.valueOf(ex.getRequestURI().getRawQuery()));
            respond(ex, 200, "ok");
        });
        server.start();
        port = server.getAddress().getPort();
        group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        upstream = new Upstream(group);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        group.shutdownGracefully();
    }

    @Test
    void systemFileContentAfterTraversalIsReportedAsHighSeverity() throws Exception {
        List<Issue> issues = scan("/file?name=report.txt");
        assertTrue(issues.stream().anyMatch(i -> i.title().startsWith("Directory traversal indicator")
                        && i.severity() == Severity.HIGH),
                "expected a HIGH traversal finding: " + issues);
    }

    @Test
    void ordinaryErrorPageAfterTraversalIsNotAFalsePositive() throws Exception {
        List<Issue> issues = scan("/missing?name=report.txt");
        assertFalse(issues.stream().anyMatch(i -> i.title().toLowerCase().contains("directory traversal")),
                "a plain 404 must not be reported as traversal: " + issues);
    }

    @Test
    void duplicateParametersWithSameNameAndValueAreProbedIndividually() throws Exception {
        scan("/dup?tag=1&tag=1");
        boolean firstProbed = dupQueries.stream().anyMatch(q -> q.matches("tag=1(%27|').*&tag=1"));
        boolean secondProbed = dupQueries.stream().anyMatch(q -> q.matches("tag=1&tag=1(%27|').*"));
        assertTrue(firstProbed, "first occurrence never probed on its own: " + dupQueries);
        assertTrue(secondProbed, "second occurrence never probed on its own: " + dupQueries);
    }

    @Test
    void aValueTheBrowserLeftUnencodedIsStillProbed() throws Exception {
        // Browsers send ':' '/' and '?' inside a query value as they are. The scanner used to look for the value in
        // its own percent-encoded form only, found nothing, and skipped every check for the parameter without a word.
        String original = "page=http://127.0.0.1/index.php&next=info.php?id=1";
        scan("/dup?" + original);
        assertTrue(dupQueries.stream().anyMatch(q -> q.matches("page=mzk[0-9a-f]+&next=info\\.php\\?id=1")),
                "the unencoded URL value was never replaced by a probe: " + dupQueries);
        assertTrue(dupQueries.stream().anyMatch(q -> q.matches("page=http://127\\.0\\.0\\.1/index\\.php&next=mzk[0-9a-f]+")),
                "the unencoded value with a '?' was never replaced by a probe: " + dupQueries);
        assertTrue(dupQueries.stream().filter(q -> !q.equals(original)).count() >= 6,
                "both parameters get their checks, not just the record-level ones: " + dupQueries);
    }

    private List<Issue> scan(String pathAndQuery) throws Exception {
        Scope scope = new Scope();
        scope.add("127.0.0.1");
        ActiveScanner scanner = new ActiveScanner(upstream, scope);
        byte[] req = ("GET " + pathAndQuery + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(1, System.currentTimeMillis(), false, "127.0.0.1", port,
                "GET", pathAndQuery, 0, req, null, 0);
        return scanner.scan(entry).get(60, TimeUnit.SECONDS);
    }

    private static void respond(com.sun.net.httpserver.HttpExchange ex, int status, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
