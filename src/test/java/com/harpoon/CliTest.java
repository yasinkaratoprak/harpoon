package com.harpoon;

import com.harpoon.cli.Cli;
import com.harpoon.core.Entry;
import com.harpoon.interop.HarExporter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The headless CLI: deterministic exit codes, NDJSON output, a run against a local server, and no JavaFX on the path. */
class CliTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) {
        return Cli.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String stdout() {
        return out.toString(StandardCharsets.UTF_8);
    }

    // ---- exit codes ----

    @Test
    void dryRunPrintsResolvedPlanAndExitsZero(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"scope", "rules":["127.0.0.1"] }, { "type":"wait", "ms":0 } ] }
                """);
        assertEquals(0, run("run", "--plan", plan.toString(), "--dry-run"));
        assertTrue(stdout().contains("\"plan.resolved\""), stdout());
    }

    @Test
    void usageErrorsExitTwo(@TempDir Path dir) {
        assertEquals(2, run("run", "--project", dir.toString()), "missing --plan");
        assertEquals(2, run("run", "--bogus"), "unknown option");
        assertEquals(2, run("frobnicate"), "unknown command");
    }

    @Test
    void malformedPlanExitsTwo(@TempDir Path dir) throws Exception {
        Path plan = dir.resolve("broken.json");
        Files.writeString(plan, "{ not json");
        assertEquals(2, run("run", "--plan", plan.toString(), "--temp-project"));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("plan error"), err.toString());
    }

    @Test
    void runtimeErrorExitsThree(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"import", "format":"har", "file":"/no/such/file.har" } ] }
                """);
        assertEquals(3, run("run", "--plan", plan.toString(), "--temp-project"));
    }

    @Test
    void failOnRaisesExitOneAndWritesArtifact(@TempDir Path dir) throws Exception {
        // An HTML response with no security headers -> passive scan reports a medium "Missing CSP" finding.
        Path har = dir.resolve("traffic.har");
        Entry e = new Entry(1, System.currentTimeMillis(), false, "example.test", 80, "GET", "/page", 200,
                ("GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1),
                ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\n<html>hi</html>")
                        .getBytes(StandardCharsets.ISO_8859_1), 3);
        Files.writeString(har, HarExporter.export(List.of(e), false));
        Path plan = writePlan(dir, """
                { "failOn":"medium", "steps": [
                    { "type":"scope", "rules":["example.test"] },
                    { "type":"import", "format":"har", "file":"%s" },
                    { "type":"passive-scan" },
                    { "type":"export", "format":"json", "file":"issues.json" } ] }
                """.formatted(har.toString().replace("\\", "\\\\")));

        Path project = dir.resolve("project");
        assertEquals(1, run("run", "--plan", plan.toString(), "--project", project.toString()));
        assertTrue(stdout().contains("\"exit\":1"), stdout());
        assertTrue(Files.exists(project.resolve("issues.json")), "the export artifact must be written");
        assertTrue(Files.size(project.resolve("issues.json")) > 2, "the artifact has findings");

        // Same run without a fail-on threshold exits 0.
        out.reset();
        Path plan2 = writePlan(dir, """
                { "steps": [
                    { "type":"import", "format":"har", "file":"%s" },
                    { "type":"passive-scan" },
                    { "type":"export", "format":"json", "file":"issues.json" } ] }
                """.formatted(har.toString().replace("\\", "\\\\")));
        assertEquals(0, run("run", "--plan", plan2.toString(), "--temp-project"));
    }

    @Test
    void runsATinyPlanAgainstALocalServer(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> respond(ex, "<html><body>home</body></html>"));
        server.start();
        int port = server.getAddress().getPort();
        try {
            Path plan = writePlan(dir, """
                    { "requestBudget": 50, "steps": [
                        { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"crawl", "url":"http://127.0.0.1:%d/", "maxPages":3, "maxDepth":1 },
                        { "type":"active-scan", "profile":"safe-active" },
                        { "type":"passive-scan" },
                        { "type":"export", "format":"sarif", "file":"out.sarif" } ] }
                    """.formatted(port));
            Path project = dir.resolve("proj");
            assertEquals(0, run("run", "--plan", plan.toString(), "--project", project.toString()));
            assertTrue(stdout().contains("\"plan.end\""), stdout());
            assertTrue(Files.exists(project.resolve("out.sarif")), "SARIF artifact written");
        } finally {
            server.stop(0);
        }
    }

    /** The app never requests logout URLs under this profile; the CLI used to, which ends the session it scans with. */
    @Test
    void theAuthenticatedProfileSkipsLogoutAndADeadTargetIsReported(@TempDir Path dir) throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            seen.add(ex.getRequestURI().getPath());
            if (ex.getRequestURI().getPath().equals("/dead")) {
                ex.close();     // hangs up without an answer
                return;
            }
            respond(ex, "<html>ok</html>");
        });
        server.start();
        int port = server.getAddress().getPort();
        try {
            List<Entry> entries = new java.util.ArrayList<>();
            for (String path : List.of("/dead", "/logout", "/home")) {
                entries.add(new Entry(1, 0, false, "127.0.0.1", port, "GET", path, 200,
                        ("GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1),
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 1));
            }
            Path har = dir.resolve("traffic.har");
            Files.writeString(har, HarExporter.export(entries, false));
            Path plan = writePlan(dir, """
                    { "steps": [ { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"import", "format":"har", "file":"%s" },
                        { "type":"active-scan", "profile":"authenticated" } ] }
                    """.formatted(har.toString().replace("\\", "\\\\")));
            assertEquals(0, run("run", "--plan", plan.toString(), "--temp-project"));
            assertFalse(seen.contains("/logout"), seen.toString());
            assertTrue(seen.contains("/home"), "a dead target does not end the step: " + seen);
            assertTrue(stdout().contains("1 request(s) not scanned"), stdout());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void customChecksRunInThePlanStepsThatAskForThem(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> respond(ex, "<html>Build 7 internal " + ex.getRequestURI().getRawQuery()));
        server.start();
        int port = server.getAddress().getPort();
        try {
            Path project = dir.resolve("p");
            Files.createDirectories(project.resolve("checks"));
            Files.writeString(project.resolve("checks/banner.hcheck.json"), """
                    { "format":1, "id":"build-banner", "name":"Build banner", "severity":"info", "type":"passive",
                      "safe":true, "passive": { "match": { "word":"Build 7 internal" } } }""");
            Files.writeString(project.resolve("checks/broken.hcheck.json"), "{ nope");
            String steps = """
                    { "steps": [ { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"crawl", "url":"http://127.0.0.1:%d/", "maxPages":1, "maxDepth":0 },
                        { "type":"passive-scan"%s } ] }""";
            assertEquals(0, run("run", "--plan", writePlan(dir, steps.formatted(port, "")).toString(),
                    "--project", project.toString()));
            assertFalse(stdout().contains("Build banner"), stdout());

            assertEquals(0, run("run", "--plan", writePlan(dir, steps.formatted(port, ", \"customChecks\":true")).toString(),
                    "--project", project.toString()));
            assertTrue(stdout().contains("Build banner"), stdout());
            assertTrue(stdout().contains("custom check not loaded: broken.hcheck.json"), stdout());

            assertEquals(2, run("run", "--plan", writePlan(dir, steps.formatted(port, ", \"customChecks\":\"yes\"")).toString(),
                    "--project", project.toString()), "a string is a plan error, not a silent default");
        } finally {
            server.stop(0);
        }
    }

    // ---- a termination signal still writes partial artifacts (item 1) ----

    @Test
    void sigtermWritesPartialArtifactAndEmitsPlanEnd(@TempDir Path dir) throws Exception {
        // Windows has no SIGTERM: Process.destroy() there is TerminateProcess, which runs no shutdown hooks,
        // so the behaviour under test (hooks writing the partial artifact) cannot happen on that platform.
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name", "").startsWith("Windows"),
                "needs a POSIX signal; Windows terminates the process without running shutdown hooks");
        // A slow server with many links so the crawl is still running when the signal arrives.
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            try {
                Thread.sleep(150);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            StringBuilder html = new StringBuilder("<html><body>");
            for (int i = 0; i < 40; i++) {
                html.append("<a href=\"/a").append(i).append("\">l").append(i).append("</a>");
            }
            respond(ex, html.append("</body></html>").toString());
        });
        server.start();
        int port = server.getAddress().getPort();
        Process p = null;
        try {
            Path project = dir.resolve("proj");
            Path plan = writePlan(dir, """
                    { "steps": [
                        { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"crawl", "url":"http://127.0.0.1:%d/", "maxPages":40, "maxDepth":2 },
                        { "type":"passive-scan" },
                        { "type":"export", "format":"json", "file":"issues.json" } ] }
                    """.formatted(port));
            Path outFile = dir.resolve("cli-out.ndjson");
            Path errFile = dir.resolve("cli-err.log");
            String javaBin = System.getProperty("java.home") + "/bin/java";
            ProcessBuilder pb = new ProcessBuilder(javaBin, "-cp", System.getProperty("java.class.path"),
                    "com.harpoon.cli.Main", "run", "--plan", plan.toString(), "--project", project.toString());
            pb.redirectOutput(outFile.toFile());
            pb.redirectError(errFile.toFile());
            p = pb.start();

            // Wait until the crawl step is underway, then let a few pages go so we interrupt mid-crawl.
            long deadline = System.currentTimeMillis() + 20_000;
            while (System.currentTimeMillis() < deadline && !fileContains(outFile, "\"type\":\"crawl\"")) {
                Thread.sleep(50);
            }
            assertTrue(fileContains(outFile, "\"type\":\"crawl\""),
                    "the crawl step did not start: " + readOrEmpty(outFile));
            Thread.sleep(600);

            p.destroy();   // SIGTERM on Unix: runs the JVM shutdown hooks exactly like a real SIGINT
            assertTrue(p.waitFor(30, TimeUnit.SECONDS), "the CLI did not exit after SIGTERM");
            assertEquals(3, p.exitValue(), "the documented exit code of a cancelled run");

            String stdout = Files.readString(outFile);
            assertTrue(stdout.contains("\"plan.end\""), "plan.end must still be emitted: " + stdout);
            assertTrue(Files.exists(project.resolve("issues.json")),
                    "the export artifact must be written after a signal: " + stdout);
        } finally {
            if (p != null && p.isAlive()) {
                p.destroyForcibly();
            }
            server.stop(0);
        }
    }

    // ---- an Error is a runtime error, not a policy breach ----

    @Test
    void anErrorInAStepExitsThreeWithPlanEnd(@TempDir Path dir) throws Exception {
        Path har = dir.resolve("huge.har");
        // Within the import size limit, but its two million objects do not fit the heap below.
        Files.writeString(har, "{\"log\":[" + "{},".repeat(2_000_000) + "{}]}");
        Path plan = writePlan(dir, "{ \"steps\": [ { \"type\":\"import\", \"format\":\"har\", \"file\":"
                + com.harpoon.core.Json.write(har.toString()) + " } ] }");
        Path outFile = dir.resolve("out.ndjson");
        Process p = new ProcessBuilder(System.getProperty("java.home") + "/bin/java", "-Xmx64m", "-cp",
                System.getProperty("java.class.path"), "com.harpoon.cli.Main", "run", "--plan", plan.toString(),
                "--project", dir.resolve("proj").toString()).redirectOutput(outFile.toFile())
                .redirectError(dir.resolve("err.log").toFile()).start();
        try {
            assertTrue(p.waitFor(120, TimeUnit.SECONDS), "the CLI did not finish");
            assertEquals(3, p.exitValue(), readOrEmpty(outFile) + readOrEmpty(dir.resolve("err.log")));
            assertTrue(readOrEmpty(outFile).contains("\"plan.end\""), readOrEmpty(outFile));
        } finally {
            p.destroyForcibly().waitFor();
        }
    }

    // ---- a crawl can start at a host name with an underscore (Docker Compose services) ----

    @Test
    void crawlStartsAtAHostWithAnUnderscore(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> respond(ex, "<html><body>ok</body></html>"));
        server.start();
        try {
            Path project = Files.createDirectories(dir.resolve("proj"));
            Files.writeString(project.resolve("hosts.txt"), "127.0.0.1 juice_shop\n");
            Path plan = writePlan(dir, """
                    { "steps": [
                        { "type":"scope", "rules":["juice_shop"] },
                        { "type":"crawl", "url":"http://juice_shop:%d/", "maxPages":1, "maxDepth":1 } ] }
                    """.formatted(server.getAddress().getPort()));
            assertEquals(0, run("run", "--plan", plan.toString(), "--project", project.toString()), stdout());
            assertTrue(stdout().contains("crawled 1 page(s) from juice_shop"), stdout());
        } finally {
            server.stop(0);
        }
    }

    // ---- a per-step timeout is scoped to that step (item 2) ----

    @Test
    void stepTimeoutStopsOnlyThatStep(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [
                    { "type":"wait", "ms":2000, "timeoutMs":50 },
                    { "type":"wait", "ms":0 } ] }
                """);
        assertEquals(0, run("run", "--plan", plan.toString(), "--temp-project"), stdout());
        String s = stdout();
        assertTrue(s.contains("\"index\":0,\"type\":\"wait\",\"status\":\"timeout\""),
                "the slow step reports timeout: " + s);
        assertTrue(s.contains("\"index\":1,\"type\":\"wait\",\"status\":\"ok\""),
                "the next step runs normally: " + s);
        assertTrue(s.contains("\"plan.end\"") && s.contains("\"status\":\"ok\"") && s.contains("\"exit\":0"),
                "a timed-out step does not poison the run: " + s);
    }

    // ---- request-budget exhaustion is reported, not silent (item 3) ----

    @Test
    void requestBudgetExhaustionIsReported(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> respond(ex,
                "<html><body><a href=\"/a\">a</a><a href=\"/b\">b</a><a href=\"/c\">c</a>"
                        + "<a href=\"/d\">d</a><a href=\"/e\">e</a></body></html>"));
        server.start();
        int port = server.getAddress().getPort();
        try {
            Path plan = writePlan(dir, """
                    { "requestBudget": 3, "steps": [
                        { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"crawl", "url":"http://127.0.0.1:%d/", "maxPages":20, "maxDepth":2 },
                        { "type":"export", "format":"json", "file":"issues.json" } ] }
                    """.formatted(port));
            Path project = dir.resolve("proj");
            assertEquals(0, run("run", "--plan", plan.toString(), "--project", project.toString()), stdout());
            String s = stdout();
            assertTrue(s.contains("\"type\":\"crawl\",\"status\":\"budget-exhausted\""),
                    "the crawl step shows the budget wall: " + s);
            assertTrue(s.contains("\"budgetExhausted\":true"), "plan.end flags the spent budget: " + s);
            assertTrue(s.contains("\"plan.end\"") && s.contains("\"exit\":0"),
                    "an exhausted budget is reported but is not an error: " + s);
        } finally {
            server.stop(0);
        }
    }

    // ---- the crawl starts at the URL of the plan, with its query ----

    @Test
    void crawlKeepsTheQueryOfItsStartUrl(@TempDir Path dir) throws Exception {
        List<String> requested = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            requested.add(ex.getRequestURI().toString());
            respond(ex, "<html><body>ok</body></html>");
        });
        server.start();
        try {
            Path plan = writePlan(dir, """
                    { "steps": [
                        { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"crawl", "url":"http://127.0.0.1:%d/index.php?page=home&x=%%20", "maxPages":1, "maxDepth":1 } ] }
                    """.formatted(server.getAddress().getPort()));
            assertEquals(0, run("run", "--plan", plan.toString(), "--temp-project"), stdout());
            assertTrue(requested.contains("/index.php?page=home&x=%20"), requested.toString());
        } finally {
            server.stop(0);
        }
    }

    // ---- NDJSON does not depend on the terminal's charset ----

    @Test
    void eventsStayReadableOnAnAsciiTerminal(@TempDir Path dir) throws Exception {
        String name = "\u00e7\u0131kt\u0131.json";
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"export", "format":"json", "file":"%s" } ] }
                """.formatted(name));
        // LC_ALL=C, as in many CI containers
        assertEquals(0, Cli.run(new String[]{"run", "--plan", plan.toString(), "--project", dir.resolve("proj").toString()},
                new PrintStream(out, true, StandardCharsets.US_ASCII), new PrintStream(err, true, StandardCharsets.UTF_8)), stdout());
        assertTrue(stdout().lines().map(line -> com.harpoon.core.Json.parse(line).toString()).anyMatch(e -> e.contains(name)), stdout());
    }

    // ---- the plan is a strict contract (item 4) ----

    @Test
    void strictPlanRejectsNonNumericFields(@TempDir Path dir) throws Exception {
        assertEquals(2, run("run", "--plan", writePlan(dir, """
                { "requestBudget":"lots", "steps":[ { "type":"wait", "ms":0 } ] }
                """).toString(), "--temp-project"), "a non-integer requestBudget is a plan error");
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("plan error"), err.toString());
        assertEquals(2, run("run", "--plan", writePlan(dir, """
                { "requestBudget":-5, "steps":[ { "type":"wait", "ms":0 } ] }
                """).toString(), "--temp-project"), "a negative requestBudget is a plan error");
        assertEquals(2, run("run", "--plan", writePlan(dir, """
                { "steps":[ { "type":"wait", "ms":0, "timeoutMs":"soon" } ] }
                """).toString(), "--temp-project"), "a non-numeric timeoutMs is a plan error");
        assertEquals(2, run("run", "--plan", writePlan(dir, """
                { "steps":[ { "type":"crawl", "url":"http://x/", "maxPages":"many" } ] }
                """).toString(), "--temp-project"), "a non-numeric maxPages is a plan error");
        assertEquals(2, run("run", "--plan", writePlan(dir, """
                { "steps":[ { "type":"wait", "ms":"later" } ] }
                """).toString(), "--temp-project"), "a non-numeric ms is a plan error");
    }

    // ---- a relative export path cannot escape the project (item 5) ----

    @Test
    void strictPlanRejectsUnknownKeysAndBadScopeRules(@TempDir Path dir) throws Exception {
        record Case(String plan, String reason) { }
        for (Case c : List.of(
                new Case("{ \"budget\": 5, \"steps\": [ { \"type\":\"wait\" } ] }", "unknown key \"budget\""),
                new Case("{ \"steps\": [ { \"type\":\"crawl\", \"url\":\"http://127.0.0.1/\", \"maxPage\":1 } ] }",
                        "steps[0]: unknown key \"maxPage\""),
                new Case("{ \"steps\": [ { \"type\":\"action\", \"action\":\"ADD_NOTE\", \"target\": { \"id\":1, \"hots\":\"a\" } } ] }",
                        "steps[0].target: unknown key \"hots\""),
                new Case("{ \"steps\": [ { \"type\":\"scope\", \"rules\":[\"127.0.0.1\", \"bad rule !!\"] } ] }",
                        "steps[0].rules[1]: not a valid scope rule: \"bad rule !!\""),
                new Case("{ \"steps\": [ { \"type\":\"scope\", \"rules\":[5] } ] }", "steps[0].rules[0]"))) {
            err.reset();
            assertEquals(2, run("run", "--plan", writePlan(dir, c.plan()).toString(), "--temp-project"), c.plan());
            assertTrue(err.toString(StandardCharsets.UTF_8).contains(c.reason()), err.toString(StandardCharsets.UTF_8));
        }
        assertEquals("", stdout(), "nothing ran");
    }

    @Test
    void aCrawlThatCannotFetchItsStartPageIsAnError(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", HttpExchange::close);     // hangs up without an answer
        server.start();
        try {
            Path plan = writePlan(dir, """
                    { "steps": [ { "type":"scope", "rules":["127.0.0.1"] },
                                 { "type":"crawl", "url":"http://127.0.0.1:%d/" }, { "type":"wait", "ms":0 } ] }
                    """.formatted(server.getAddress().getPort()));
            assertEquals(3, run("run", "--plan", plan.toString(), "--temp-project"), stdout());
            assertTrue(stdout().contains("The start page could not be fetched: "), stdout());
            assertTrue(stdout().contains("\"index\":2,\"type\":\"wait\",\"status\":\"ok\""), "later steps still run: " + stdout());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void relativeExportPathCannotEscapeProject(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("proj");
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"export", "format":"json", "file":"../escaped.json" } ] }
                """);
        assertEquals(3, run("run", "--plan", plan.toString(), "--project", project.toString()), stdout());
        assertTrue(stdout().contains("escapes the project folder"), stdout());
        assertFalse(Files.exists(dir.resolve("escaped.json")), "nothing may be written outside the project");
    }

    // ---- the throwaway --temp-project folder (with its CA key) is deleted (item 6) ----

    @Test
    void tempProjectFolderIsDeletedAtTheEnd(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"scope", "rules":["127.0.0.1"] }, { "type":"passive-scan" } ] }
                """);
        assertEquals(0, run("run", "--plan", plan.toString(), "--temp-project"), stdout());
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"project\":\"([^\"]+)\"").matcher(stdout());
        assertTrue(m.find(), "plan.start must carry the project path: " + stdout());
        Path temp = Path.of(m.group(1));
        assertFalse(Files.exists(temp), "the throwaway project (holding ca.p12/ca.pass) must be deleted: " + temp);
    }

    // ---- --dry-run shows each step's resolved fields (item 7) ----

    @Test
    void dryRunShowsResolvedStepFields(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [
                    { "type":"crawl", "url":"http://app.test/", "maxPages":7, "maxDepth":2 },
                    { "type":"export", "format":"sarif", "file":"out.sarif" },
                    { "type":"active-scan", "profile":"safe-active" } ] }
                """);
        assertEquals(0, run("run", "--plan", plan.toString(), "--dry-run"));
        String s = stdout();
        assertTrue(s.contains("\"url\":\"http://app.test/\""), s);
        assertTrue(s.contains("\"maxPages\":7") && s.contains("\"maxDepth\":2"), s);
        assertTrue(s.contains("\"format\":\"sarif\"") && s.contains("\"file\":\"out.sarif\""), s);
        assertTrue(s.contains("\"profile\":\"safe-active\""), s);
    }

    // ---- OpenAPI import ----

    private static Path writeOpenApi(Path dir, String servers) throws IOException {
        Path spec = dir.resolve("api.json");
        Files.writeString(spec, """
                { "openapi":"3.0.3", "info":{"title":"t","version":"1"}, %s
                  "paths": {
                    "/items/{id}": { "get": { "parameters":[ {"name":"id","in":"path","required":true,
                                                              "schema":{"type":"integer"},"example":7} ] } },
                    "/items": { "post": { "requestBody": { "content": { "application/json":
                                  { "example": {"name":"x"} } } } } } } }
                """.formatted(servers));
        return spec;
    }

    @Test
    void openApiImportFeedsTheActiveScan(@TempDir Path dir) throws Exception {
        List<String> seen = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            seen.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
            respond(ex, "{}");
        });
        server.start();
        int port = server.getAddress().getPort();
        try {
            Path spec = writeOpenApi(dir, "\"servers\":[{\"url\":\"http://127.0.0.1:%d\"}],".formatted(port));
            Path plan = writePlan(dir, """
                    { "requestBudget": 40, "steps": [
                        { "type":"scope", "rules":["127.0.0.1"] },
                        { "type":"import", "format":"openapi", "file":"%s" },
                        { "type":"active-scan", "profile":"safe-active" } ] }
                    """.formatted(spec.toString().replace("\\", "\\\\")));
            assertEquals(0, run("run", "--plan", plan.toString(), "--temp-project"), stdout());
            assertTrue(stdout().contains("imported 2 operation(s)"), stdout());
            assertTrue(seen.stream().anyMatch(s -> s.startsWith("GET /items/")), seen.toString());
            // safe-active scans only GET/HEAD, so the imported POST must not be sent
            assertFalse(seen.stream().anyMatch(s -> s.startsWith("POST")), seen.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void openApiImportWithoutAnAbsoluteServerNeedsOneInThePlan(@TempDir Path dir) throws Exception {
        Path spec = writeOpenApi(dir, "\"servers\":[{\"url\":\"/v1\"}],");
        String file = spec.toString().replace("\\", "\\\\");
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"import", "format":"openapi", "file":"%s" } ] }
                """.formatted(file));
        assertEquals(3, run("run", "--plan", plan.toString(), "--temp-project"));

        out.reset();
        Path plan2 = writePlan(dir, """
                { "steps": [ { "type":"import", "format":"openapi", "file":"%s", "server":"http://api.test" } ] }
                """.formatted(file));
        assertEquals(0, run("run", "--plan", plan2.toString(), "--temp-project"), stdout());
        assertTrue(stdout().contains("imported 2 operation(s)") && stdout().contains("http://api.test"), stdout());

        out.reset();
        assertEquals(0, run("run", "--plan", plan2.toString(), "--dry-run"));
        assertTrue(stdout().contains("\"server\":\"http://api.test\""), stdout());
    }

    // ---- the CLI path must not load JavaFX ----

    @Test
    void cliPathLoadsNoJavaFxClasses(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"scope", "rules":["127.0.0.1"] }, { "type":"passive-scan" },
                             { "type":"export", "format":"json", "file":"issues.json" } ] }
                """);
        Path log = dir.resolve("classload.log");
        String javaBin = System.getProperty("java.home") + "/bin/java";
        ProcessBuilder pb = new ProcessBuilder(javaBin, "-Xlog:class+load=info:file=" + log,
                "-cp", System.getProperty("java.class.path"), "com.harpoon.cli.Main",
                "run", "--plan", plan.toString(), "--temp-project");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        byte[] ignored = p.getInputStream().readAllBytes();
        assertTrue(p.waitFor(120, TimeUnit.SECONDS), "CLI subprocess did not finish");
        assertEquals(0, p.exitValue(), "a network-free plan should exit 0; output: " + new String(ignored));
        String loaded = Files.readString(log);
        assertFalse(loaded.toLowerCase().contains("javafx"),
                "the CLI path must not load any javafx.* class");
    }

    // ---- helpers ----

    private static Path writePlan(Path dir, String json) throws IOException {
        Path plan = dir.resolve("plan-" + Math.abs(json.hashCode()) + ".json");
        Files.writeString(plan, json);
        return plan;
    }

    private static boolean fileContains(Path file, String needle) throws IOException {
        return readOrEmpty(file).contains(needle);
    }

    private static String readOrEmpty(Path file) throws IOException {
        return Files.exists(file) ? Files.readString(file) : "";
    }

    private static void respond(HttpExchange ex, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html");
        ex.sendResponseHeaders(200, b.length);
        try (var os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
