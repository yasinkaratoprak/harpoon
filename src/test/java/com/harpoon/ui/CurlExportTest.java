package com.harpoon.ui;

import com.harpoon.core.CurlCommandParser;
import com.harpoon.core.Entry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** "Copy as cURL" must send the captured request: curl gives '@', '[]', '{}', dot segments and HEAD a meaning of its own. */
class CurlExportTest {

    /** Escapes in capitals: newer curl versions write %2e as %2E, which is the same path. */
    private static final String ODD_PATH = "/a/../b/./%2E%2E/{x,y}[1-3]?q[]=1&r={z}";

    private static Entry entry(int port, String method, String path, String headers, String body) {
        String wire = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers
                + (body.isEmpty() ? "" : "Content-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n")
                + "\r\n" + body;
        return new Entry(1, 0, false, "127.0.0.1", port, method, path, 0, wire.getBytes(StandardCharsets.UTF_8), null, 0);
    }

    private static Entry withoutRequest(int port, String path) {
        return new Entry(1, 0, false, "127.0.0.1", port, "GET", path, 0, null, null, 0);
    }

    @Test
    void textBodyStartingWithAtIsNotAFileName() {
        String curl = Ui.toCurl(entry(80, "POST", "/", "Content-Type: text/plain\r\n", "@secret.txt"));

        assertTrue(curl.contains("--data-raw '@secret.txt'"), curl);
        assertFalse(curl.contains("--data-binary"), curl);
        assertEquals("@secret.txt", new String(CurlCommandParser.parse(curl).body(), StandardCharsets.UTF_8));
    }

    @Test
    void urlIsNeitherExpandedNorNormalisedInBothForms() {
        for (Entry e : List.of(entry(80, "GET", ODD_PATH, "", ""), withoutRequest(80, ODD_PATH))) {
            String curl = Ui.toCurl(e);
            assertTrue(curl.startsWith("curl -i -s -k -g --path-as-is "), curl);
            CurlCommandParser.Parsed imported = CurlCommandParser.parse(curl);
            assertEquals(ODD_PATH, imported.path());
            assertTrue(imported.ignoredFlags().isEmpty(), imported.ignoredMessage());
        }
    }

    @Test
    void headIsAskedForWithDashI() {
        String curl = Ui.toCurl(entry(80, "HEAD", "/x", "", ""));

        assertTrue(curl.contains(" -I "), curl);
        assertFalse(curl.contains("-X"), curl);
        assertEquals("HEAD", CurlCommandParser.parse(curl).method());
        // curl refuses -I together with a body
        String withBody = Ui.toCurl(entry(80, "HEAD", "/x", "", "a"));
        assertTrue(withBody.contains("-X 'HEAD'"), withBody);
        assertEquals("HEAD", CurlCommandParser.parse(withBody).method());
    }

    @Test
    void emptyHeaderIsKeptAndAHeaderNamedLikeAFileIsLeftOut() {
        String curl = Ui.toCurl(entry(80, "GET", "/", "X-Empty:\r\n@secret.txt: $(id)\r\nX-Last: 1;\r\n", ""));

        assertTrue(curl.contains("-H 'X-Empty;'"), curl);
        assertTrue(curl.contains("-H 'X-Last: 1;'"), curl);
        assertFalse(curl.contains("secret.txt") || curl.contains("$(id)"), curl);
        assertTrue(curl.startsWith("# NOTE"), curl);
        CurlCommandParser.Parsed imported = CurlCommandParser.parse(curl);
        assertTrue(new String(imported.request(), StandardCharsets.UTF_8).contains("X-Empty: \r\nX-Last: 1;\r\n"),
                new String(imported.request(), StandardCharsets.UTF_8));
    }

    @Test
    void bodyWithoutContentTypeGetsNone() {
        CurlCommandParser.Parsed imported = CurlCommandParser.parse(Ui.toCurl(entry(80, "POST", "/", "", "a=1")));

        assertEquals("a=1", new String(imported.body(), StandardCharsets.UTF_8));
        assertTrue(imported.headers().stream().noneMatch(h -> h.name().equalsIgnoreCase("Content-Type")),
                imported.headers().toString());
    }

    @Test
    void commentLinesBeforeTheCommandAreSkipped() {
        assertEquals("/x", CurlCommandParser.parse("# a\n".repeat(90_000) + "curl http://app.test/x").path());
        // A binary body is a file the import never reads: it says so instead of "must start with curl".
        String binary = Ui.toCurl(entry(80, "POST", "/", "", "a\0b"));
        assertTrue(binary.contains("--data-binary @body.bin"), binary);
        assertTrue(assertThrows(IllegalArgumentException.class, () -> CurlCommandParser.parse(binary))
                .getMessage().contains("File input for --data-binary"));
    }

    @Test
    void realCurlSendsTheCapturedRequest(@TempDir Path dir) throws Exception {
        assumeTrue(curlWorks(), "sh or curl is not available");
        Files.writeString(dir.resolve("secret.txt"), "LOCAL FILE");

        String post = received(dir, port -> entry(port, "POST", ODD_PATH, "X-Empty:\r\n@secret.txt: 1\r\n", "@secret.txt"));
        assertTrue(post.startsWith("POST " + ODD_PATH + " HTTP/1.1\r\n"), post);
        assertTrue(post.contains("\r\nX-Empty:"), post);
        assertTrue(post.endsWith("\r\n\r\n@secret.txt"), post);
        assertFalse(post.contains("LOCAL FILE") || post.toLowerCase().contains("content-type"), post);

        String lines = received(dir, port -> entry(port, "PUT", "/", "Content-Type: text/plain\r\n", "it's\r\nline 2\n"));
        // The sh that comes with Git for Windows drops CR from the command itself.
        String lineBreak = System.getProperty("os.name").startsWith("Windows") ? "\n" : "\r\n";
        assertTrue(lines.endsWith("\r\n\r\nit's" + lineBreak + "line 2\n"), lines);

        assertTrue(received(dir, port -> withoutRequest(port, ODD_PATH)).startsWith("GET " + ODD_PATH + " HTTP/1.1\r\n"));
        // The server keeps the connection open, so a curl that waits for a body never ends.
        assertTrue(received(dir, port -> entry(port, "HEAD", "/x", "", "")).startsWith("HEAD /x HTTP/1.1\r\n"));
    }

    private interface EntryAt {
        Entry at(int port);
    }

    /** Runs the generated command in {@code dir} against a one-request server on 127.0.0.1 and returns what arrived. */
    private static String received(Path dir, EntryAt request) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(10_000);
            CompletableFuture<Void> done = new CompletableFuture<>();
            CompletableFuture<String> wire = new CompletableFuture<>();
            Thread.ofVirtual().start(() -> serveOne(server, wire, done));
            String command = Ui.toCurl(request.at(server.getLocalPort()));
            ProcessBuilder builder = new ProcessBuilder("sh", "-c", command).directory(dir.toFile())
                    .redirectErrorStream(true).redirectOutput(dir.resolve("out.txt").toFile());
            // No ~/.curlrc and no proxy of the machine that runs the test.
            builder.environment().keySet().removeIf(k -> k.toLowerCase().endsWith("_proxy"));
            builder.environment().put("HOME", dir.toString());
            builder.environment().put("CURL_HOME", dir.toString());
            Process curl = builder.start();
            try {
                assertTrue(curl.waitFor(10, TimeUnit.SECONDS), "curl did not end: " + command);
                assertEquals(0, curl.exitValue(), command);
                return wire.get(10, TimeUnit.SECONDS);
            } finally {
                curl.destroyForcibly();
                done.complete(null);
            }
        }
    }

    /** Answers one request and keeps its connection open until {@code done}. */
    private static void serveOne(ServerSocket server, CompletableFuture<String> wire, CompletableFuture<Void> done) {
        try (Socket socket = server.accept()) {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream read = new ByteArrayOutputStream();
            String text = "";
            while (!text.contains("\r\n\r\n")) {
                int b = in.read();
                if (b < 0) {
                    break;
                }
                read.write(b);
                text = read.toString(StandardCharsets.UTF_8);
            }
            for (String line : text.split("\r\n")) {
                if (line.toLowerCase().startsWith("content-length:")) {
                    read.write(in.readNBytes(Integer.parseInt(line.substring(15).trim())));
                }
            }
            socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
                    + (text.startsWith("HEAD ") ? "" : "hello")).getBytes(StandardCharsets.UTF_8));
            socket.getOutputStream().flush();
            wire.complete(read.toString(StandardCharsets.UTF_8));
            done.join();
        } catch (IOException e) {
            wire.completeExceptionally(e);
        }
    }

    private static boolean curlWorks() {
        try {
            Process p = new ProcessBuilder("sh", "-c", "curl --version").redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            return p.waitFor(10, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
