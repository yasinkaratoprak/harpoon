package com.harpoon.ui;

import com.harpoon.core.Entry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Copy as cURL / Python / JavaScript / PowerShell üreticileri. */
class CodeGeneratorsTest {

    private static final String BODY_TRICKY = "it's \"quoted\" \\ $HOME ${x} ''' \"\"\" ‘smart’ é中\n\tend";

    /** Ham bir istek (Host ve Content-Length dahil) içeren kayıt. */
    private static Entry entry(String method, String path, String extraHeaders, byte[] body) {
        String head = method + " " + path + " HTTP/1.1\r\n"
                + "Host: example.com\r\n"
                + extraHeaders
                + (body.length > 0 ? "Content-Length: " + body.length + "\r\n" : "")
                + "\r\n";
        byte[] headBytes = head.getBytes(StandardCharsets.UTF_8);
        byte[] wire = new byte[headBytes.length + body.length];
        System.arraycopy(headBytes, 0, wire, 0, headBytes.length);
        System.arraycopy(body, 0, wire, headBytes.length, body.length);
        return new Entry(1, 0, true, "example.com", 443, method, path, 0, wire, null, 0);
    }

    private static Entry getEntry(String extraHeaders) {
        return entry("GET", "/api/items?x=1", extraHeaders, new byte[0]);
    }

    private static Entry postJson(String json) {
        return entry("POST", "/api/items", "Content-Type: application/json\r\n",
                json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void simpleGetHasUrlMethodAndNoBody() {
        Entry e = getEntry("Accept: */*\r\n");

        String py = Ui.toPython(e);
        assertTrue(py.contains("url = \"https://example.com/api/items?x=1\"\n"), py);
        assertTrue(py.contains("requests.request(\n    \"GET\", url, headers=headers,"), py);
        assertFalse(py.contains("data="), py);

        String js = Ui.toJavaScript(e);
        assertTrue(js.contains("const url = \"https://example.com/api/items?x=1\";"), js);
        assertTrue(js.contains("method: \"GET\","), js);
        assertFalse(js.contains("body:"), js);

        String ps = Ui.toPowerShell(e);
        assertTrue(ps.contains("$url = 'https://example.com/api/items?x=1'"), ps);
        assertTrue(ps.contains("-Method 'GET'"), ps);
        assertFalse(ps.contains("-Body"), ps);

        String curl = Ui.toCurl(e);
        assertTrue(curl.startsWith("curl -i -s -k -g --path-as-is -X 'GET' 'https://example.com/api/items?x=1'"), curl);
        assertFalse(curl.contains("--data-"), curl);
    }

    @Test
    void postJsonBodyIsRepresentedInEveryGenerator() {
        Entry e = postJson("{\"name\":\"Ada\"}");

        assertTrue(Ui.toPython(e).contains("    data=\"{\\\"name\\\":\\\"Ada\\\"}\","), Ui.toPython(e));
        assertTrue(Ui.toJavaScript(e).contains("body: \"{\\\"name\\\":\\\"Ada\\\"}\","), Ui.toJavaScript(e));
        assertTrue(Ui.toPowerShell(e).contains("-Body '{\"name\":\"Ada\"}'"), Ui.toPowerShell(e));
        assertTrue(Ui.toCurl(e).contains("--data-raw '{\"name\":\"Ada\"}'"), Ui.toCurl(e));
        assertTrue(Ui.toPython(e).contains("\"Content-Type\": \"application/json\""), Ui.toPython(e));
        assertFalse(Ui.toPython(e).contains("Content-Length"), Ui.toPython(e));
    }

    @Test
    void specialCharactersInHeadersAreQuotedPerLanguage() {
        Entry e = getEntry("X-Note: say \"hi\" café\r\n");

        assertTrue(Ui.toPython(e).contains("\"X-Note\": \"say \\\"hi\\\" caf\\u00e9\""), Ui.toPython(e));
        assertTrue(Ui.toJavaScript(e).contains("\"X-Note\": \"say \\\"hi\\\" caf\\u00e9\""), Ui.toJavaScript(e));
        assertTrue(Ui.toPowerShell(e).contains("'X-Note' = 'say \"hi\" café'"), Ui.toPowerShell(e));
        assertTrue(Ui.toCurl(e).contains("-H 'X-Note: say \"hi\" café'"), Ui.toCurl(e));
    }

    @Test
    void bodyWithQuotesBackslashesAndNewlinesIsEscaped() {
        Entry e = postJson(BODY_TRICKY);

        String py = Ui.toPython(e);
        assertTrue(py.contains("\\\\ $HOME"), py);
        assertTrue(py.contains("\\n\\tend"), py);
        assertTrue(py.contains("\\u2018smart\\u2019"), py);

        String js = Ui.toJavaScript(e);
        assertTrue(js.contains("\\u00e9\\u4e2d\\n\\tend"), js);

        String ps = Ui.toPowerShell(e);
        // PowerShell tek tırnaklarda ' ve Unicode tırnaklar iki katına çıkar.
        assertTrue(ps.contains("it''s"), ps);
        assertTrue(ps.contains("‘‘smart’’"), ps);
        assertTrue(ps.contains("'''''' \"\"\""), ps);
    }

    @Test
    void binaryBodyBecomesCommentedPlaceholder() {
        byte[] binary = {0x00, (byte) 0xff, 0x10, 0x41};
        Entry e = entry("POST", "/upload", "Content-Type: application/octet-stream\r\n", binary);

        String py = Ui.toPython(e);
        assertTrue(py.contains("PLACEHOLDER: binary body (4 bytes)"), py);
        assertTrue(py.contains("data=open(\"body.bin\", \"rb\").read()"), py);

        String js = Ui.toJavaScript(e);
        assertTrue(js.contains("body: undefined, // PLACEHOLDER: binary body (4 bytes)"), js);

        String ps = Ui.toPowerShell(e);
        assertTrue(ps.contains("PLACEHOLDER: binary body (4 bytes)"), ps);
        assertTrue(ps.contains("ReadAllBytes('body.bin')"), ps);

        String curl = Ui.toCurl(e);
        assertTrue(curl.startsWith("# PLACEHOLDER: binary body (4 bytes)"), curl);
        assertTrue(curl.contains("--data-binary @body.bin"), curl);
    }

    @Test
    void nullEntryReturnsEmptyStringInAllGenerators() {
        assertEquals("", Ui.toCurl(null));
        assertEquals("", Ui.toPython(null));
        assertEquals("", Ui.toJavaScript(null));
        assertEquals("", Ui.toPowerShell(null));
    }

    @Test
    void pythonSnippetParsesAndBodyLiteralRoundTrips() throws Exception {
        assumeTrue(commandWorks("python3", "--version"), "python3 is not available");
        Entry e = postJson(BODY_TRICKY);

        List<String> constants = pythonStringConstants(Ui.toPython(e));
        assertTrue(constants.contains(BODY_TRICKY), "literal did not round-trip: " + constants);
        assertTrue(constants.contains("https://example.com/api/items"), constants.toString());
    }

    @Test
    void javaScriptSnippetParses(@TempDir Path dir) throws Exception {
        assumeTrue(commandWorks("node", "--version"), "node is not available");
        Entry e = postJson(BODY_TRICKY);
        Path file = Files.writeString(dir.resolve("snippet.mjs"), Ui.toJavaScript(e), StandardCharsets.UTF_8);

        Process p = new ProcessBuilder("node", "--check", file.toString()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, p.waitFor(), "generated JavaScript does not parse: " + out);
        Files.deleteIfExists(file);
    }

    /** Python kaynağını ast ile ayrıştırır ve her string sabitini (UTF-8, NUL ile ayrılmış) döndürür. */
    private static List<String> pythonStringConstants(String source) throws Exception {
        String script = String.join("\n",
                "import ast, sys",
                "tree = ast.parse(sys.stdin.buffer.read().decode('utf-8'))",
                "values = [n.value for n in ast.walk(tree)"
                        + " if isinstance(n, ast.Constant) and isinstance(n.value, str)]",
                "sys.stdout.buffer.write('\\0'.join(values).encode('utf-8'))");
        Process p = new ProcessBuilder("python3", "-I", "-c", script).start();
        p.getOutputStream().write(source.getBytes(StandardCharsets.UTF_8));
        p.getOutputStream().close();
        byte[] out = p.getInputStream().readAllBytes();
        assertEquals(0, p.waitFor(), "generated Python does not parse");
        return Arrays.asList(new String(out, StandardCharsets.UTF_8).split("\0", -1));
    }

    private static boolean commandWorks(String... command) {
        try {
            Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            return p.waitFor() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
