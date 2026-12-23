package com.harpoon.ui;

import com.harpoon.core.CurlCommandParser;
import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.RawHttp;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CurlImportTest {

    @Test
    void requestFlagAndUrlBuildAGetRequest() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl --request GET 'https://example.com:8443/a%20b?q=1'");

        assertEquals("GET", parsed.method());
        assertEquals("example.com", parsed.host());
        assertEquals(8443, parsed.port());
        assertTrue(parsed.tls());
        assertEquals("/a%20b?q=1", parsed.path());
        assertEquals("GET /a%20b?q=1 HTTP/1.1", firstLine(parsed.request()));
        assertEquals("example.com:8443", header(parsed, "Host"));
    }

    @Test
    void repeatedHeadersArePreserved() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl -H 'X-One: first' --header \"X-Two: second: value\" http://example.com/");

        assertEquals("first", header(parsed, "X-One"));
        assertEquals("second: value", header(parsed, "X-Two"));
        assertEquals(3, parsed.headers().size());
    }

    @Test
    void dataFlagsAddBodyAndImplicitPost() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl -d 'a=1' --data-raw 'b=two' --data-binary '{\"x\":2}' http://example.com/submit");

        assertEquals("POST", parsed.method());
        assertEquals("a=1&b=two&{\"x\":2}", new String(parsed.body(), StandardCharsets.UTF_8));
        assertEquals("application/x-www-form-urlencoded", header(parsed, "Content-Type"));
        assertEquals(Integer.toString(parsed.body().length), header(parsed, "Content-Length"));
    }

    @Test
    void explicitMethodWinsOverImplicitPost() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl -X PATCH --data-binary 'payload' http://example.com/item");

        assertEquals("PATCH", parsed.method());
        assertEquals("payload", new String(parsed.body(), StandardCharsets.UTF_8));
    }

    @Test
    void userCookieAndCompressedFlagsBecomeHeaders() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl -u alice:secret -b 'sid=abc' --cookie 'theme=dark' --compressed http://example.com/");

        assertEquals("Basic " + Base64.getEncoder().encodeToString("alice:secret".getBytes(StandardCharsets.UTF_8)),
                header(parsed, "Authorization"));
        assertEquals("sid=abc; theme=dark", header(parsed, "Cookie"));
        assertEquals("gzip", header(parsed, "Accept-Encoding"));
    }

    @Test
    void exportThenImportPreservesRequestSemantics() {
        byte[] original = ("POST /login?next=%2F HTTP/1.1\r\n"
                + "Host: example.com\r\n"
                + "User-Agent: Harpoon\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: 17\r\n\r\n"
                + "username=alice").getBytes(StandardCharsets.ISO_8859_1);
        Entry entry = new Entry(7, 1, false, "example.com", 80, "POST", "/login?next=%2F", 0,
                original, null, 0);

        CurlCommandParser.Parsed imported = CurlCommandParser.parse(Ui.toCurl(entry));
        HttpParts.Parsed before = HttpParts.parseRequest(original);
        HttpParts.Parsed after = HttpParts.parseRequest(imported.request());

        assertEquals(before.method(), after.method());
        assertEquals(before.path(), after.path());
        assertEquals(before.body(), after.body());
        assertEquals(headersWithoutFraming(before), headersWithoutFraming(after));
        assertTrue(imported.ignoredFlags().isEmpty());
    }

    @Test
    void unsupportedFlagsAreReportedInsteadOfDroppedSilently() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl --form 'file=@x.txt' --request POST http://example.com/upload");

        assertTrue(parsed.ignoredMessage().contains("ignored: --form"));
        assertFalse(parsed.ignoredFlags().isEmpty());
    }

    @Test
    void malformedInputHasClearErrorAndDoesNotCrash() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> CurlCommandParser.parse("curl -H 'X-Test: value http://example.com/"));

        assertTrue(error.getMessage().toLowerCase(Locale.ROOT).contains("unmatched quote"));
    }

    @Test
    void missingValueHasClearError() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> CurlCommandParser.parse("curl --header"));

        assertTrue(error.getMessage().contains("Missing value for --header"));
    }

    @Test
    void exportedShellQuoteRoundTripsApostrophesAndNewlines() {
        byte[] request = ("POST / HTTP/1.1\r\nHost: example.com\r\n\r\nline 1\nit's fine")
                .getBytes(StandardCharsets.UTF_8);
        Entry entry = new Entry(1, 1, false, "example.com", 80, "POST", "/", 0, request, null, 0);

        CurlCommandParser.Parsed imported = CurlCommandParser.parse(Ui.toCurl(entry));

        assertArrayEquals(RawHttp.toView(request, false).bodyBytes(), imported.body());
    }

    // ---- fixes from the curl-import-to-requester verification ----

    @Test
    void optionsWithoutAValueNeverSwallowTheUrl() {
        for (String command : List.of("curl -sS http://example.com/x", "curl -f http://example.com/x",
                "curl --fail --show-error http://example.com/x", "curl -fsSL http://example.com/x",
                "curl --max-time 10 -o out.txt -w '%{http_code}' http://example.com/x",
                "curl --some-future-flag http://example.com/x")) {
            CurlCommandParser.Parsed parsed = CurlCommandParser.parse(command);
            assertEquals("/x", parsed.path(), command);
            assertEquals("GET", parsed.method(), command);
        }
        assertEquals(List.of("--some-future-flag"),
                CurlCommandParser.parse("curl --some-future-flag http://example.com/").ignoredFlags());
        assertTrue(CurlCommandParser.parse("curl -sS -o out.txt http://example.com/").ignoredFlags().isEmpty(),
                "output options change nothing in the request, so nothing is reported");
    }

    @Test
    void shortOptionGroupsAreReadLetterByLetter() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse("curl -sXPOST -sH 'X-A: 1' -kd 'v=2' http://example.com/");

        assertEquals("POST", parsed.method());
        assertEquals("1", header(parsed, "X-A"));
        assertEquals("v=2", new String(parsed.body(), StandardCharsets.UTF_8));
    }

    @Test
    void headGetUserAgentAndRefererBehaveLikeCurl() {
        assertEquals("HEAD", CurlCommandParser.parse("curl -I http://example.com/").method());
        assertEquals("PUT", CurlCommandParser.parse("curl -I -X PUT http://example.com/").method());

        CurlCommandParser.Parsed get = CurlCommandParser.parse("curl -G -d a=1 --data b=2 'http://example.com/s?q=0'");
        assertEquals("GET", get.method());
        assertEquals("/s?q=0&a=1&b=2", get.path(), "-G moves the data into the query string");
        assertEquals(0, get.body().length);
        assertFalse(get.headers().stream().anyMatch(h -> h.name().equalsIgnoreCase("Content-Type")
                || h.name().equalsIgnoreCase("Content-Length")));

        CurlCommandParser.Parsed named = CurlCommandParser.parse(
                "curl -A 'Agent/1' --referer 'http://ref.example/;auto' http://example.com/");
        assertEquals("Agent/1", header(named, "User-Agent"));
        assertEquals("http://ref.example/", header(named, "Referer"));
        assertEquals("Mine", header(CurlCommandParser.parse("curl -A x -H 'User-Agent: Mine' http://example.com/"),
                "User-Agent"), "an explicit header wins");
    }

    @Test
    void browserAnsiCQuotingImportsIntact() {
        // What Chrome and Firefox write with "Copy as cURL (bash)" when the body has a quote, a line break or
        // non-ASCII text: \' and \n, ! for "!", \xe9 (Firefox) or a UTF-8 byte sequence for "é".
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl 'http://example.com/' --data-raw $'it\\'s\\nok \\u0021 caf\\xe9 \\xC3\\xA9 a&b=c'");

        assertEquals("it's\nok ! café é a&b=c", new String(parsed.body(), StandardCharsets.UTF_8));
        assertTrue(parsed.ignoredFlags().isEmpty());
    }

    @Test
    void doubleQuotesKeepBackslashesTheWayAShellDoes() {
        // In "...", a backslash escapes only $ ` " \ and a line break; "\n" and "\t" stay two characters.
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl -d \"{\\\"m\\\":\\\"a\\nb\\\",\\\"t\\\":\\\"x\\ty\\\"} cost \\$5 \\\\ end\" http://example.com/");

        assertEquals("{\"m\":\"a\\nb\",\"t\":\"x\\ty\"} cost $5 \\ end", new String(parsed.body(), StandardCharsets.UTF_8));
    }

    @Test
    void dataFromAFileIsRejectedButARawAtSignIsData() {
        for (String flag : List.of("-d", "--data", "--data-ascii", "--data-binary")) {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> CurlCommandParser.parse("curl " + flag + " @payload.json http://example.com/"));
            assertTrue(error.getMessage().contains("File input for " + flag), error.getMessage());
        }
        assertEquals("@literal", new String(
                CurlCommandParser.parse("curl --data-raw @literal http://example.com/").body(), StandardCharsets.UTF_8));
    }

    @Test
    void nonAsciiHeaderValuesSurviveTheRoundTrip() {
        byte[] original = "GET /x HTTP/1.1\r\nHost: example.com\r\nX-City: İstanbul\r\n\r\n"
                .getBytes(StandardCharsets.UTF_8);
        Entry entry = new Entry(3, 1, false, "example.com", 80, "GET", "/x", 0, original, null, 0);

        CurlCommandParser.Parsed imported = CurlCommandParser.parse(Ui.toCurl(entry));

        assertTrue(new String(imported.request(), StandardCharsets.UTF_8).contains("X-City: İstanbul\r\n"),
                new String(imported.request(), StandardCharsets.UTF_8));
    }

    @Test
    void devToolsCommandsWithEmptyValuesAreAccepted() {
        // Chrome writes an empty header as 'Name;' and an empty POST body as --data-raw ''
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl 'https://app.test/logout' -X 'POST' -H 'X-Empty;' -b '' -A '' --data-raw ''");
        assertEquals("POST", parsed.method());
        assertEquals("", header(parsed, "X-Empty"));
        assertEquals("0", header(parsed, "Content-Length"));
        assertEquals(0, parsed.body().length);
        assertTrue(parsed.headers().stream().noneMatch(h -> List.of("Cookie", "User-Agent").contains(h.name())));
        // an empty body alone still makes it a POST, as in curl
        assertEquals("POST", CurlCommandParser.parse("curl -d '' http://app.test/").method());
        for (String bad : List.of("curl -X '' http://app.test/", "curl -u '' http://app.test/", "curl ''", "curl -H ';' http://app.test/")) {
            assertThrows(IllegalArgumentException.class, () -> CurlCommandParser.parse(bad), bad);
        }
    }

    @Test
    void urlCharactersBrowsersDoNotEscapeAreKept() {
        CurlCommandParser.Parsed parsed = CurlCommandParser.parse(
                "curl 'https://fonts.test:8443/css?family=A|B&q={id}^`&p=100%#frag'");
        assertEquals("/css?family=A|B&q={id}^`&p=100%", parsed.path());
        assertEquals("fonts.test", parsed.host());
        assertEquals(8443, parsed.port());
        assertEquals("GET /css?family=A|B&q={id}^`&p=100% HTTP/1.1", firstLine(parsed.request()));
        assertEquals("/?a|b", CurlCommandParser.parse("curl 'http://app.test?a|b'").path());
        assertThrows(IllegalArgumentException.class, () -> CurlCommandParser.parse("curl 'http://app.test/a b'"));
    }

    private static String firstLine(byte[] request) {
        return new String(request, StandardCharsets.ISO_8859_1).split("\\r\\n", 2)[0];
    }

    private static String header(CurlCommandParser.Parsed parsed, String name) {
        return parsed.headers().stream()
                .filter(h -> h.name().equalsIgnoreCase(name))
                .map(CurlCommandParser.Header::value)
                .findFirst()
                .orElseThrow();
    }

    private static Map<String, String> headersWithoutFraming(HttpParts.Parsed parsed) {
        return parsed.headers().stream()
                .filter(h -> !h.name().equalsIgnoreCase("Host")
                        && !h.name().equalsIgnoreCase("Content-Length"))
                .collect(Collectors.toMap(h -> h.name().toLowerCase(Locale.ROOT), HttpParts.NameValue::value));
    }
}
