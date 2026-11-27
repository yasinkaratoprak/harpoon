package com.harpoon;

import com.harpoon.core.ActiveScanner;
import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.Issue;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.insert.InsertionPoint;
import com.harpoon.core.insert.InsertionPoint.Kind;
import com.harpoon.core.insert.InsertionPoints;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InsertionPointsTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] u(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static final String MP = "multipart/form-data; boundary=----hp42";

    /** Hand-written corpus: GET, POST, JSON, XML, multipart, chunked, odd casing, duplicates, broken bodies. */
    static List<byte[]> corpus() {
        List<byte[]> c = new ArrayList<>();
        c.add(b("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        c.add(b("GET /search?q=shoes&page=2 HTTP/1.1\r\nHost: a\r\n\r\n"));
        c.add(b("GET /a/b/c.json?x=1&x=1&flag&=v&&y=%41%42+c HTTP/1.1\r\nHost: a\r\n\r\n"));
        c.add(b("GET /p?bad=%zz&ok=%e2%82%ac HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 (X11)\r\n\r\n"));
        c.add(b("GET http://a.example/abs/path?k=v HTTP/1.1\r\nHost: a.example\r\n\r\n"));
        c.add(b("GET /users/42/orders/%E2%82%AC HTTP/1.1\r\nhost: a\r\nuser-AGENT: odd casing\r\nReferer: http://r/\r\n\r\n"));
        c.add(b("GET / HTTP/1.1\nHost: a\nX-Forwarded-For: 1.2.3.4\nX-Forwarded-For: 5.6.7.8\n\n"));
        c.add(b("GET / HTTP/1.1\r\nHost: a\r\nCookie: theme=dark; JSESSIONID=abc123; lang=tr\r\ncOOKIE: second=1\r\n\r\n"));
        c.add(b("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer eyJhbGciOi.x.y\r\nOrigin: https://o\r\n\r\n"));
        c.add(b("POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 39\r\n\r\nuser=alice&pass=s3cret&csrf_token=Zm9v"));
        c.add(b("POST /f HTTP/1.1\r\nHost: a\r\ncontent-type: Application/X-WWW-Form-Urlencoded; charset=UTF-8\r\n\r\na=1&b=%20x&c="));
        c.add(b("POST /f HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 99999\r\n\r\nshort=1"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"a\":1,\"b\":\"two\",\"c\":[true,null,{\"d\":\"e\"}]}"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\n  \"user\" : {\n    \"name\" : \"Ali\\u00e7\",\n    \"age\":   30\n  },\n  \"tags\": [ \"x\" , \"y\" ]\n}\n"));
        c.add(u("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{\"ünicode\":\"çğüş\",\"n\":-1.5e3,\"esc\":\"a\\\"b\\\\c\\n\"}"));
        c.add(b("POST /graphql HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"query\":\"query($id:ID!){user(id:$id){name}}\",\"variables\":{\"id\":\"7\",\"deep\":{\"list\":[1,2]}}}"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n[1,\"two\",{\"three\":3}]"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n\"just a string\""));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"broken\": [1, 2"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n{\"dup\":1,\"dup\":2}"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\n\r\n{\"noContentType\":\"but json\"}"));
        c.add(b("POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n{\"chunked\":\"yes\"}\r\n0\r\n\r\n"));
        c.add(b("POST /soap HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml\r\n\r\n<?xml version=\"1.0\"?>\n<order id=\"17\" xmlns=\"urn:x\">\n  <item sku='A-1'>Widget &amp; Co</item>\n  <item sku=\"B-2\">Gadget</item>\n  <!-- note -->\n  <memo><![CDATA[<raw> & stuff]]></memo>\n  <empty/>\n</order>"));
        c.add(b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\n\r\n<a><b>1</b>mixed<b>2</b>tail</a>"));
        c.add(b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\n\r\n<a><b>not closed</a>"));
        c.add(b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/soap+xml\r\n\r\n<s:Envelope xmlns:s=\"u\"><s:Body><t:Get xmlns:t=\"t\"><t:Id>5</t:Id></t:Get></s:Body></s:Envelope>"));
        c.add(b("POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: " + MP + "\r\n\r\n------hp42\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHoliday\r\n------hp42\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pic.png\"\r\nContent-Type: image/png\r\n\r\n\u0089PNG\r\n\u001a\n\u0000\u0000binary\r\n------hp42\r\nContent-Disposition: form-data; name=\"_token\"\r\n\r\nabc\r\n------hp42--\r\n"));
        c.add(b("POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=\"q b\"\r\n\r\n--q b\nContent-Disposition: form-data; name=\"lf\"\n\nunix line endings\n--q b--\n"));
        c.add(b("POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: " + MP + "\r\n\r\n------hp42\r\nContent-Disposition: form-data; name=\"unterminated\"\r\n\r\nno closing"));
        c.add(b("PUT /items/9?dry=1 HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\n\r\nplain body, not structured"));
        c.add(b("DELETE /items/9 HTTP/1.1\r\nHost: a\r\nX-Requested-With: XMLHttpRequest\r\nAccept-Language: tr-TR,tr;q=0.9\r\n\r\n"));
        c.add(b("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"));
        c.add(b("GARBAGE"));
        c.add(b("GET /no-headers?only=query"));
        c.add(b("POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nk=v&z=1\r\n0\r\n\r\n"));
        c.add(b("GET /%2e%2e/etc?file=..%2fpasswd HTTP/1.1\r\nHost: a\r\nCookie: a=1;b=2 ; c = 3\r\n\r\n"));
        return c;
    }

    // ---- round trip ----

    @Test
    void writingBackTheOriginalValueIsByteIdenticalForEveryPointOfEveryRequest() {
        List<byte[]> corpus = corpus();
        assertTrue(corpus.size() >= 30, "corpus has " + corpus.size());
        int points = 0;
        for (byte[] raw : corpus) {
            for (InsertionPoint p : InsertionPoints.enumerate(raw)) {
                assertArrayEquals(raw, InsertionPoints.withValue(raw, p, p.originalValue()), p.toString());
                points++;
            }
        }
        assertTrue(points > 80, "only " + points + " points in the corpus");
    }

    @Test
    void aWrittenValueReadsBackThroughTheSamePoint() {
        String marker = "hp<&'>x y€";
        for (byte[] raw : corpus()) {
            for (InsertionPoint p : InsertionPoints.enumerate(raw)) {
                byte[] mutated = InsertionPoints.withValue(raw, p, marker);
                InsertionPoint again = InsertionPoints.enumerate(mutated).stream()
                        .filter(q -> q.location().path().equals(p.location().path()) && q.name().equals(p.name()))
                        .findFirst().orElse(null);
                if (again == null) {
                    throw new AssertionError("point lost after writing: " + p + "\n" + s(mutated));
                }
                assertEquals(marker, again.originalValue(), p + " -> " + s(mutated));
            }
        }
    }

    @Test
    void randomMutationsNeverThrowAndNeverTouchBytesOutsideTheTarget() {
        Random rnd = new Random(1234);
        List<byte[]> corpus = corpus();
        String alphabet = "aZ09 \"'<>&;=%+/?#\\\r\n\t{}[],:é€😀]]>--------hp42";
        int checked = 0;
        for (int iter = 0; iter < 3_000; iter++) {
            byte[] raw = corpus.get(rnd.nextInt(corpus.size()));
            List<InsertionPoint> points = InsertionPoints.enumerate(raw);
            if (points.isEmpty()) {
                continue;
            }
            InsertionPoint p = points.get(rnd.nextInt(points.size()));
            StringBuilder v = new StringBuilder();
            int len = rnd.nextInt(30);
            for (int i = 0; i < len; i++) {
                v.appendCodePoint(alphabet.codePointAt(alphabet.offsetByCodePoints(0, rnd.nextInt(alphabet.codePointCount(0, alphabet.length())))));
            }
            byte[] out = assertDoesNotThrow(() -> InsertionPoints.withValue(raw, p, v.toString()));
            int start = p.location().start();
            int tail = raw.length - p.location().end();
            assertArrayEquals(Arrays.copyOfRange(raw, 0, start), Arrays.copyOfRange(out, 0, start), "prefix changed: " + p);
            assertArrayEquals(Arrays.copyOfRange(raw, p.location().end(), raw.length),
                    Arrays.copyOfRange(out, out.length - tail, out.length), "suffix changed: " + p);
            assertDoesNotThrow(() -> InsertionPoints.enumerate(out));    // and the result can be parsed again
            checked++;
        }
        assertTrue(checked > 2_000);
        // random garbage requests never throw either
        for (int i = 0; i < 2_000; i++) {
            byte[] junk = new byte[rnd.nextInt(200)];
            rnd.nextBytes(junk);
            assertDoesNotThrow(() -> InsertionPoints.enumerate(junk));
        }
    }

    // ---- what is found ----

    private static List<InsertionPoint> of(byte[] raw, Kind kind) {
        return InsertionPoints.enumerate(raw).stream().filter(p -> p.kind() == kind).toList();
    }

    @Test
    void queryFormAndPathPoints() {
        byte[] get = corpus().get(2);
        List<InsertionPoint> q = of(get, Kind.QUERY);
        assertEquals(List.of("x", "x", "flag", "", "y"), q.stream().map(InsertionPoint::name).toList());
        assertEquals(List.of("1", "1", "", "v", "AB c"), q.stream().map(InsertionPoint::originalValue).toList());
        byte[] flag = InsertionPoints.withValue(get, q.get(2), "on");
        assertTrue(s(flag).contains("&flag=on&"), s(flag));
        assertEquals(List.of("a", "b", "c.json"), of(get, Kind.PATH_SEGMENT).stream().map(InsertionPoint::originalValue).toList());
        assertEquals(List.of("abs", "path"), of(corpus().get(4), Kind.PATH_SEGMENT).stream().map(InsertionPoint::originalValue).toList());
        assertEquals("€", of(corpus().get(5), Kind.PATH_SEGMENT).get(3).originalValue());
        byte[] seg = InsertionPoints.withValue(corpus().get(5), of(corpus().get(5), Kind.PATH_SEGMENT).get(1), "a/b c");
        assertTrue(s(seg).startsWith("GET /users/a%2Fb%20c/orders/"), s(seg));

        List<InsertionPoint> form = of(corpus().get(9), Kind.FORM);
        assertEquals(List.of("user", "pass", "csrf_token"), form.stream().map(InsertionPoint::name).toList());
        assertFalse(form.get(2).mutable(), "CSRF-looking tokens are do-not-mutate");
        assertTrue(form.get(0).mutable());
    }

    @Test
    void jsonPointsUseJsonPointersAndKeepFormatting() {
        byte[] pretty = corpus().get(13);
        List<InsertionPoint> j = of(pretty, Kind.JSON);
        assertEquals(List.of("/user/name", "/user/age", "/tags/0", "/tags/1"), j.stream().map(p -> p.location().path()).toList());
        assertEquals("Aliç", j.get(0).originalValue());
        assertEquals("30", j.get(1).originalValue());
        byte[] out = InsertionPoints.withValue(pretty, j.get(1), "31");
        assertEquals(s(pretty).replace("\"age\":   30", "\"age\":   31"), s(out), "only the number changed, spacing kept");
        byte[] str = InsertionPoints.withValue(pretty, j.get(1), "not a number");
        assertTrue(s(str).contains("\"age\":   \"not a number\""), s(str));
        byte[] quote = InsertionPoints.withValue(pretty, j.get(0), "a\"b\\c\n");
        assertTrue(s(quote).contains("\"name\" : \"a\\\"b\\\\c\\n\""), s(quote));

        List<String> gql = of(corpus().get(15), Kind.JSON).stream().map(p -> p.location().path()).toList();
        assertTrue(gql.containsAll(List.of("/query", "/variables/id", "/variables/deep/list/0", "/variables/deep/list/1")), gql.toString());
        assertEquals(List.of("/0", "/1", "/2/three"), of(corpus().get(16), Kind.JSON).stream().map(p -> p.location().path()).toList());
        assertEquals("", of(corpus().get(17), Kind.JSON).get(0).location().path());
        assertTrue(of(corpus().get(18), Kind.JSON).isEmpty(), "invalid JSON yields no JSON points");
        List<InsertionPoint> dup = of(corpus().get(19), Kind.JSON);
        assertEquals(List.of("/dup", "/dup#2"), dup.stream().map(p -> p.location().path()).toList(), "duplicate keys are separate points");
        assertTrue(s(InsertionPoints.withValue(corpus().get(19), dup.get(1), "9")).endsWith("{\"dup\":1,\"dup\":9}"));
        assertEquals(1, of(corpus().get(20), Kind.JSON).size(), "a JSON-looking body without Content-Type");
        assertTrue(of(corpus().get(21), Kind.JSON).isEmpty(), "chunked bodies are not addressed");
        assertEquals("çğüş", of(corpus().get(14), Kind.JSON).get(0).originalValue());
    }

    @Test
    void xmlTextAttributesAndCdata() {
        byte[] xml = corpus().get(22);
        List<InsertionPoint> attrs = of(xml, Kind.XML_ATTRIBUTE);
        assertEquals(List.of("id", "sku", "sku"), attrs.stream().map(InsertionPoint::name).toList(), "xmlns is not a point");
        assertEquals("/order[1]/item[2]/@sku", attrs.get(2).location().path());
        List<InsertionPoint> text = of(xml, Kind.XML_TEXT);
        assertEquals(List.of("Widget & Co", "Gadget", "<raw> & stuff"), text.stream().map(InsertionPoint::originalValue).toList());
        byte[] out = InsertionPoints.withValue(xml, text.get(0), "a<b>&c");
        assertTrue(s(out).contains("<item sku='A-1'>a&lt;b&gt;&amp;c</item>"), s(out));
        byte[] cdata = InsertionPoints.withValue(xml, text.get(2), "x]]>y");
        assertTrue(s(cdata).contains("<![CDATA[x]]]]><![CDATA[>y]]>"), s(cdata));
        List<String> mixed = of(corpus().get(23), Kind.XML_TEXT).stream().map(p -> p.location().path()).toList();
        assertEquals(List.of("/a[1]/b[1]/text()[1]", "/a[1]/text()[1]", "/a[1]/b[2]/text()[1]", "/a[1]/text()[2]"), mixed);
        assertTrue(of(corpus().get(24), Kind.XML_TEXT).isEmpty(), "malformed XML yields no XML points");
        assertEquals("5", of(corpus().get(25), Kind.XML_TEXT).get(0).originalValue());
    }

    @Test
    void xxeIsNeverResolved() {
        byte[] xxe = b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\n\r\n<!DOCTYPE r [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><r>&e;</r>");
        assertDoesNotThrow(() -> InsertionPoints.enumerate(xxe));
        assertFalse(InsertionPoints.enumerate(xxe).stream().anyMatch(p -> p.originalValue().contains("root:")));
    }

    @Test
    void multipartValuesAndFilenamesButNotFileContent() {
        byte[] mp = corpus().get(26);
        List<InsertionPoint> values = of(mp, Kind.MULTIPART_VALUE);
        assertEquals(List.of("title", "_token"), values.stream().map(InsertionPoint::name).toList());
        assertEquals("Holiday", values.get(0).originalValue());
        assertFalse(values.get(1).mutable());
        List<InsertionPoint> files = of(mp, Kind.MULTIPART_FILENAME);
        assertEquals(1, files.size());
        assertEquals("pic.png", files.get(0).originalValue());
        byte[] renamed = InsertionPoints.withValue(mp, files.get(0), "x\".php");
        assertTrue(s(renamed).contains("filename=\"x%22.php\""), s(renamed));
        assertTrue(s(renamed).contains("\u0089PNG"), "the binary file part is untouched");
        assertEquals("unix line endings", of(corpus().get(27), Kind.MULTIPART_VALUE).get(0).originalValue());
        assertTrue(of(corpus().get(28), Kind.MULTIPART_VALUE).isEmpty(), "an unterminated part yields nothing");
    }

    @Test
    void cookiesAndSelectedHeadersWithSafetyFlags() {
        byte[] cookies = corpus().get(7);
        List<InsertionPoint> c = of(cookies, Kind.COOKIE);
        assertEquals(List.of("theme", "JSESSIONID", "lang", "second"), c.stream().map(InsertionPoint::name).toList());
        assertTrue(c.get(0).mutable());
        assertFalse(c.get(1).mutable(), "session cookies are do-not-mutate");
        byte[] out = InsertionPoints.withValue(cookies, c.get(0), "a;b\r\nX: y");
        assertTrue(s(out).contains("Cookie: theme=a%3Bb%0D%0AX: y; JSESSIONID=abc123"), s(out));
        assertEquals(List.of("1", "2", "3"), of(corpus().get(35), Kind.COOKIE).stream().map(InsertionPoint::originalValue).toList());

        List<InsertionPoint> h = of(corpus().get(6), Kind.HEADER);
        assertEquals(2, h.size(), "duplicate headers are separate points");
        assertEquals(List.of("1.2.3.4", "5.6.7.8"), h.stream().map(InsertionPoint::originalValue).toList());
        List<InsertionPoint> odd = of(corpus().get(5), Kind.HEADER);
        assertEquals(List.of("user-AGENT", "Referer"), odd.stream().map(InsertionPoint::name).toList());
        InsertionPoint auth = of(corpus().get(8), Kind.HEADER).get(0);
        assertEquals("Authorization", auth.name());
        assertFalse(auth.mutable());
        byte[] injected = InsertionPoints.withValue(corpus().get(5), odd.get(0), "x\r\nInjected: 1");
        assertFalse(s(injected).contains("\r\nInjected"), "no header injection through a header point");
    }

    @Test
    void contentLengthIsNeverRewritten() {
        byte[] form = corpus().get(11);
        InsertionPoint p = of(form, Kind.FORM).get(0);
        byte[] out = InsertionPoints.withValue(form, p, "a-much-longer-value");
        assertTrue(s(out).contains("Content-Length: 99999"), "the caller decides about Content-Length");
        assertTrue(s(out).endsWith("short=a-much-longer-value"));
    }

    @Test
    void rawRangeFallbackAndBadPoints() {
        byte[] raw = b("PUT /x HTTP/1.1\r\nHost: a\r\n\r\nopaque§here§binary");
        int start = s(raw).indexOf("here");
        InsertionPoint p = InsertionPoints.rawRange(raw, start, start + 4, "marker");
        assertEquals(Kind.RAW_RANGE, p.kind());
        assertEquals("here", p.originalValue());
        assertEquals(s(raw).replace("here", "THERE"), s(InsertionPoints.withValue(raw, p, "THERE")));
        assertThrows(IllegalArgumentException.class, () -> InsertionPoints.rawRange(raw, 5, raw.length + 1, "x"));
        InsertionPoint foreign = of(corpus().get(13), Kind.JSON).get(3);
        assertThrows(IllegalArgumentException.class, () -> InsertionPoints.withValue(b("GET / HTTP/1.1\r\n\r\n"), foreign, "z"));
        assertTrue(InsertionPoints.enumerate(null).isEmpty());
        assertTrue(InsertionPoints.enumerate(new byte[0]).isEmpty());
    }

    // ---- parity with what the active scanner always covered ----

    @Test
    void theLegacyProfileMatchesHttpPartsQueryAndFormExactly() {
        List<byte[]> all = new ArrayList<>(corpus());
        Random rnd = new Random(7);
        String chars = "ab=&%+2Fz9 ;é";
        for (int i = 0; i < 500; i++) {
            StringBuilder q = new StringBuilder();
            StringBuilder f = new StringBuilder();
            for (int k = 0; k < rnd.nextInt(12); k++) {
                q.append(chars.charAt(rnd.nextInt(chars.length())));
            }
            for (int k = 0; k < rnd.nextInt(16); k++) {
                f.append(chars.charAt(rnd.nextInt(chars.length())));
            }
            all.add(b("POST /p?" + q + " HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + f));
        }
        for (byte[] raw : all) {
            if (s(raw).toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding: chunked")) {
                continue;   // deliberately different: a chunked body yields no points (see the test below)
            }
            HttpParts.Parsed parsed = HttpParts.parseRequest(raw);
            List<HttpParts.NameValue> expected = new ArrayList<>(parsed.query());
            expected.addAll(parsed.form());
            List<HttpParts.NameValue> actual = InsertionPoints.enumerate(raw, InsertionPoints.Profile.LEGACY).stream()
                    .map(p -> new HttpParts.NameValue(p.name(), p.originalValue())).toList();
            assertEquals(expected, actual, s(raw));
        }
    }

    // ---- fixes from the insertion-point-model verification pass ----

    @Test
    void aChunkedBodyYieldsNoBodyPoints() {
        byte[] chunkedForm = corpus().get(34);
        assertTrue(of(chunkedForm, Kind.FORM).isEmpty(), "\"7\\r\\nk=v\" is chunk framing, not a parameter");
        assertTrue(InsertionPoints.enumerate(chunkedForm, InsertionPoints.Profile.LEGACY).isEmpty());
    }

    @Test
    void aFragmentIsNeitherQueryNorPath() {
        byte[] raw = b("GET /p/q?a=1&b=2#frag?x=y HTTP/1.1\r\nHost: a\r\n\r\n");
        assertEquals(List.of("1", "2"), of(raw, Kind.QUERY).stream().map(InsertionPoint::originalValue).toList());
        assertEquals(List.of("p", "q"), of(raw, Kind.PATH_SEGMENT).stream().map(InsertionPoint::originalValue).toList());
        byte[] noQuery = b("GET /p/q#frag HTTP/1.1\r\nHost: a\r\n\r\n");
        assertEquals(List.of("p", "q"), of(noQuery, Kind.PATH_SEGMENT).stream().map(InsertionPoint::originalValue).toList());
        assertTrue(s(InsertionPoints.withValue(raw, of(raw, Kind.QUERY).get(1), "z")).startsWith("GET /p/q?a=1&b=z#frag?x=y "));
    }

    @Test
    void aMultipartValueCannotStartAnotherPart() {
        byte[] mp = corpus().get(26);
        InsertionPoint title = of(mp, Kind.MULTIPART_VALUE).get(0);
        byte[] out = InsertionPoints.withValue(mp, title,
                "x\r\n------hp42\r\nContent-Disposition: form-data; name=\"injected\"\r\n\r\nevil");
        List<InsertionPoint> after = of(out, Kind.MULTIPART_VALUE);
        assertEquals(List.of("title", "_token"), after.stream().map(InsertionPoint::name).toList(), "no part was added");
        assertTrue(after.get(0).originalValue().contains("- -----hp42"), after.get(0).originalValue());
        assertEquals(1, of(out, Kind.MULTIPART_FILENAME).size());
    }

    @Test
    void fileContentIsNeverAValuePointWhateverTheFilenameSyntax() {
        for (String filename : List.of("filename*=UTF-8''pic.png", "filename=pic.png", "FileName = pic.png")) {
            byte[] mp = b("POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: " + MP + "\r\n\r\n------hp42\r\n"
                    + "Content-Disposition: form-data; name=\"file\"; " + filename + "\r\nContent-Type: image/png\r\n\r\n"
                    + "\u0089PNGBINARY\r\n------hp42\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n------hp42--\r\n");
            assertEquals(List.of("note"), of(mp, Kind.MULTIPART_VALUE).stream().map(InsertionPoint::name).toList(), filename);
        }
    }

    @Test
    void anXmlBodyIsReadAndWrittenInItsDeclaredCharset() {
        byte[] latin = b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\n\r\n"
                + "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a t=\"\u00fc\">caf\u00e9</a>");
        InsertionPoint text = of(latin, Kind.XML_TEXT).get(0);
        assertEquals("café", text.originalValue());
        assertEquals("ü", of(latin, Kind.XML_ATTRIBUTE).get(0).originalValue());
        byte[] out = InsertionPoints.withValue(latin, text, "niño €");
        assertTrue(s(out).endsWith(">ni\u00f1o &#8364;</a>"), s(out));     // ñ as one Latin-1 byte, € as a reference
        assertEquals("niño €", of(out, Kind.XML_TEXT).get(0).originalValue());
        byte[] viaHeader = b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml; charset=windows-1252\r\n\r\n<a>caf\u00e9</a>");
        assertEquals("café", of(viaHeader, Kind.XML_TEXT).get(0).originalValue());
        byte[] utf16 = b("POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml; charset=utf-16\r\n\r\n<a>x</a>");
        assertTrue(of(utf16, Kind.XML_TEXT).isEmpty(), "byte offsets would be wrong: no points");
    }

    @Test
    void aLargeUploadIsNotDecodedWhenThereIsNothingToFindInIt() {
        byte[] head = b("POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: application/octet-stream\r\n\r\n");
        byte[] big = Arrays.copyOf(head, head.length + 32 * 1024 * 1024);
        var mx = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        long id = Thread.currentThread().threadId();
        InsertionPoints.enumerate(big, InsertionPoints.Profile.LEGACY);
        long before = mx.getThreadAllocatedBytes(id);
        assertTrue(InsertionPoints.enumerate(big, InsertionPoints.Profile.LEGACY).isEmpty());
        assertTrue(InsertionPoints.enumerate(big, InsertionPoints.Profile.ALL).stream().allMatch(p -> p.kind() == Kind.PATH_SEGMENT));
        long allocated = mx.getThreadAllocatedBytes(id) - before;
        assertTrue(allocated < 1024 * 1024, "enumerate copied the body: " + allocated + " bytes allocated");
    }

    @Test
    void customChecksRefreshAStaleContentLengthAfterABodyEdit() {
        byte[] form = b("POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: 38\r\n\r\nuser=alice&pass=s3cret&csrf_token=Zm9v");
        InsertionPoint user = of(form, Kind.FORM).get(0);
        String out = s(com.harpoon.core.check.CheckEngine.mutate(form, user, "a-much-longer-value"));
        assertTrue(out.contains("Content-Length: 52\r\n"), out);
        assertTrue(out.endsWith("user=a-much-longer-value&pass=s3cret&csrf_token=Zm9v"));
        // a length that was deliberately wrong before the edit is left alone
        byte[] wrong = corpus().get(11);
        assertTrue(s(com.harpoon.core.check.CheckEngine.mutate(wrong, of(wrong, Kind.FORM).get(0), "longer")).contains("Content-Length: 99999"));
    }

    @Test
    void theDefaultScanLeavesCsrfLookingParametersAlone() throws Exception {
        Scope scope = new Scope();
        scope.addTransient("csrf.test");
        List<String> sent = java.util.Collections.synchronizedList(new ArrayList<>());
        RequestSender echo = (host, port, tls, request) -> {
            sent.add(s(request));
            return CompletableFuture.completedFuture(b("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        };
        byte[] req = b("GET /p?q=shoes&csrf_token=Zm9v HTTP/1.1\r\nHost: csrf.test\r\n\r\n");
        new ActiveScanner(echo, scope).scan(new Entry(1, 0, false, "csrf.test", 80, "GET", "/p", 200, req, null, 0)).get(60, TimeUnit.SECONDS);
        assertTrue(sent.stream().anyMatch(r -> !r.contains("q=shoes&")), "the ordinary parameter is still probed");
        assertTrue(sent.stream().allMatch(r -> r.contains("csrf_token=Zm9v")), "the token must never be changed: " + sent);
    }

    @Test
    void extendedScannerPointsAreOffByDefaultAndReachJsonWhenEnabled() throws Exception {
        Scope scope = new Scope();
        scope.addTransient("json.test");
        List<String> sent = java.util.Collections.synchronizedList(new ArrayList<>());
        RequestSender echo = (host, port, tls, request) -> {
            String r = s(request);
            sent.add(r);
            String body = r.substring(r.indexOf("\r\n\r\n") + 4);
            return CompletableFuture.completedFuture(b("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + body.length() + "\r\n\r\n" + body));
        };
        // the scanner only probes GET/HEAD; a GET with a JSON body exercises the body path and its length refresh
        byte[] req = b("GET /api HTTP/1.1\r\nHost: json.test\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"name\":\"bob\"}");
        Entry e = new Entry(1, 0, false, "json.test", 80, "GET", "/api", 200, req, null, 0);

        List<Issue> legacy = new ActiveScanner(echo, scope).scan(e).get(30, TimeUnit.SECONDS);
        assertTrue(legacy.isEmpty(), "by default only query/form parameters are probed: " + legacy);
        // By default the JSON body insertion point is never mutated: every request still carries the original value.
        // (The per-entry CORS / Host-header reflection checks may add their own requests, but they only touch headers.)
        assertTrue(sent.stream().allMatch(r -> r.contains("\"name\":\"bob\"")),
                "the JSON body must not be probed in the default profile: " + sent);

        sent.clear();
        List<Issue> extended = new ActiveScanner(echo, scope).withExtendedInsertionPoints(true).scan(e).get(60, TimeUnit.SECONDS);
        assertTrue(extended.stream().anyMatch(i -> i.title().equals("Reflected parameter: name")), extended.toString());
        // points are probed in request order (path segment first, then the JSON value)
        String probe = sent.stream().filter(r -> r.contains("{\"name\":\"mzk")).findFirst()
                .orElseThrow(() -> new AssertionError("no JSON probe was sent: " + sent));
        assertFalse(probe.contains("Content-Length: 14\r\n"), "the scanner (as caller) refreshed the stale length");
    }
}
