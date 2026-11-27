package com.harpoon;

import com.harpoon.core.HttpParts;
import com.harpoon.core.HttpParts.NameValue;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpPartsTest {

    private static final String POST = "POST /login?a=1&b=2 HTTP/1.1\r\n"
            + "Host: example.com\r\n"
            + "Cookie: sid=abc; theme=dark\r\n"
            + "Content-Type: application/x-www-form-urlencoded\r\n"
            + "Content-Length: 22\r\n"
            + "\r\n"
            + "user=ali+veli&x=%C3%BC";

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void parsesRequestLine() {
        var p = HttpParts.parseRequest(bytes(POST));
        assertEquals("POST", p.method());
        assertEquals("/login?a=1&b=2", p.path());
        assertEquals("HTTP/1.1", p.version());
    }

    @Test
    void parsesHeadersInOrder() {
        var p = HttpParts.parseRequest(bytes(POST));
        assertEquals(4, p.headers().size());
        assertEquals(new NameValue("Host", "example.com"), p.headers().get(0));
        assertEquals(new NameValue("Content-Length", "22"), p.headers().get(3));
    }

    @Test
    void parsesQueryParams() {
        var p = HttpParts.parseRequest(bytes(POST));
        assertEquals(2, p.query().size());
        assertEquals(new NameValue("a", "1"), p.query().get(0));
        assertEquals(new NameValue("b", "2"), p.query().get(1));
    }

    @Test
    void parsesCookies() {
        var p = HttpParts.parseRequest(bytes(POST));
        assertEquals(2, p.cookies().size());
        assertEquals(new NameValue("sid", "abc"), p.cookies().get(0));
        assertEquals(new NameValue("theme", "dark"), p.cookies().get(1));
    }

    @Test
    void parsesFormBodyWithDecoding() {
        var p = HttpParts.parseRequest(bytes(POST));
        assertEquals(2, p.form().size());
        assertEquals(new NameValue("user", "ali veli"), p.form().get(0));
        assertEquals(new NameValue("x", "ü"), p.form().get(1));
        assertEquals("user=ali+veli&x=%C3%BC", p.body());
    }

    @Test
    void simpleGetHasEmptyQuery() {
        var p = HttpParts.parseRequest(bytes("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assertEquals("GET", p.method());
        assertEquals("/index.html", p.path());
        assertTrue(p.query().isEmpty());
        assertTrue(p.cookies().isEmpty());
        assertTrue(p.form().isEmpty());
        assertEquals("", p.body());
    }

    @Test
    void acceptsBareLineFeeds() {
        var p = HttpParts.parseRequest(bytes("GET / HTTP/1.1\nHost: a\n\n"));
        assertEquals(1, p.headers().size());
        assertEquals("a", p.headers().get(0).value());
    }
}
