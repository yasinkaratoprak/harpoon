package com.harpoon;

import com.harpoon.core.RawHttp;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RawHttpTest {

    private static final String REQ = "POST /login?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\na=1&b=2";

    @Test
    void viewRoundTripKeepsRequest() {
        byte[] wire = REQ.getBytes(StandardCharsets.ISO_8859_1);
        var view = RawHttp.toView(wire, false);
        assertEquals(REQ, new String(RawHttp.fromView(view.text(), view.bodyCharset()), StandardCharsets.ISO_8859_1));
    }

    @Test
    void editedBodyGetsNewContentLength() {
        var view = RawHttp.toView(REQ.getBytes(StandardCharsets.ISO_8859_1), false);
        String edited = view.text().replace("a=1&b=2", "a=1&b=22222");
        String out = new String(RawHttp.fromView(edited, view.bodyCharset()), StandardCharsets.ISO_8859_1);
        assertTrue(out.contains("Content-Length: 11\r\n"), out);
        assertTrue(out.endsWith("\r\n\r\na=1&b=22222"), out);
    }

    @Test
    void utf8BodySurvivesRoundTrip() {
        String req = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nş=ğ&ü=ı";
        byte[] wire = req.getBytes(StandardCharsets.UTF_8);
        // Başlık ISO-8859-1 olduğundan gövdeyi ayrı kodlayarak wire kur
        byte[] head = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] body = "ş=ğ&ü=ı".getBytes(StandardCharsets.UTF_8);
        byte[] full = new byte[head.length + body.length];
        System.arraycopy(head, 0, full, 0, head.length);
        System.arraycopy(body, 0, full, head.length, body.length);
        var view = RawHttp.toView(full, false);
        assertEquals(StandardCharsets.UTF_8, view.bodyCharset());
        assertEquals(new String(full, StandardCharsets.ISO_8859_1),
                new String(RawHttp.fromView(view.text(), view.bodyCharset()), StandardCharsets.ISO_8859_1));
        assertEquals(wire.length > 0, true);
    }
}
