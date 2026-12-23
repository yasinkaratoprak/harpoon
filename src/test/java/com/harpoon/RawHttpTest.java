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

    @Test
    void bodyBytesSurviveTheTextFormAndTypedLineBreaksStillWork() {
        for (String body : new String[] {
                "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nhi\r\n--b--\r\n",
                "\u0089PNG\r\n\u001a\n\u0000\u00ff\r\n", "mixed\nand\r\nlone\r", "\r\nstarts with a line break"}) {
            String wire = "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
            var view = RawHttp.toView(wire.getBytes(StandardCharsets.ISO_8859_1), false);
            assertEquals(wire, new String(RawHttp.fromView(view.text(), view.bodyCharset()), StandardCharsets.ISO_8859_1));
            String edited = view.text().replace("Host: h\n", "Host: h\nX-Added: 1\n");
            assertEquals(wire.replace("Host: h\r\n", "Host: h\r\nX-Added: 1\r\n"),
                    new String(RawHttp.fromView(edited, view.bodyCharset()), StandardCharsets.ISO_8859_1));
        }
        // Headers end up with CRLF whichever line breaks the text has; the body starts after the first blank line.
        for (String head : new String[] {"POST / HTTP/1.1\nA: 1\n\n", "POST / HTTP/1.1\r\nA: 1\r\n\r\n",
                "POST / HTTP/1.1\r\nA: 1\n\r\n", "POST / HTTP/1.1\nA: 1\r\n\n"}) {
            assertEquals("POST / HTTP/1.1\r\nA: 1\r\nContent-Length: 6\r\n\r\nx\n\ny\r\n",
                    new String(RawHttp.fromView(head + "x\n\ny\r\n", StandardCharsets.UTF_8), StandardCharsets.UTF_8));
        }
        assertEquals("GET / HTTP/1.1\r\nA: 1\r\n\r\n",
                new String(RawHttp.fromView("GET / HTTP/1.1\r\nA: 1", StandardCharsets.UTF_8), StandardCharsets.UTF_8));
    }

    @Test
    void repeatedIdenticalContentLengthsStayInStep() {
        String text = "POST / HTTP/1.1\nContent-Length: 5\nContent-Length: 5\n\nhello!";
        String wire = "POST / HTTP/1.1\r\nContent-Length: 6\r\nContent-Length: 6\r\n\r\nhello!";
        assertEquals(wire, new String(RawHttp.fromView(text, StandardCharsets.UTF_8), StandardCharsets.UTF_8));
        byte[] original = text.replace("!", "").replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
        byte[] modified = text.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
        assertEquals(wire, new String(RawHttp.refreshStaleContentLength(original, modified), StandardCharsets.UTF_8));
        // Conflicting values are a deliberate framing test and are sent as written.
        String conflict = "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\nhello!";
        assertEquals(conflict, new String(RawHttp.fromView(conflict, StandardCharsets.UTF_8), StandardCharsets.UTF_8));
        assertEquals(conflict, new String(RawHttp.refreshStaleContentLength(original,
                conflict.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8));
    }

    @Test
    void aBodyCutForDisplayInsideACharacterStaysUtf8() {
        byte[] head = "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        for (String c : new String[] {"\u00fc", "\u20ac", "\ud83d\ude00"}) {
            int cap = 8 * 1024 * 1024;
            byte[] body = (c + "a".repeat(cap - 1 - c.getBytes(StandardCharsets.UTF_8).length) + c + "tail")
                    .getBytes(StandardCharsets.UTF_8);
            byte[] wire = java.util.Arrays.copyOf(head, head.length + body.length);
            System.arraycopy(body, 0, wire, head.length, body.length);
            var view = RawHttp.toView(wire, true);
            assertEquals(StandardCharsets.UTF_8, view.bodyCharset());
            assertEquals(cap - 1, view.bodyBytes().length, "only the cut character is left out");
        }
    }
}
