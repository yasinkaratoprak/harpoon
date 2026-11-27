package com.harpoon;

import com.harpoon.core.ExtensionContext;
import com.harpoon.core.ExtensionManager;
import com.harpoon.core.HarpoonExtensionV2;
import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRules;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Shared fixture of the proxy-path golden test: a corpus of requests and responses plus the rewrite rules
 * and the extension they run through. The golden file was recorded from the proxy code BEFORE it was moved onto
 * RequestPipeline; the test proves the refactored path still produces exactly those bytes.
 */
final class PipelineGoldenCorpus {

    private PipelineGoldenCorpus() {
    }

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    static RewriteRules rules() {
        RewriteRules r = new RewriteRules();
        r.add(new RewriteRule(true, RewriteRule.Target.REQUEST, "User-Agent: [^\\r\\n]*", "User-Agent: HarpoonGolden"));
        r.add(new RewriteRule(true, RewriteRule.Target.REQUEST, "secret=[a-z0-9]+", "secret=REDACTED-AND-LONGER"));
        r.add(new RewriteRule(true, RewriteRule.Target.RESPONSE, "Server: [^\\r\\n]*", "Server: golden"));
        r.add(new RewriteRule(true, RewriteRule.Target.RESPONSE, "<b>", "<strong>"));
        r.add(new RewriteRule(false, RewriteRule.Target.REQUEST, "Host", "NEVER"));
        return r;
    }

    /** Adds a header to requests that carry "X-Ext: on" and appends to response bodies containing "ext-me". */
    static ExtensionManager extensions() {
        ExtensionManager m = new ExtensionManager();
        m.register(new HarpoonExtensionV2() {
            @Override
            public String name() {
                return "golden";
            }

            @Override
            public byte[] onRequest(byte[] wire, ExtensionContext ctx) {
                String t = new String(wire, StandardCharsets.ISO_8859_1);
                if (!t.contains("X-Ext: on")) {
                    return wire;
                }
                int end = t.indexOf("\r\n");
                return b(t.substring(0, end + 2) + "X-Golden: 1\r\n" + t.substring(end + 2));
            }

            @Override
            public byte[] onResponse(byte[] wire, ExtensionContext ctx) {
                String t = new String(wire, StandardCharsets.ISO_8859_1);
                return t.contains("ext-me") ? b(t + "+ext") : wire;
            }
        });
        return m;
    }

    static List<byte[]> requests() {
        List<byte[]> c = new ArrayList<>();
        c.add(b("GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0\r\n\r\n"));
        c.add(b("GET /nothing-matches HTTP/1.1\r\nHost: a\r\n\r\n"));
        c.add(b("POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nuser=a&secret=abc123"));
        c.add(b("POST /odd HTTP/1.1\r\nHost: a\r\nContent-Length: 99999\r\n\r\nsecret=x1"));
        c.add(b("POST /chunk HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nsecret=q1\r\n0\r\n\r\n"));
        c.add(b("GET /ext HTTP/1.1\r\nHost: a\r\nX-Ext: on\r\nUser-Agent: curl\r\n\r\n"));
        c.add(b("POST /ext HTTP/1.1\r\nHost: a\r\nX-Ext: on\r\nContent-Length: 9\r\n\r\nsecret=zz"));
        c.add(b("GET / HTTP/1.1\nHost: lf-only\nUser-Agent: lf\n\n"));
        c.add("POST /utf HTTP/1.1\r\nHost: a\r\nContent-Length: 18\r\n\r\n{\"ç\":\"secret=ab\"}".getBytes(StandardCharsets.UTF_8));
        c.add(new byte[] {'P', 'U', 'T', ' ', '/', 'b', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\r', '\n',
                'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '4', '\r', '\n', '\r', '\n',
                0, (byte) 0xff, (byte) 0x80, 1});
        return c;
    }

    static List<byte[]> responses() {
        List<byte[]> c = new ArrayList<>();
        c.add(b("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Length: 11\r\n\r\n<b>bold</b>"));
        c.add(b("HTTP/1.1 204 No Content\r\n\r\n"));
        c.add(b("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\next-me"));
        c.add(b("HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n<b>\r\n0\r\n\r\n"));
        c.add(b("HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n"));
        return c;
    }
}
