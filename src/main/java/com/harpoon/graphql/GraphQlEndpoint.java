package com.harpoon.graphql;

import com.harpoon.core.Entry;
import com.harpoon.core.HttpParts;
import com.harpoon.core.Json;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Routing comes from the selected entry, never from schema fields or a response URL. */
public record GraphQlEndpoint(String host, int port, boolean tls, String path) {
    public GraphQlEndpoint {
        if (host == null || host.isBlank() || host.length() > 253 || !host.matches("[A-Za-z0-9._:-]+")
                || port < 1 || port > 65535 || path == null || !path.startsWith("/")
                || path.length() > 8192 || path.chars().anyMatch(c -> c <= 32 || c >= 127))
            throw new IllegalArgumentException("Invalid GraphQL endpoint");
    }
    public static GraphQlEndpoint from(Entry entry) {
        String path = entry.path();
        // Without java.net.URI, which refuses characters clients send unescaped in a query ({ } |).
        if (path.matches("(?is)https?://.*")) {
            path = path.replaceFirst("^[^:]+://[^/?#]*", "").replaceFirst("(?s)#.*", "");
            if (!path.startsWith("/")) path = "/" + path;
        }
        return new GraphQlEndpoint(entry.host(),entry.port(),entry.tls(),path);
    }
    /** Query values may contain tokens. Saved schemas and confirmation labels omit them. */
    public GraphQlEndpoint withoutQuery() { return new GraphQlEndpoint(host,port,tls,path.split("[?#]",2)[0]); }
    public String display() {
        String authority = host.contains(":") ? "["+host+"]" : host;
        return (tls ? "https://" : "http://")+authority+":"+port+withoutQuery().path();
    }
    public byte[] request(Object payload, Entry template) {
        byte[] body = Json.write(payload).getBytes(StandardCharsets.UTF_8);
        String authority = host.contains(":") ? "["+host+"]" : host;
        StringBuilder head = new StringBuilder("POST "+path+" HTTP/1.1\r\nHost: "+authority+":"+port+"\r\n");
        if (template != null && template.request() != null) {
            for (var h : HttpParts.parseRequest(template.request()).headers()) {
                String key = h.name().toLowerCase(Locale.ROOT);
                // Carry only explicit authentication/session headers; framing and routing are rebuilt.
                if (key.equals("authorization") || key.equals("cookie") || key.startsWith("x-")) {
                    if (h.name().matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
                            && h.value().chars().noneMatch(c -> c < 32 || c == 127))
                        head.append(h.name()).append(": ").append(h.value()).append("\r\n");
                }
            }
        }
        head.append("Content-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: ")
                .append(body.length).append("\r\n\r\n");
        byte[] prefix = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] wire = java.util.Arrays.copyOf(prefix,prefix.length+body.length);
        System.arraycopy(body,0,wire,prefix.length,body.length);
        return wire;
    }
    public Entry draft(Object payload, Entry template) {
        return new Entry(0,System.currentTimeMillis(),tls,host,port,"POST",path,0,request(payload,template),null,0);
    }
}
