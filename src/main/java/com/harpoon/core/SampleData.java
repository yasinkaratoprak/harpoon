package com.harpoon.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Arayüzü gerçek trafik olmadan incelemek için gerçekçi örnek geçmiş kayıtları üretir.
 * Yalnızca gösterim amaçlıdır; kayıtlar belleğe yüklenir, diske yazılmaz.
 */
public final class SampleData {

    private SampleData() {
    }

    public static List<Entry> entries() {
        long now = System.currentTimeMillis();
        List<Entry> out = new ArrayList<>();
        int[] id = {1};

        out.add(entry(id, now - 600_000, true, "shop.example.com", 443, "GET", "/",
                req("GET", "/", "shop.example.com",
                        "User-Agent: Mozilla/5.0\r\nAccept: text/html", ""),
                res(200, "OK", "Content-Type: text/html; charset=utf-8\r\nServer: nginx/1.24.0",
                        "<!doctype html><html><head><title>Shop</title></head><body><h1>Welcome</h1></body></html>")));

        out.add(entry(id, now - 540_000, true, "auth.example.com", 443, "POST", "/login",
                req("POST", "/login", "auth.example.com",
                        "Content-Type: application/x-www-form-urlencoded\r\nCookie: csrftoken=9f8e7d; lang=en",
                        "username=admin&password=hunter2&remember=1"),
                res(302, "Found", "Location: /panel\r\nSet-Cookie: session=abc123xyz; Path=/\r\nContent-Type: text/html",
                        "<html><body>Redirecting...</body></html>")));

        out.add(entry(id, now - 480_000, true, "api.example.com", 443, "GET", "/v1/users?page=2&limit=20",
                req("GET", "/v1/users?page=2&limit=20", "api.example.com",
                        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\r\nAccept: application/json", ""),
                res(200, "OK", "Content-Type: application/json\r\nX-Powered-By: Express",
                        "{\"users\":[{\"id\":1,\"name\":\"Ada\"},{\"id\":2,\"name\":\"Linus\"}],\"page\":2}")));

        out.add(entry(id, now - 420_000, false, "blog.example.net", 80, "GET", "/posts/42",
                req("GET", "/posts/42", "blog.example.net", "Accept: text/html", ""),
                res(200, "OK", "Content-Type: text/html; charset=utf-8\r\nServer: Apache/2.4.58",
                        "<!doctype html><html><body><article>Content for post #42 goes here.</article></body></html>")));

        out.add(entry(id, now - 360_000, true, "shop.example.com", 443, "GET", "/product/phone?color=black",
                req("GET", "/product/phone?color=black", "shop.example.com", "Accept: text/html", ""),
                res(200, "OK", "Content-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'self'"
                        + "\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nStrict-Transport-Security: max-age=31536000",
                        "<!doctype html><html><body><h2>Phone</h2><p>Price: 15000 TL</p></body></html>")));

        out.add(entry(id, now - 300_000, true, "shop.example.com", 443, "GET", "/static/app.js",
                req("GET", "/static/app.js", "shop.example.com", "Accept: */*", ""),
                res(200, "OK", "Content-Type: application/javascript\r\nCache-Control: max-age=86400",
                        "console.log('harpoon demo');")));

        out.add(entry(id, now - 240_000, true, "api.example.com", 443, "POST", "/v1/login",
                req("POST", "/v1/login", "api.example.com",
                        "Content-Type: application/json", "{\"user\":\"demo\",\"pass\":\"1234\"}"),
                res(401, "Unauthorized", "Content-Type: application/json",
                        "{\"error\":\"invalid_credentials\"}")));

        out.add(entry(id, now - 180_000, true, "shop.example.com", 443, "GET", "/search?q=phone&page=1",
                req("GET", "/search?q=phone&page=1", "shop.example.com", "Accept: text/html", ""),
                res(200, "OK", "Content-Type: text/html; charset=utf-8\r\nServer: nginx/1.24.0",
                        "<!doctype html><html><body><ul><li>Phone A</li><li>Phone B</li></ul></body></html>")));

        return out;
    }

    private static Entry entry(int[] id, long ts, boolean tls, String host, int port, String method, String path,
                               byte[] request, byte[] response) {
        int status = RawHttp.responseStatus(response);
        return new Entry(id[0]++, ts, tls, host, port, method, path, status, request, response, 30 + (id[0] * 7L));
    }

    private static byte[] req(String method, String path, String host, String headers, String body) {
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        sb.append("Host: ").append(host).append("\r\n");
        if (!headers.isEmpty()) {
            sb.append(headers).append("\r\n");
        }
        if (!body.isEmpty()) {
            sb.append("Content-Length: ").append(body.getBytes(StandardCharsets.UTF_8).length).append("\r\n");
        }
        sb.append("\r\n").append(body);
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] res(int status, String reason, String headers, String body) {
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n");
        sb.append(headers).append("\r\n");
        sb.append("Content-Length: ").append(bodyBytes.length).append("\r\n\r\n").append(body);
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }
}
