package com.harpoon.core;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * HTTP isteğinin wire baytlarını bileşenlerine (istek satırı, başlıklar, sorgu parametreleri,
 * çerezler, form gövdesi) ayırır. Wire ISO-8859-1 olarak okunur; yan etkisi yoktur ve bozuk
 * girdide istisna fırlatmaz, elde edilebilen parçaları doldurup döner.
 */
public final class HttpParts {

    /** Bir ad-değer çifti (başlık, parametre veya çerez). */
    public record NameValue(String name, String value) {
    }

    /** Ayrıştırılmış istek. Liste alanları değiştirilemez; eksik parçalar boş liste veya boş string olur. */
    public record Parsed(String method, String path, String version,
                         List<NameValue> headers,
                         List<NameValue> query,
                         List<NameValue> cookies,
                         List<NameValue> form,
                         String body) {
    }

    private HttpParts() {
    }

    /**
     * İstek wire'ını ayrıştırır.
     *
     * @param wire "METHOD PATH VERSION" satırı, başlıklar ve isteğe bağlı gövdeden oluşan ham bayt dizisi
     * @return ayrıştırılmış istek; {@code wire} null ise boş bir istek
     */
    public static Parsed parseRequest(byte[] wire) {
        String text = wire == null ? "" : new String(wire, StandardCharsets.ISO_8859_1);

        // Başlık ile gövdeyi ayıran ilk boş satır (\r\n\r\n veya \n\n).
        int headEnd = text.length();
        int bodyStart = text.length();
        int crlf = text.indexOf("\r\n\r\n");
        int lf = text.indexOf("\n\n");
        if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
            headEnd = crlf;
            bodyStart = crlf + 4;
        } else if (lf >= 0) {
            headEnd = lf;
            bodyStart = lf + 2;
        }
        String head = text.substring(0, headEnd);
        String body = text.substring(bodyStart);

        String[] lines = head.split("\n", -1);

        // İstek satırı: en çok üç parça (METHOD, PATH, VERSION).
        String[] first = lines[0].strip().split("\\s+", 3);
        String method = first.length > 0 ? first[0] : "";
        String path = first.length > 1 ? first[1] : "";
        String version = first.length > 2 ? first[2] : "";

        List<NameValue> headers = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            String line = chomp(lines[i]);
            if (line.isBlank()) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            headers.add(new NameValue(line.substring(0, colon).strip(), line.substring(colon + 1).strip()));
        }

        List<NameValue> query = new ArrayList<>();
        int q = path.indexOf('?');
        if (q >= 0) {
            query.addAll(parseParams(path.substring(q + 1)));
        }

        List<NameValue> cookies = parseCookies(headers);

        List<NameValue> form = new ArrayList<>();
        if (isFormEncoded(headers)) {
            form.addAll(parseParams(body));
        }

        return new Parsed(method, path, version,
                List.copyOf(headers), List.copyOf(query), List.copyOf(cookies), List.copyOf(form), body);
    }

    // ---- yardımcılar ----

    private static String chomp(String line) {
        return line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
    }

    /** "a=1&b=2" biçimini ayrıştırır; değerler UTF-8 URL çözümünden geçer. */
    private static List<NameValue> parseParams(String s) {
        List<NameValue> out = new ArrayList<>();
        if (s == null || s.isEmpty()) {
            return out;
        }
        for (String piece : s.split("&")) {
            if (piece.isEmpty()) {
                continue;
            }
            int eq = piece.indexOf('=');
            String name = eq < 0 ? piece : piece.substring(0, eq);
            String value = eq < 0 ? "" : piece.substring(eq + 1);
            out.add(new NameValue(decode(name), decode(value)));
        }
        return out;
    }

    /** Geçersiz yüzde kodlaması varsa ham metni olduğu gibi bırakır. */
    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Tüm "Cookie" başlıklarındaki "ad=değer" çiftlerini ';' ile ayırarak toplar. */
    private static List<NameValue> parseCookies(List<NameValue> headers) {
        List<NameValue> out = new ArrayList<>();
        for (NameValue h : headers) {
            if (!"Cookie".equalsIgnoreCase(h.name())) {
                continue;
            }
            for (String piece : h.value().split(";")) {
                String p = piece.strip();
                if (p.isEmpty()) {
                    continue;
                }
                int eq = p.indexOf('=');
                if (eq < 0) {
                    out.add(new NameValue(p, ""));
                } else {
                    out.add(new NameValue(p.substring(0, eq).strip(), p.substring(eq + 1).strip()));
                }
            }
        }
        return out;
    }

    private static boolean isFormEncoded(List<NameValue> headers) {
        for (NameValue h : headers) {
            if ("Content-Type".equalsIgnoreCase(h.name())
                    && h.value().toLowerCase(Locale.ROOT).contains("application/x-www-form-urlencoded")) {
                return true;
            }
        }
        return false;
    }
}
