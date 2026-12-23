package com.harpoon.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * İstek metninde §...§ ile işaretlenmiş yerleri payload ile değiştirebilen şablon.
 * Örnek: "GET /search?q=§test§ HTTP/1.1" içinde "test" tek bir pozisyondur.
 * Sınırlama: § karakteri yalnızca pozisyon sınırlayıcı olarak yorumlanır; gövdede/başlıkta
 * ayraç dışı amaçla geçen bir § işareti şablonu bozar.
 */
public final class FuzzerTemplate {

    private final List<String> segments; // literal, marker, literal, marker, ..., literal
    private final boolean[] headerPosition;
    private final boolean fuzzedContentLength;
    public final int positionCount;

    private FuzzerTemplate(List<String> segments) {
        this.segments = segments;
        this.positionCount = (segments.size() - 1) / 2;
        this.headerPosition = computeHeaderPositions(segments, this.positionCount);
        this.fuzzedContentLength = computeFuzzedContentLength(segments, this.headerPosition);
    }

    private static boolean computeFuzzedContentLength(List<String> segments, boolean[] headerPos) {
        StringBuilder prefix = new StringBuilder();
        for (int i = 0; i < headerPos.length; i++) {
            prefix.append(segments.get(2 * i).replace("\r\n", "\n"));
            if (headerPos[i]) {
                int lastNl = prefix.lastIndexOf("\n");
                String currentLine = prefix.substring(lastNl + 1).trim().toLowerCase(Locale.ROOT);
                if (currentLine.startsWith("content-length:")) {
                    return true;
                }
            }
            prefix.append(segments.get(2 * i + 1).replace("\r\n", "\n"));
        }
        return false;
    }

    /** Şablonda doğrudan {@code Content-Length} başlık satırı üzerinde bir {@code §...§} pozisyonu var mı? */
    public boolean hasFuzzedContentLength() {
        return fuzzedContentLength;
    }

    private static boolean[] computeHeaderPositions(List<String> segments, int count) {
        boolean[] flags = new boolean[count];
        StringBuilder full = new StringBuilder();
        for (String s : segments) {
            full.append(s);
        }
        String normalized = full.toString().replace("\r\n", "\n");
        if (!normalized.contains("\n\n")) {
            // Şablonda başlık/gövde sınırı yoksa pozisyonları başlık olarak kısıtlama.
            return flags;
        }
        StringBuilder prefix = new StringBuilder();
        for (int i = 0; i < count; i++) {
            prefix.append(segments.get(2 * i).replace("\r\n", "\n"));
            if (prefix.indexOf("\n\n") >= 0) {
                break;  // this position and all later ones are in the body
            }
            flags[i] = true;
            prefix.append(segments.get(2 * i + 1).replace("\r\n", "\n"));
        }
        return flags;
    }

    public static FuzzerTemplate parse(String text) {
        List<String> parts = new ArrayList<>(List.of(text.split("§", -1)));
        if (parts.size() % 2 == 0) {
            throw new IllegalArgumentException(
                    "§ markers must come in pairs (each position must be wrapped in two §); found an odd number of §.");
        }
        return new FuzzerTemplate(parts);
    }

    public String baseValue(int position) {
        return segments.get(2 * position + 1);
    }

    /**
     * values.size() == positionCount olmalı; her pozisyon verilen değerle değiştirilir.
     * Başlık (header) bölgesindeki pozisyonlara enjekte edilen boş satırlar ({@code \n\n}),
     * {@link RawHttp#fromView}'un gerçek başlık/gövde sınırını kaybetmemesi için tek satıra
     * indirgenir (başlık sonrası satırların gövdeye düşmesini önler).
     */
    public String build(List<String> values) {
        if (values == null || values.size() < positionCount) {
            throw new IllegalArgumentException("Expected at least " + positionCount
                    + " payload values, got " + (values == null ? 0 : values.size()));
        }
        StringBuilder sb = new StringBuilder(segments.get(0));
        for (int i = 0; i < positionCount; i++) {
            String val = values.get(i);
            if (headerPosition[i] && val != null && (val.contains("\n") || val.contains("\r"))) {
                val = val.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ');
            }
            sb.append(val).append(segments.get(2 * i + 2));
        }
        return sb.toString();
    }
}
