package com.harpoon.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Basit payload üreticileri: satır satır sabit liste, sayı aralığı ya da diskten kelime listesi. */
public final class PayloadGenerators {

    /** Bir sayı aralığının üretebileceği en fazla değer sayısı (OOM/donmayı önlemek için). */
    private static final long MAX_RANGE_COUNT = 200_000;

    /** Diskten okunacak wordlist dosyasının en fazla boyutu (dosyayı açmadan önce kontrol edilir). */
    private static final long MAX_FILE_BYTES = 50L * 1024 * 1024;

    /** Wordlist dosyasından en fazla kaç satır okunur (çok büyük dosyalarda belleği şişirmemek için). */
    private static final int MAX_FILE_LINES = 200_000;

    private PayloadGenerators() {
    }

    public static List<String> fromLines(String text) {
        List<String> out = new ArrayList<>();
        for (String line : text.split("\n")) {
            if (!line.isBlank()) {
                out.add(line.strip());
            }
        }
        return out;
    }

    public static List<String> numberRange(long from, long to, long step) {
        if (step == 0) {
            throw new IllegalArgumentException("Step cannot be 0");
        }
        if (step > 0 ? from > to : from < to) {
            return List.of();
        }
        // Unsigned: the distance between two longs can be larger than Long.MAX_VALUE.
        long steps = step > 0 ? Long.divideUnsigned(to - from, step) : Long.divideUnsigned(from - to, -step);
        if (Long.compareUnsigned(steps, MAX_RANGE_COUNT) >= 0) {
            throw new IllegalArgumentException("Number range is too large; at most " + MAX_RANGE_COUNT
                    + " values are allowed, shrink the range/step.");
        }
        List<String> out = new ArrayList<>();
        for (long i = 0; i <= steps; i++) {
            out.add(Long.toString(from + i * step));
        }
        return out;
    }

    /**
     * Bir .txt dosyasından satır satır payload okur (bir satır = bir payload, boş satırlar atlanır).
     * Dosya tamamen belleğe alınmadan önce boyut sınırı kontrol edilir ve satır bazlı okuma yapılır;
     * aşırı büyük ya da satır sayısı çok fazla olan dosyalar erken hata ile reddedilir (OOM/donmayı
     * önlemek için {@code Ui.MAX_CHARS} kesmesiyle aynı ruhta bir savunma).
     */
    public static List<String> fromFile(Path path) throws IOException {
        long size = Files.size(path);
        if (size > MAX_FILE_BYTES) {
            throw new IllegalArgumentException(
                    "Wordlist file is too large (" + size + " bytes); at most " + MAX_FILE_BYTES
                            + " bytes are allowed, pick a smaller file.");
        }
        List<String> out = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (out.size() >= MAX_FILE_LINES) {
                    throw new IllegalArgumentException(
                            "Wordlist file has too many lines (more than " + MAX_FILE_LINES
                                    + "); shrink the file.");
                }
                if (!line.isBlank()) {
                    out.add(line.strip());
                }
            }
        }
        return out;
    }
}
