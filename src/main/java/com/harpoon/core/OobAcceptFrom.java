package com.harpoon.core;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Properties;

/**
 * Yerel OOB dinleyicisine kimin olay ekleyebileceği (güvenlik incelemesi SR-10). Boş liste herkesi kabul eder; bu
 * varsayılandır, çünkü bir hedefin dışa çıkış adresi çoğu zaman bilinmez. Girdiler IPv4/IPv6 adresleri ve CIDR'lardır;
 * ayrıştırma ve eşleme {@link Scope}'unkidir (ikinci bir CIDR ayrıştırıcısı yok). Host adlarına izin verilmez: bir
 * olayın kaynak adresi hiçbir zaman bir ada geri çözülmez.
 *
 * <p>Değişmez bir değerdir; proje başına {@value #FILE_NAME} dosyasında saklanır.
 */
public final class OobAcceptFrom {

    public static final String FILE_NAME = "oob-accept.properties";
    private static final String KEY = "acceptFrom";

    /** Varsayılan: herkesten (bugünkü davranış). */
    public static final OobAcceptFrom ANYONE = new OobAcceptFrom(List.of());
    /** Scope'tan doldururken hep eklenen, her iki ailede loopback. */
    static final List<String> LOOPBACK = List.of("127.0.0.1", "::1");

    private final List<String> entries;
    private final Scope matcher = new Scope();

    private OobAcceptFrom(List<String> entries) {
        this.entries = List.copyOf(entries);
        for (String e : this.entries) {
            matcher.add(e);
        }
    }

    /**
     * Sahibin yazdığı listeyi ayrıştırır (girdiler boşluk, virgül ya da satır sonuyla ayrılır).
     *
     * @throws IllegalArgumentException geçersiz girdileri (adres ya da CIDR olmayanları) adıyla sayarak
     */
    public static OobAcceptFrom parse(String text) {
        List<String> entries = split(text);
        List<String> invalid = entries.stream().filter(e -> !Scope.isAddressRule(e)).toList();
        if (!invalid.isEmpty()) {
            throw new IllegalArgumentException("Not an IP address or CIDR: " + String.join(", ", invalid));
        }
        return entries.isEmpty() ? ANYONE : new OobAcceptFrom(entries);
    }

    /** Kapsamın adres kuralları (IPv4/IPv6 adresleri ve CIDR'lar; host adları atlanır) ve loopback. */
    public static OobAcceptFrom fromScope(Scope scope) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        for (String rule : scope.rules()) {
            if (Scope.isAddressRule(rule)) {
                out.add(rule);
            }
        }
        out.addAll(LOOPBACK);
        return new OobAcceptFrom(new ArrayList<>(out));
    }

    public boolean acceptsAnyone() {
        return entries.isEmpty();
    }

    public List<String> entries() {
        return entries;
    }

    /** {@code sourceAddress}'ten gelen bir olay kaydedilebilir mi; kaynağı bilinmeyen bir olayı yalnızca boş liste kabul eder. */
    public boolean accepts(String sourceAddress) {
        if (entries.isEmpty()) {
            return true;
        }
        return sourceAddress != null && !sourceAddress.isBlank() && matcher.contains(sourceAddress);
    }

    /** Girdiler, boşlukla ayrılmış (alana yazıldığı gibi). */
    @Override
    public String toString() {
        return String.join(" ", entries);
    }

    /**
     * Projenin listesini okur. Dosya yoksa ya da okunamıyorsa herkes kabul edilir (varsayılan); geçersiz girdiler
     * atlanır, geçerli olanlar kalır (bozulmuş bir dosya listeyi sessizce "herkes"e çevirmesin diye).
     */
    public static OobAcceptFrom load(Path projectDir) {
        if (projectDir == null) {
            return ANYONE;
        }
        Path file = projectDir.resolve(FILE_NAME);
        if (!Files.isReadable(file)) {
            return ANYONE;
        }
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException | RuntimeException e) {
            return ANYONE;
        }
        List<String> valid = split(p.getProperty(KEY, "")).stream().filter(Scope::isAddressRule).toList();
        return valid.isEmpty() ? ANYONE : new OobAcceptFrom(valid);
    }

    /**
     * Listeyi projenin {@value #FILE_NAME} dosyasına ATOMİK olarak yazar: okuyan (ya da yarıda kesilen bir yazım)
     * hiçbir zaman boş ya da yarım bir dosya görmez.
     */
    public void save(Path projectDir) throws IOException {
        if (projectDir == null) {
            return;
        }
        Properties p = new Properties();
        p.setProperty(KEY, toString());
        java.io.StringWriter text = new java.io.StringWriter();
        p.store(text, "Harpoon: source addresses that may add events to the local OOB listener (empty: anyone)");
        CertAuthority.writePrivate(projectDir.resolve(FILE_NAME), text.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> split(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String part : text.split("[\\s,;]+")) {
            String e = part.strip();
            if (!e.isEmpty() && !out.contains(e)) {
                out.add(e);
            }
        }
        return out;
    }
}
