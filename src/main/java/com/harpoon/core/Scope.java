package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import org.slf4j.LoggerFactory;

/**
 * Hedef kapsamı: "kapsam içi" sayılan host kuralları. Boşken her host kapsam dışıdır
 * (kapsam henüz tanımlanmamış demektir; çağıran isterse bunu "hepsi" gibi yorumlar).
 *
 * <p>Kural eşleşmesi büyük/küçük harf duyarsızdır ve alan adı son-eki mantığıyla çalışır:
 * "example.com" kuralı hem example.com'u hem de *.example.com alt alan adlarını kapsar.
 * Nokta ile başlayan kural (".example.com") veya "*.example.com" joker kuralı yalnızca alt alan
 * adlarını kapsar, kökü değil. IPv4 tam eşleşmesi ve IPv4 CIDR ("10.0.0.0/24") de desteklenir;
 * sayısal sonek kuralları ("0.0.1") bir IPv4 adresini ("10.0.0.1") yanlışlıkla eşleştirmez.
 * IPv6 literal ("::1", "[2001:db8::1]") ve IPv6 CIDR ("2001:db8::/32") kuralları da eşleşir; IPv6 adresleri
 * metin olarak değil 128 bitlik değer olarak karşılaştırılır (sıkıştırılmış yazım fark etmez). Dosya biçimi
 * aynı kaldı (satır başına bir kural), eski scope.txt dosyaları olduğu gibi okunur.
 */
public final class Scope {

    private final List<String> rules = new CopyOnWriteArrayList<>();
    private final Set<String> transientRules = ConcurrentHashMap.newKeySet();
    private volatile Runnable onChange = () -> { };

    /** Kurallar her değiştiğinde (ekleme/çıkarma) çağrılacak kancayı ayarlar (ör. projeye kaydetmek için). */
    public void onChange(Runnable hook) {
        this.onChange = hook == null ? () -> { } : hook;
    }

    /** Kuralı ekler (zaten varsa yok sayar); baş/son boşluklar temizlenir, küçük harfe çevrilir. */
    public void add(String rule) {
        String r = normalizeRule(rule);
        if (r.isEmpty()) {
            return;
        }
        boolean promoted = transientRules.remove(r);
        if (!rules.contains(r)) {
            rules.add(r);
            onChange.run();
        } else if (promoted) {
            onChange.run();
        }
    }

    /**
     * Kuralı yalnızca belleğe (geçici/örnek veri olarak) ekler; {@link #save(Path)} sırasında diske
     * yazılmaz ve {@code onChange} kancasını tetiklemez. Kullanıcı sonradan {@link #add(String)} ile
     * aynı kuralı açıkça eklerse kalıcı kurala yükseltilir.
     */
    public void addTransient(String rule) {
        String r = normalizeRule(rule);
        if (!r.isEmpty() && !rules.contains(r)) {
            transientRules.add(r);
            rules.add(r);
        }
    }

    public void remove(String rule) {
        String r = normalizeRule(rule);
        boolean wasTransient = transientRules.remove(r);
        if (rules.remove(r) && !wasTransient) {
            onChange.run();
        }
    }

    /** Proje klasöründeki dosyadan kuralları yükler; dosya yoksa/okunamazsa boş bir Scope döner. */
    public static Scope loadOrCreate(Path file) {
        Scope s = new Scope();
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    String r = normalizeRule(line);
                    if (!r.isEmpty() && !s.rules.contains(r)) {
                        s.rules.add(r);
                    }
                }
            } catch (IOException e) {
                // okunamadı, boş başla
            }
        }
        return s;
    }

    /** Kalıcı kuralları proje klasöründeki dosyaya yazar (geçici kurallar atlanır; hata yalnızca loglanır). */
    public void save(Path file) {
        try {
            List<String> persistent = rules.stream()
                    .filter(r -> !transientRules.contains(r))
                    .toList();
            if (persistent.isEmpty() && !Files.exists(file)) {
                return;
            }
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            TextLines.write(file, persistent);
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(Scope.class).warn("Could not save {}", file, e);
        }
    }

    public List<String> rules() {
        return List.copyOf(rules);
    }

    public boolean isEmpty() {
        return rules.isEmpty();
    }

    /** Host en az bir kurala uyuyorsa kapsam içidir. */
    public boolean contains(String host) {
        if (host == null) {
            return false;
        }
        // Locale.ROOT: Türkçe yerelde "ADMIN".toLowerCase() "admın" olur ve kural ile host birbirini tutmaz.
        String h = unbracket(host.strip().toLowerCase(Locale.ROOT));
        if (h.endsWith(".") && h.length() > 1 && h.indexOf(':') < 0) {
            h = h.substring(0, h.length() - 1);   // "example.com." (kök noktalı FQDN) aynı host'tur
        }
        if (h.isEmpty()) {
            return false;
        }
        byte[] hostV6 = parseIpv6(h);
        long hostIp = hostV6 == null ? parseIpv4(h) : -1;
        for (String rule : rules) {
            if (hostV6 != null ? matchesIpv6(hostV6, rule) : matches(h, hostIp, rule)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Kuralın sözdizimi geçerli mi: alan adı/son eki (".example.com", "*.example.com" dahil), IPv4, IPv4 CIDR
     * ("10.0.0.0/24"), IPv6 literal ("::1", "[::1]") ya da IPv6 CIDR ("2001:db8::/32"). Boş kural geçersizdir. Yalnızca arayüz geri bildirimi içindir;
     * {@link #add(String)} davranışını değiştirmez.
     */
    public static boolean isValidRule(String rule) {
        String r = normalizeRule(rule);
        if (r.isEmpty()) {
            return false;
        }
        int slash = r.indexOf('/');
        if (slash >= 0 && parseIpv6(r.substring(0, slash)) != null) {
            try {
                int bits = Integer.parseInt(r.substring(slash + 1));
                return bits >= 0 && bits <= 128;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (slash < 0 && parseIpv6(r) != null) {
            return true;
        }
        if (r.indexOf(':') >= 0) {
            return false; // ':' yalnızca IPv6'da anlamlı; host'ta port olmadığından "host:port" kuralı hiç eşleşmez
        }
        if (slash >= 0) {
            if (parseIpv4(r.substring(0, slash)) < 0) {
                return false;
            }
            try {
                int bits = Integer.parseInt(r.substring(slash + 1));
                return bits >= 0 && bits <= 32;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        for (int i = 0; i < r.length(); i++) {
            char c = r.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':';
            if (!ok) {
                return false;
            }
        }
        // Hosts are compared without their root dot, so a rule that ends with one would never match.
        return !r.endsWith(".") && !r.contains("..");
    }

    /**
     * Kural bir host adı değil de bir adres mi: IPv4, IPv4 CIDR, IPv6 literal ya da IPv6 CIDR. Yalnızca adres tutan
     * listeler (ör. OOB dinleyicisinin "accept from" listesi) için; aynı ayrıştırıcı ve eşleyici kullanılır.
     */
    public static boolean isAddressRule(String rule) {
        String r = normalizeRule(rule);
        if (!isValidRule(r)) {
            return false;
        }
        int slash = r.indexOf('/');
        String address = slash >= 0 ? r.substring(0, slash) : r;
        return parseIpv6(address) != null || parseIpv4(address) >= 0;
    }

    /**
     * Kapsamda kural var ve hepsi yalnızca bu makineyi mi gösteriyor: "localhost" (ve alt adları), 127.0.0.0/8
     * içindeki IPv4 adresleri/CIDR'ları, {@code ::1}. Boş kapsam {@code false} döner (henüz tanımlanmamış demektir).
     */
    public boolean isLoopbackOnly() {
        List<String> all = rules();
        if (all.isEmpty()) {
            return false;
        }
        for (String r : all) {
            if (!loopbackRule(r)) {
                return false;
            }
        }
        return true;
    }

    private static boolean loopbackRule(String rule) {
        if (rule.equals("localhost") || rule.equals(".localhost")) {
            return true;
        }
        int slash = rule.indexOf('/');
        String address = slash >= 0 ? rule.substring(0, slash) : rule;
        int bits;
        try {
            bits = slash >= 0 ? Integer.parseInt(rule.substring(slash + 1)) : -1;
        } catch (NumberFormatException e) {
            return false;
        }
        byte[] v6 = parseIpv6(address);
        if (v6 != null) {
            for (int i = 0; i < 15; i++) {
                if (v6[i] != 0) {
                    return false;
                }
            }
            return v6[15] == 1 && (bits < 0 || bits == 128);
        }
        long v4 = parseIpv4(address);
        return v4 >= 0 && (v4 >>> 24) == 127 && (bits < 0 || bits >= 8);
    }

    private static String normalizeRule(String rule) {
        if (rule == null) {
            return "";
        }
        String r = rule.strip().toLowerCase(Locale.ROOT);
        if (r.startsWith("*.") && r.length() > 2) {
            return r.substring(1); // "*.example.com" -> ".example.com"
        }
        // "[2001:db8::1]" ve "[2001:db8::]/32": köşeli parantez yalnızca yazım kolaylığı, kural parantezsiz saklanır.
        if (r.startsWith("[")) {
            int close = r.indexOf(']');
            // Anything else after the bracket ("[::1]:443") must not be glued on: it would become another address.
            if (close > 1 && (close == r.length() - 1 || r.charAt(close + 1) == '/')) {
                return r.substring(1, close) + r.substring(close + 1);
            }
        }
        return r;
    }

    private static String unbracket(String h) {
        return h.length() > 2 && h.startsWith("[") && h.endsWith("]") ? h.substring(1, h.length() - 1) : h;
    }

    /** IPv6 host: yalnızca IPv6 literal ya da IPv6 CIDR kuralları eşleşebilir (alan adı/IPv4 kuralları asla). */
    private static boolean matchesIpv6(byte[] host, String rule) {
        int slash = rule.indexOf('/');
        byte[] net = parseIpv6(slash > 0 ? rule.substring(0, slash) : rule);
        if (net == null) {
            return false;
        }
        int bits = 128;
        if (slash > 0) {
            try {
                bits = Integer.parseInt(rule.substring(slash + 1));
            } catch (NumberFormatException e) {
                return false;
            }
            if (bits < 0 || bits > 128) {
                return false;
            }
        }
        for (int i = 0; i < 16 && bits > 0; i++, bits -= 8) {
            int mask = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
            if ((host[i] & mask) != (net[i] & mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * IPv6 literal'i 16 bayta çevirir ("::" sıkıştırması, sonda gömülü IPv4 ve "%zone" desteklenir); geçersizse
     * {@code null}. Yalnızca metin ayrıştırılır, asla DNS sorgusu yapılmaz.
     */
    static byte[] parseIpv6(String s) {
        if (s == null || s.indexOf(':') < 0 || s.length() > 64) {
            return null;
        }
        int zone = s.indexOf('%');
        if (zone >= 0) {
            s = s.substring(0, zone);
        }
        int dbl = s.indexOf("::");
        if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) {
            return null;
        }
        String head = dbl >= 0 ? s.substring(0, dbl) : s;
        String tail = dbl >= 0 ? s.substring(dbl + 2) : "";
        int[] a = groups(head);
        int[] b = groups(tail);
        if (a == null || b == null) {
            return null;
        }
        int total = a.length + b.length;
        if (dbl < 0 ? total != 8 : total > 7) {
            return null;
        }
        byte[] out = new byte[16];
        for (int i = 0; i < a.length; i++) {
            out[2 * i] = (byte) (a[i] >> 8);
            out[2 * i + 1] = (byte) a[i];
        }
        for (int i = 0; i < b.length; i++) {
            int at = 8 - b.length + i;
            out[2 * at] = (byte) (b[i] >> 8);
            out[2 * at + 1] = (byte) b[i];
        }
        return out;
    }

    /** "2001:db8:0" -> 16 bitlik gruplar; son grup gömülü IPv4 olabilir (2 grup sayılır). */
    private static int[] groups(String part) {
        if (part.isEmpty()) {
            return new int[0];
        }
        String[] g = part.split(":", -1);
        int[] out = new int[g.length + 1];
        int n = 0;
        for (int i = 0; i < g.length; i++) {
            String x = g[i];
            if (i == g.length - 1 && x.indexOf('.') >= 0) {
                long v4 = parseIpv4(x);
                if (v4 < 0) {
                    return null;
                }
                out[n++] = (int) (v4 >> 16) & 0xFFFF;
                out[n++] = (int) v4 & 0xFFFF;
                continue;
            }
            if (x.isEmpty() || x.length() > 4) {
                return null;
            }
            int v = 0;
            for (int k = 0; k < x.length(); k++) {
                int d = Character.digit(x.charAt(k), 16);
                if (d < 0) {
                    return null;
                }
                v = v * 16 + d;
            }
            out[n++] = v;
        }
        return java.util.Arrays.copyOf(out, n);
    }

    private static boolean matches(String host, long hostIp, String rule) {
        int slash = rule.indexOf('/');
        if (slash > 0) {
            if (hostIp < 0) {
                return false;
            }
            long net = parseIpv4(rule.substring(0, slash));
            if (net < 0) {
                return false;
            }
            int prefixBits;
            try {
                prefixBits = Integer.parseInt(rule.substring(slash + 1));
            } catch (NumberFormatException e) {
                return false;
            }
            if (prefixBits < 0 || prefixBits > 32) {
                return false;
            }
            long mask = prefixBits == 0 ? 0L : (0xFFFF_FFFFL << (32 - prefixBits)) & 0xFFFF_FFFFL;
            return (hostIp & mask) == (net & mask);
        }
        if (hostIp >= 0) {
            // Host bir IPv4 adresi: kısmi sayısal alan adı soneklerinin ("0.0.1" gibi) IP eşleştirmesini önle.
            long ruleIp = parseIpv4(rule);
            return ruleIp >= 0 && hostIp == ruleIp;
        }
        if (rule.startsWith(".")) {
            return host.length() > rule.length() && host.endsWith(rule); // yalnızca alt alan adları
        }
        return host.equals(rule) || host.endsWith("." + rule);
    }

    /** Geçerli noktalı-ondalık IPv4 adresini 0..0xFFFFFFFF aralığında döner; geçersizse -1 döner. */
    private static long parseIpv4(String s) {
        int len = s.length();
        if (len < 7 || len > 15) {
            return -1;
        }
        long result = 0;
        int octet = 0;
        int digits = 0;
        int dots = 0;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
                digits++;
                if (digits > 3 || octet > 255) {
                    return -1;
                }
            } else if (c == '.') {
                if (digits == 0 || dots == 3) {
                    return -1;
                }
                result = (result << 8) | octet;
                octet = 0;
                digits = 0;
                dots++;
            } else {
                return -1;
            }
        }
        if (dots != 3 || digits == 0) {
            return -1;
        }
        return (result << 8) | octet;
    }
}
