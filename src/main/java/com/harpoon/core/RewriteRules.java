package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.slf4j.LoggerFactory;

/**
 * Proxy'den geçen istek/yanıt wire metnine uygulanan "Rewrite Rules" kural listesi.
 * Thread-safe'tir; kurallar eklenme sırasıyla uygulanır. Wire baytları ISO-8859-1 olarak
 * metne çevrilir (bayt-karakter birebir), böylece ikili içerik bozulmaz.
 */
public final class RewriteRules {

    private final List<RewriteRule> rules = new CopyOnWriteArrayList<>();
    private volatile Runnable onChange = () -> { };

    /** Kurallar her değiştiğinde (ekleme/çıkarma) çağrılacak kancayı ayarlar (ör. projeye kaydetmek için). */
    public void onChange(Runnable hook) {
        this.onChange = hook == null ? () -> { } : hook;
    }

    public void add(RewriteRule r) {
        if (r != null) {
            rules.add(r);
            onChange.run();
        }
    }

    public void remove(RewriteRule r) {
        if (rules.remove(r)) {
            onChange.run();
        }
    }

    /** Proje klasöründeki dosyadan kuralları yükler; dosya yoksa/okunamazsa/bozuksa boş liste döner. */
    public static RewriteRules loadOrCreate(Path file) {
        RewriteRules rr = new RewriteRules();
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (line.isBlank()) {
                        continue;
                    }
                    String[] parts = line.split("\t", 4);
                    if (parts.length < 4) {
                        continue;
                    }
                    boolean enabled = Boolean.parseBoolean(parts[0]);
                    RewriteRule.Target target = RewriteRule.Target.RESPONSE.name()
                            .equals(LegacyNames.enumConstant(RewriteRule.Target.class, parts[1]))
                            ? RewriteRule.Target.RESPONSE : RewriteRule.Target.REQUEST;
                    rr.rules.add(new RewriteRule(enabled, target, unescape(parts[2]), unescape(parts[3])));
                }
            } catch (IOException e) {
                // okunamadı, boş başla
            }
        }
        return rr;
    }

    /** Kuralları proje klasöründeki dosyaya yazar (en-iyi-çaba; hata yalnızca loglanır). */
    public void save(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            List<String> lines = new ArrayList<>();
            for (RewriteRule r : rules()) {
                lines.add(r.isEnabled() + "\t" + r.target().name() + "\t"
                        + escape(r.matchRegex()) + "\t" + escape(r.replacement()));
            }
            TextLines.write(file, lines);
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(RewriteRules.class).warn("Could not save {}", file, e);
        }
    }

    /** Tab/satır-sonu içerebilen regex/replacement metnini tek satırlık kayıt için kaçışlar. */
    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String unescape(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                out.append(switch (next) {
                    case 't' -> '\t';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case '\\' -> '\\';
                    default -> next;
                });
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    /** Kuralların anlık kopyası. */
    public List<RewriteRule> rules() {
        return List.copyOf(rules);
    }

    /** Etkin {@link RewriteRule.Target#REQUEST} kurallarını sırayla uygular. */
    public byte[] applyRequest(byte[] wire) {
        return apply(wire, RewriteRule.Target.REQUEST, StandardCharsets.ISO_8859_1);
    }

    /** Etkin {@link RewriteRule.Target#RESPONSE} kurallarını sırayla uygular. */
    public byte[] applyResponse(byte[] wire) {
        return apply(wire, RewriteRule.Target.RESPONSE, StandardCharsets.ISO_8859_1);
    }

    /** Geçerli UTF-8 ise UTF-8, değilse ISO-8859-1 üzerinden istek kurallarını uygular (WS frame'leri için). */
    public byte[] applyRequestUtf8IfValid(byte[] payload) {
        if (payload == null || payload.length == 0 || rules.isEmpty()) {
            return payload;
        }
        return apply(payload, RewriteRule.Target.REQUEST,
                RawHttp.isValidUtf8(payload) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1);
    }

    /** Geçerli UTF-8 ise UTF-8, değilse ISO-8859-1 üzerinden yanıt kurallarını uygular (WS frame'leri için). */
    public byte[] applyResponseUtf8IfValid(byte[] payload) {
        if (payload == null || payload.length == 0 || rules.isEmpty()) {
            return payload;
        }
        return apply(payload, RewriteRule.Target.RESPONSE,
                RawHttp.isValidUtf8(payload) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1);
    }

    private byte[] apply(byte[] wire, RewriteRule.Target target, java.nio.charset.Charset charset) {
        if (wire == null || wire.length == 0 || rules.isEmpty()) {
            return wire;
        }
        String original = new String(wire, charset);
        String text = original;
        for (RewriteRule r : rules) {
            if (r.isEnabled() && r.target() == target) {
                try {
                    text = r.apply(text);
                } catch (StackOverflowError e) {
                    // r.apply() kendi içinde bunu zaten yakalıyor; bu ek katman, ileride regex
                    // dışı bir yoldan (ör. JDK'nın kendi iç uygulaması değişirse) buraya kadar
                    // sızabilecek bir StackOverflowError'ın TÜM pipeline'ı (ve dolayısıyla o
                    // isteğin/yanıtın proxy'den hiç geçememesini) çökertmemesi için — tek bir
                    // tehlikeli kural, diğer kuralların uygulanmasını engellemesin.
                }
            }
        }
        if (text.equals(original)) {
            return wire;
        }
        return text.getBytes(charset);
    }
}
