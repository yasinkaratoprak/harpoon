package com.harpoon.core;

import com.harpoon.core.check.Matcher;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Oturum yenileme için sırayla çalıştırılan bir istek dizisi ("macro").
 * Login akışını adım adım tekrar oynatıp yanıtlardan
 * taze bir token/çerez çıkarmak için kullanılır. Yetkili pentest / CTF laboratuvarı içindir.
 *
 * <p>Her adım sabit bir ham HTTP istek metni ({@code requestTemplate}) ve opsiyonel bir çıkarma
 * regex'i taşır. Önceki adımlarda çıkarılan değerler sonraki adımların şablonunda
 * {@code {{değişkenAdı}}} kalıbıyla kullanılabilir (basit metin değişimi).
 */
public final class Macro implements SessionAction {

    /** Sırayla gönderilecek tek bir adım: sabit bir istek şablonu + (opsiyonel) yanıttan değer çıkaran regex. */
    public record Step(String requestTemplate, String extractRegexOrNull, String variableName) {
    }

    /** Adımlar arası nezaket gecikmesi (hedefi bombalamamak için); ActiveScanner deseniyle tutarlı. */
    private static final long DELAY_BETWEEN_STEPS_MS = 200L;

    private final String name;
    private final List<Step> steps;

    public Macro(String name, List<Step> steps) {
        this.name = name == null ? "" : name;
        this.steps = steps == null ? List.of() : List.copyOf(steps);
    }

    @Override
    public String name() {
        return name;
    }

    public List<Step> steps() {
        return steps;
    }

    /**
     * Adımları {@code host/port/tls} hedefine karşı SIRAYLA, tek iş parçacığında bloklayıcı olarak
     * ({@code upstream.send(...).join()}) gönderir ve adımlar arasında ~200ms bekler.
     *
     * <p>Her adımın şablonundaki {@code {{değişken}}} kalıpları, ÖNCEKİ adımlarda çıkarılmış
     * değerlerle değiştirilir. Adımın çıkarma regex'i doluysa, yanıt metninden (gzip/deflate
     * çözülerek) 1. grup yakalanıp {@code variableName} altında saklanır; eşleşme yoksa o değişken
     * boş string kalır (hata fırlatılmaz, akış sürer). Aynı değişken adı tekrarlanırsa son değer
     * geçerli olur.
     *
     * @return tüm adımlarda çıkarılan değişken adı -> değer eşlemesi (ekleme sırası korunur)
     */
    @Override
    public Map<String, String> run(RequestSender upstream, String host, int port, boolean tls) {
        Map<String, String> variables = new LinkedHashMap<>();
        for (int i = 0; i < steps.size(); i++) {
            Step step = steps.get(i);
            if (i > 0) {
                pause(DELAY_BETWEEN_STEPS_MS);
            }
            // Şablonu önceki adımların değerleriyle doldur, ham metni wire'a çevir ve gönder.
            String textValue = fill(step.requestTemplate(), variables);
            byte[] requestWire = RawHttp.fromView(textValue, StandardCharsets.ISO_8859_1);
            byte[] responseWire = upstream.send(host, port, tls, requestWire).join();

            String regex = step.extractRegexOrNull();
            String variable = step.variableName();
            if (regex != null && !regex.isEmpty() && variable != null && !variable.isEmpty()) {
                variables.put(variable, extract(regex, responseWire));
            }
        }
        return variables;
    }

    /**
     * Şablondaki {@code {{ad}}} kalıplarını eldeki değerlerle TEK GEÇİŞTE (eşzamanlı) değiştirir.
     *
     * <p>Değişkenler sırayla {@code String.replace} ile aynı büyüyen metin üzerinde değiştirilirse,
     * önceki bir değişkenin değerinde tesadüfen/kötücül olarak bulunan {@code {{sonrakiDeğişken}}}
     * metni (ör. Angular/Vue/Handlebars yanıt gövdelerinde) sonraki adımda yeniden ikame edilip
     * gizli bir token'ı opak bir taşıyıcı değere sızdırabilir. Bu yüzden yalnızca orijinal şablon
     * soldan sağa taranır; eklenen değerlerin içi asla yeniden taranmaz.
     */
    static String fill(String template, Map<String, String> values) {
        if (template == null || template.isEmpty()) {
            return "";
        }
        if (values == null || values.isEmpty()) {
            return template;
        }
        StringBuilder out = null;
        int pos = 0;
        while (pos < template.length()) {
            int bestIdx = -1;
            String bestToken = null;
            String bestVal = null;
            for (Map.Entry<String, String> e : values.entrySet()) {
                String key = e.getKey();
                if (key == null || key.isEmpty()) {
                    continue;
                }
                String token = "{{" + key + "}}";
                int idx = template.indexOf(token, pos);
                if (idx >= 0 && (bestIdx < 0 || idx < bestIdx)) {
                    bestIdx = idx;
                    bestToken = token;
                    bestVal = e.getValue() == null ? "" : e.getValue();
                }
            }
            if (bestIdx < 0) {
                break;
            }
            if (out == null) {
                out = new StringBuilder(template.length() + 32);
            }
            out.append(template, pos, bestIdx).append(bestVal);
            pos = bestIdx + bestToken.length();
        }
        if (out == null) {
            return template;
        }
        return out.append(template, pos, template.length()).toString();
    }

    /**
     * Yanıt metninden regex'in ilk eşleşmesindeki 1. grubu döner (grup yoksa tüm eşleşme). Eşleşme
     * yoksa ya da regex/ayrıştırma hata verirse boş string döner — çağıran akış hiç durmaz.
     */
    private static String extract(String regex, byte[] responseWire) {
        try {
            String body = RawHttp.toView(responseWire, true).text();
            String g = Matcher.search(Pattern.compile(regex), body,
                    m -> m.find() ? m.group(m.groupCount() >= 1 ? 1 : 0) : null);
            return g == null ? "" : g;
        } catch (RuntimeException e) {
            // geçersiz regex, zaman sınırını aşan regex ya da ayrıştırma hatası: değişken boş kalır, akış durmaz
        }
        return "";
    }

    private static void pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
