package com.harpoon.core;

import java.util.List;
import java.util.ArrayList;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Tek bir oturum yönetimi kuralı: belirli bir host desenine gelen yanıt bir tetikleyici koşulu
 * sağladığında (ör. 401/403 döndüğünde ya da yanıt "session expired" gibi bir metin içerdiğinde)
 * hangi macro'nun çalıştırılacağını ve çıkan değerin orijinal isteğe nasıl enjekte edileceğini
 * tanımlar.
 */
public final class SessionRule {

    /** Kuralın hangi yanıt koşulunda tetikleneceği. */
    public enum TriggerType {
        ALWAYS("Always"),
        STATUS_CODE("Status code"),
        RESPONSE_CONTENT("Response content");

        private final String label;

        TriggerType(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** Çıkarılan değerin isteğin neresine yazılacağı. */
    public enum InjectTarget {
        HEADER("Header"),
        COOKIE("Cookie"),
        BODY_PARAMETER("Body parameter");

        private final String label;

        InjectTarget(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    private volatile boolean enabled;
    private final TriggerType triggerType;
    /** DURUM_KODU için beklenen int kod, YANIT_ICERIK için aranan metin; HER_ZAMAN için kullanılmaz. */
    private final String triggerParam;
    private final String hostPattern;
    private final String macroName;
    private final String extractedVariableName;
    private final InjectTarget injectTarget;
    private final String injectName;

    public SessionRule(boolean enabled, TriggerType triggerType, String triggerParam, String hostPattern,
                       String macroName, String extractedVariableName, InjectTarget injectTarget, String injectName) {
        this.enabled = enabled;
        this.triggerType = triggerType == null ? TriggerType.ALWAYS : triggerType;
        this.triggerParam = triggerParam == null ? "" : triggerParam;
        this.hostPattern = hostPattern == null ? "" : hostPattern;
        this.macroName = macroName == null ? "" : macroName;
        this.extractedVariableName = extractedVariableName == null ? "" : extractedVariableName;
        this.injectTarget = injectTarget == null ? InjectTarget.HEADER : injectTarget;
        this.injectName = injectName == null ? "" : injectName;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public TriggerType triggerType() {
        return triggerType;
    }

    public String triggerParam() {
        return triggerParam;
    }

    public String hostPattern() {
        return hostPattern;
    }

    public String macroName() {
        return macroName;
    }

    public String extractedVariableName() {
        return extractedVariableName;
    }

    public InjectTarget injectTarget() {
        return injectTarget;
    }

    public String injectName() {
        return injectName;
    }

    /**
     * Bu kural host'a uygulanır mı (büyük/küçük harf duyarsız). Desen host'a birebir eşitse uyar.
     * Alt alan adlarını da kapsamak isteyen kullanıcı desenin başına "." ekler (ör. ".example.com"
     * "api.example.com" ve "v1.api.example.com" gibi alt alan adlarına uyar, ama kendisi "example.com"
     * host'una uymaz — ayrı bir kural olarak eklenmeli). Çıplak "example.com" deseni ise yalnızca
     * birebir o host'a uyar; "notexample.com" gibi yanlış pozitifleri önler. Host deseni boşsa hiçbir
     * host'a uymaz.
     */
    public boolean matchesHost(String host) {
        if (host == null || hostPattern.isEmpty()) {
            return false;
        }
        String h = host.strip().toLowerCase(Locale.ROOT);
        String pattern = hostPattern.strip().toLowerCase(Locale.ROOT);
        if (h.equals(pattern)) {
            return true;
        }
        // Alt alan adı eşleşmesi yalnızca desen "." ile başlıyorsa uygulanır (ör. ".example.com");
        // böylece çıplak "example.com" deseni "notexample.com" gibi bir host'a yanlışlıkla uymaz.
        return pattern.startsWith(".") && h.endsWith(pattern);
    }

    /** Tetikleyici koşulu bu yanıt için sağlandı mı ({@code responseWire} null ise false). */
    public boolean triggers(byte[] responseWire) {
        if (responseWire == null) {
            return false;
        }
        return switch (triggerType) {
            case ALWAYS -> true;
            case STATUS_CODE -> {
                try {
                    yield RawHttp.responseStatus(responseWire) == Integer.parseInt(triggerParam.strip());
                } catch (NumberFormatException e) {
                    yield false;
                }
            }
            case RESPONSE_CONTENT -> {
                if (triggerParam.isEmpty()) {
                    yield false;
                }
                try {
                    String textValue = RawHttp.toView(responseWire, true).text();
                    yield textValue.toLowerCase(Locale.ROOT).contains(triggerParam.toLowerCase(Locale.ROOT));
                } catch (RuntimeException e) {
                    yield false;
                }
            }
        };
    }

    /** WebSocket'ten gelen bir S2C frame'i için tetikleyici kontrolü. Durum kodu WS frame'inde
     * bulunmadığından {@link TriggerType#STATUS_CODE} burada hiçbir zaman eşleşmez. */
    public boolean triggersWebSocketPayload(byte[] payload) {
        if (payload == null) return false;
        return switch (triggerType) {
            case ALWAYS -> true;
            case STATUS_CODE -> false;
            case RESPONSE_CONTENT -> {
                if (triggerParam.isEmpty()) {
                    yield false;
                }
                var cs = RawHttp.isValidUtf8(payload) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
                yield new String(payload, cs).toLowerCase(Locale.ROOT)
                        .contains(triggerParam.toLowerCase(Locale.ROOT));
            }
        };
    }

    /**
     * {@code extractedValue}'yu isteğe {@link #injectTarget}/{@link #injectName}'e göre enjekte edip
     * YENİ wire döner. HEADER: o adlı başlığı ekler/üzerine yazar. COOKIE: Cookie başlığındaki o
     * çerezi ekler/değiştirir (Cookie başlığı yoksa ekler). GOVDE_PARAMETRESI: form-urlencoded
     * gövdede o parametreyi ekler/değiştirir (değer URL-kodlanır). Herhangi bir hata olursa istek
     * değişmeden geri döner (proxy'yi çökertmez).
     */
    public byte[] inject(byte[] requestWire, String extractedValue) {
        String value = extractedValue == null ? "" : extractedValue;
        try {
            RawHttp.View v = RawHttp.toView(requestWire, false);
            String textValue = v.text();
            int sep = textValue.indexOf("\n\n"); // RawHttp.toView başlık ile gövdeyi "\n\n" ile ayırır
            String head = sep < 0 ? textValue : textValue.substring(0, sep);
            String body = sep < 0 ? "" : textValue.substring(sep + 2);

            switch (injectTarget) {
                case HEADER -> head = addOrReplaceHeader(head, injectName, value);
                case COOKIE -> head = addOrReplaceCookie(head, injectName, value);
                case BODY_PARAMETER -> body = addOrReplaceBodyParameter(body, injectName, value);
            }
            return RawHttp.fromView(head + "\n\n" + body, v.bodyCharset());
        } catch (RuntimeException e) {
            // enjeksiyon başarısız: isteği olduğu gibi bırak
            return requestWire;
        }
    }

    // ---- enjeksiyon yardımcıları (başlık satırları "\n" ile ayrılmış metin üzerinde) ----

    private static String addOrReplaceHeader(String head, String name, String value) {
        List<String> out = new ArrayList<>();
        boolean found = false;
        for (String line : head.split("\n", -1)) {
            if (out.isEmpty() || !isHeader(line, name)) {
                out.add(line);
            } else if (!found) {
                out.add(name + ": " + value);
                found = true;
            }   // a second line would still carry the old credential
        }
        if (!found) {
            out.add(name + ": " + value); // bulunamadı: başlıkların sonuna ekle
        }
        return String.join("\n", out);
    }

    private static boolean isHeader(String line, String name) {
        int colon = line.indexOf(':');
        return colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase(name);
    }

    private static String addOrReplaceCookie(String head, String name, String value) {
        List<String> out = new ArrayList<>();
        boolean found = false;
        for (String line : head.split("\n", -1)) {
            if (out.isEmpty() || !isHeader(line, "Cookie")) {
                out.add(line);
                continue;
            }
            String cookies = line.substring(line.indexOf(':') + 1).strip();
            if (!found) {
                out.add("Cookie: " + updateCookieValue(cookies, name, value));
                found = true;
                continue;
            }
            // HTTP/2 clients send several Cookie lines: the old value must not go out in a later one.
            String others = java.util.Arrays.stream(cookies.split(";")).map(String::strip)
                    .filter(c -> !c.isEmpty() && !c.split("=", 2)[0].strip().equals(name))
                    .collect(java.util.stream.Collectors.joining("; "));
            if (!others.isEmpty()) {
                out.add("Cookie: " + others);
            }
        }
        if (!found) {
            out.add("Cookie: " + name + "=" + value); // Cookie başlığı yok: yeni ekle
        }
        return String.join("\n", out);
    }

    private static String updateCookieValue(String cookies, String name, String value) {
        StringBuilder out = new StringBuilder();
        boolean found = false;
        for (String part : cookies.split(";")) {
            String t = part.strip();
            if (t.isEmpty()) {
                continue;
            }
            int eq = t.indexOf('=');
            String existingName = eq < 0 ? t : t.substring(0, eq).strip();
            if (out.length() > 0) {
                out.append("; ");
            }
            if (existingName.equals(name)) {
                out.append(name).append('=').append(value);
                found = true;
            } else {
                out.append(t);
            }
        }
        if (!found) {
            if (out.length() > 0) {
                out.append("; ");
            }
            out.append(name).append('=').append(value);
        }
        return out.toString();
    }

    private static String addOrReplaceBodyParameter(String body, String name, String value) {
        String encoded = URLEncoder.encode(value, StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder();
        boolean found = false;
        for (String part : body.split("&")) {
            if (part.isEmpty()) {
                continue;
            }
            int eq = part.indexOf('=');
            String existingName = eq < 0 ? part : part.substring(0, eq);
            if (out.length() > 0) {
                out.append('&');
            }
            if (existingName.equals(name)) {
                out.append(name).append('=').append(encoded);
                found = true;
            } else {
                out.append(part);
            }
        }
        if (!found) {
            if (out.length() > 0) {
                out.append('&');
            }
            out.append(name).append('=').append(encoded);
        }
        return out.toString();
    }
}
