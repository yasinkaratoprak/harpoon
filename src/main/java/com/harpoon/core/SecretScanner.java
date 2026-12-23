package com.harpoon.core;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Trafikte (istek + yanıt) sızdırılmış sır/kimlik bilgisi izleri arayan, tamamen pasif
 * (hiçbir ek istek atmayan, yalnızca gözlem yapan) bir tarayıcı. {@link PassiveScanner} ile aynı
 * desende: {@code scan(Entry)} çağrıldığında bulunan {@link Issue}'ları döner, bulgu yoksa boş liste.
 *
 * <p>Desenler kamuya açık, yaygın bilinen token biçimlerine (AWS, Slack, Google, GitHub, PEM anahtar
 * blokları) ve genel "anahtar=yüksek-entropili-değer" sezgisine dayanır; herhangi bir üçüncü tarafın
 * özel/telifli kural listesi kopyalanmamıştır.
 */
public final class SecretScanner {

    private SecretScanner() {
    }

    private record Rule(String title, Severity severity, Pattern pattern) {
    }

    private static final List<Rule> RULES = List.of(
            new Rule("AWS access key (Access Key ID)", Severity.HIGH,
                    Pattern.compile("(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
            new Rule("Private key block (PEM private key)", Severity.HIGH,
                    Pattern.compile("-----BEGIN (RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----")),
            new Rule("Slack token", Severity.HIGH,
                    Pattern.compile("xox[baprs]-[0-9A-Za-z-]{10,48}")),
            new Rule("Google API key", Severity.HIGH,
                    Pattern.compile("AIza[0-9A-Za-z\\-_]{35}")),
            new Rule("GitHub token", Severity.HIGH,
                    Pattern.compile("gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}")),
            // Her {n,} grubu SINIRLI (n,m} olmalı: sınırsız bir grubun ardından bazı metinlerde HİÇ
            // bulunmayabilecek bir literal "." gelirse, regex motoru grubu bir karakter azaltıp
            // noktayı yeniden aramayı metnin SONUNA kadar tekrarlar (ReDoS) — "eyJ" ile başlayıp
            // hiç nokta içermeyen (ya da organik olarak nokta-seyrek) bir gövdede bu, 4MB'lık bir
            // girdide ~35 saniyeye kadar çıkan ÖLÇÜLMÜŞ bir kuadratik yavaşlamaya yol açıyordu.
            // Sınırlar gerçek JWT segment boylarına göre bolca cömert (header/signature nadiren
            // birkaç yüz karakteri geçer, payload bile çoğu uygulamada birkaç bin karakteri
            // geçmez); daha büyük, meşru bir JWT varsa "bilgi" niteliğindeki bu sinyal onu
            // atlayabilir — bu, saldırgan girdide saniyeler süren bir UI donmasına karşı kabul
            // edilebilir bir tradeoff.
            new Rule("JWT observed (informational, not a leak by itself)", Severity.INFO,
                    Pattern.compile("eyJ[A-Za-z0-9_-]{10,300}\\.[A-Za-z0-9_-]{10,3000}\\.[A-Za-z0-9_-]{10,300}")));

    /**
     * "anahtar=değer" / "anahtar: değer" / {@code "anahtar":"değer"} (JSON) biçiminde,
     * yüksek entropili değerleri yakalayan genel kural.
     */
    private static final Pattern GENERIC_SECRET = Pattern.compile(
            "(?i)(api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)"
                    + "\\\\?[\"']?\\s*[:=]\\s*\\\\?[\"']?([A-Za-z0-9+/_\\-]{20,100})[\"']?");

    private static final int MAX_MATCHES_PER_RULE = 20;

    /** Verilen kaydın isteğini ve yanıtını (varsa) tarar; bulgu yoksa boş liste döner. */
    public static List<Issue> scan(Entry entry) {
        List<Issue> issues = new ArrayList<>();
        scanText(safeText(entry.request()), entry, issues);
        if (entry.response() != null) {
            scanText(safeText(entry.response()), entry, issues);
        }
        return issues;
    }

    private static void scanText(String text, Entry entry, List<Issue> issues) {
        if (text.isEmpty()) {
            return;
        }
        for (Rule rule : RULES) {
            Matcher m = rule.pattern().matcher(text);
            int found = 0;
            while (m.find() && found < MAX_MATCHES_PER_RULE) {
                String match = m.group();
                if (isKnownExamplePlaceholder(match)) {
                    continue;
                }
                issues.add(new Issue(rule.severity(), rule.title(),
                        "Matching pattern found in traffic: " + mask(match), entry.host(), entry.path()));
                found++;
            }
        }
        Matcher gm = GENERIC_SECRET.matcher(text);
        int found = 0;
        while (gm.find() && found < MAX_MATCHES_PER_RULE) {
            String value = gm.group(2);
            if (shannonEntropy(value) >= 3.5 && !isWords(value)) {
                issues.add(new Issue(Severity.MEDIUM, "Possible leaked secret (high-entropy value)",
                        "Found a high-entropy value associated with key name '" + gm.group(1) + "': "
                                + mask(value), entry.host(), entry.path()));
                found++;
            }
        }
    }

    private static final Pattern WORD = Pattern.compile("[A-Za-z]*|v?[0-9]{1,4}");

    /**
     * Whether a value is a name or a path rather than a key: no digit at all ({@code forgotPasswordInstructions}), or
     * several words and short numbers with separators between them ({@code /api/v2/forgot-password}). Words are varied
     * enough to pass the entropy test; a random value of this length without a digit is rare.
     */
    private static boolean isWords(String value) {
        String[] parts = value.split("[/_+-]");
        return value.chars().noneMatch(Character::isDigit)
                || parts.length > 2 && java.util.Arrays.stream(parts).allMatch(p -> WORD.matcher(p).matches());
    }

    /** Resmi dokümantasyonlarda geçen bilinen örnek yer tutucuları (ör. AWS AKIA...EXAMPLE) eler. */
    private static boolean isKnownExamplePlaceholder(String match) {
        return match.startsWith("AKIA") && match.endsWith("EXAMPLE");
    }

    /** Değerin başını/sonunu gösterip ortasını gizler (raporda tam secret'ı ifşa etmemek için). */
    private static String mask(String value) {
        if (value.length() <= 10) {
            return value.substring(0, Math.min(4, value.length())) + "…";
        }
        return value.substring(0, 6) + "…" + value.substring(value.length() - 4);
    }

    private static double shannonEntropy(String s) {
        if (s.isEmpty()) {
            return 0;
        }
        int[] counts = new int[256];
        for (int i = 0; i < s.length(); i++) {
            counts[s.charAt(i) & 0xFF]++;
        }
        double entropy = 0;
        for (int c : counts) {
            if (c == 0) {
                continue;
            }
            double p = (double) c / s.length();
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    private static String safeText(byte[] wire) {
        try {
            return RawHttp.toView(wire, true).text();
        } catch (RuntimeException e) {
            return "";
        }
    }
}
