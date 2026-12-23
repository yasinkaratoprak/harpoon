package com.harpoon.core;

import java.util.regex.Pattern;

/**
 * Log mesajlarındaki hassas bilgileri (Authorization başlıkları, Cookie/Set-Cookie değerleri,
 * JWT token'ları, API anahtarları, parolalar ve özel anahtarlar) maskeleyen filtre.
 */
public final class DiagnosticsRedactor {

    private DiagnosticsRedactor() {
    }

    // Authorization: Bearer <token>, Authorization: Basic <creds> vb.
    private static final Pattern AUTHORIZATION_HEADER = Pattern.compile(
            "(?im)^([ \\t]*authorization\\s*:[ \\t]*)[^\\r\\n]+");

    // Cookie: ... ve Set-Cookie: ... başlıkları
    private static final Pattern COOKIE_HEADER = Pattern.compile(
            "(?im)^([ \\t]*(?:set-)?cookie\\s*:[ \\t]*)[^\\r\\n]+");

    // Satır içi Authorization / Cookie eşleşmesi (JSON, tek satır dump, sarılmış stack trace veya serbest metin için)
    private static final Pattern INLINE_AUTH = Pattern.compile(
            "(?i)\\b(authorization\\s*:\\s*)(?:(?:bearer|basic|digest|token|apikey|oauth)\\s+)?[^\\s\\r\\n,;]+");

    private static final Pattern INLINE_COOKIE = Pattern.compile(
            "(?i)\\b((?:set-)?cookie\\s*:\\s*)[^\\r\\n;]+(?:\\s*;\\s*(?:[A-Za-z0-9_!#$%&'*+.^`|~-]+\\s*=|HttpOnly\\b|Secure\\b|Partitioned\\b)[^\\r\\n;]*)*");

    // Bearer token (başlık dışında da olsa yakalar)
    private static final Pattern BEARER_TOKEN = Pattern.compile(
            "(?i)\\b(bearer\\s+)[A-Za-z0-9._~+/-]+=*");

    // JWT (JSON Web Token) - ReDoS önlemek için SecretScanner'daki gibi sınırlandırılmış uzunluklar
    private static final Pattern JWT = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{10,300}\\.[A-Za-z0-9_-]{10,3000}\\.[A-Za-z0-9_-]{10,1024}");

    // Tırnaklı değer: ters eğik çizgi sonraki karakteri kaçışlar; tekrar sayısı yığın taşmasın diye sınırlı
    private static final String QUOTED_VALUE = "\"[^\"\\\\]*+(?:\\\\.[^\"\\\\]*+){0,200}+\"|'[^'\\r\\n]*+'";

    private static final String CREDENTIAL_NAME = "(?:api[_-]?key|(?:access|auth|refresh|id)[_-]?token|client[_-]?secret|password|passwd|secret)";

    // Dize içindeki değerde kaçışlar iki kat yazılır (\\\"); değer yalnız tek kaçışlı tırnakta biter
    // JSON üyesi: "password":"...", "token":123 ya da dize içinde \"token\":\"...\"; tırnaklar kalır ki JSON geçerli kalsın
    private static final Pattern JSON_CREDENTIAL = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])((?:" + CREDENTIAL_NAME + "|token)(\\\\?[\"'])\\s*:\\s*)(?:" + QUOTED_VALUE
                    + "|\\\\\"[^\"\\\\]*+(?:\\\\\\\\(?:\\\\\\\\|\\\\\"|[^\"\\\\])[^\"\\\\]*+){0,200}+\\\\\"|\\\\?[\"'][^\\s\"',;\\\\]+|-?[0-9][0-9.eE+-]*)");

    // Yaygın anahtar-değer parametreleri: api_key=..., password=..., secret: ...
    private static final Pattern GENERIC_CREDENTIAL = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])(" + CREDENTIAL_NAME + "\\s*[:=]\\s*)(?:" + QUOTED_VALUE + "|[\"']?[^\\s\"',;]+[\"']?)");

    private static final Pattern BEFORE_QUOTED = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])(?:" + CREDENTIAL_NAME + "|token)[\"']?\\s{0,20}[:=]\\s{0,20}\"");

    // PEM formatında özel anahtar blokları
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile(
            "-----BEGIN (?:[A-Z0-9 ]+)?PRIVATE KEY-----[\\s\\S]*?-----END (?:[A-Z0-9 ]+)?PRIVATE KEY-----");

    // Bilinen servis token desenleri
    private static final Pattern SERVICE_TOKENS = Pattern.compile(
            "\\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[0-9A-Za-z-]{10,48}|AIza[0-9A-Za-z\\-_]{35})\\b");

    /**
     * Verilen metindeki tüm hassas bilgileri maskeler. Girdi null ise null, boş ise boş döner.
     */
    public static String redact(String message) {
        if (message == null || message.isEmpty()) {
            return message;
        }

        String s = message;

        // 1. Başlık satırları
        s = AUTHORIZATION_HEADER.matcher(s).replaceAll("$1[REDACTED]");
        s = COOKIE_HEADER.matcher(s).replaceAll("$1[REDACTED]");

        // 2. Özel anahtar blokları
        s = PEM_PRIVATE_KEY.matcher(s).replaceAll("[REDACTED_PRIVATE_KEY]");

        // 3. JWT token'lar
        s = JWT.matcher(s).replaceAll("[REDACTED_JWT]");

        // 4. Servis token'ları (AWS, GitHub, Slack, Google)
        s = SERVICE_TOKENS.matcher(s).replaceAll("[REDACTED_TOKEN]");

        // 5. Bearer token
        s = BEARER_TOKEN.matcher(s).replaceAll("$1[REDACTED]");

        // 6. Anahtar=Değer kimlik bilgileri
        s = LongQuotedValues.mask(s, BEFORE_QUOTED, "[REDACTED]");
        s = JSON_CREDENTIAL.matcher(s).replaceAll("$1$2[REDACTED]$2");
        s = GENERIC_CREDENTIAL.matcher(s).replaceAll("$1[REDACTED]");

        // 7. Satır içi başlık kalıntıları
        s = INLINE_AUTH.matcher(s).replaceAll("$1[REDACTED]");
        s = INLINE_COOKIE.matcher(s).replaceAll("$1[REDACTED]");

        return s;
    }
}
