package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * JWT (JSON Web Token) çalışma tezgahının iş mantığı: token'ı header/payload/signature
 * parçalarına ayırma, Base64url çözme/kodlama, HS256/384/512 ile (yeniden) imzalama ("none"
 * algoritmasıyla imzasız token üretimi dahil — alg confusion testleri için) ve bir wordlist'e
 * karşı zayıf HMAC secret denemesi.
 *
 * <p>Segmentler Base64url <-> düz UTF-8 metin olarak çözülür/kodlanır; kullanıcının düzenlediği metin
 * imzalanırken olduğu gibi kullanılır (geçersiz JSON da imzalanabilir — test için bilerek). {@link #jsonProblem}
 * ve {@link #notes} paylaşılan {@link Json} ile yalnızca bilgilendirici uyarı üretir.
 *
 * <p>JWK anahtarlarıyla ({@link Jwk}) asimetrik algoritmalar da desteklenir: RS256/384/512 (PKCS#1 v1.5),
 * PS256/384/512 (RSASSA-PSS, MGF1 aynı hash, tuz = hash uzunluğu) ve ES256/384/512 (ECDSA, imza RFC 7518'deki
 * sabit uzunluklu R||S biçiminde). Hepsi {@code java.security} ile; ek kripto bağımlılığı yoktur. Uyumsuz
 * alg/anahtar/eğri birleşimleri sessizce başarısız olmaz, açık bir {@link IllegalArgumentException} fırlatır.
 */
public final class Jwt {

    /** Every algorithm the workbench knows, in the order the UI lists them. */
    public static final List<String> ALGORITHMS = List.of("HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
            "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "none");

    /** {@code crackHmacSecret} ile en fazla işlenecek wordlist satırı sayısı. */
    public static final int MAX_WORDLIST_LINES = 200_000;
    private static final java.util.regex.Pattern ALG_FIELD =
            java.util.regex.Pattern.compile("(\"alg\"\\s*:\\s*\")[^\"]*(\")");

    private Jwt() {
    }

    /**
     * Header JSON metnindeki {@code "alg": "..."} alanını verilen algoritma adıyla günceller;
     * "Try alg:none" ve algoritma seçimi sırasında header ile imzanın tutarlı kalmasını sağlar.
     */
    public static String rewriteHeaderAlg(String headerText, String algorithm) {
        if (headerText == null || algorithm == null || algorithm.isEmpty()) {
            return headerText == null ? "" : headerText;
        }
        java.util.regex.Matcher m = ALG_FIELD.matcher(headerText);
        if (m.find()) {
            return m.replaceFirst("$1" + java.util.regex.Matcher.quoteReplacement(algorithm) + "$2");
        }
        return headerText;
    }

    /** Bir JWT'nin üç parçası (Base64url kodlu, henüz çözülmemiş). */
    public record Parts(String headerB64, String payloadB64, String signatureB64) {
    }

    /**
     * "xxx.yyy.zzz" formatını üçe böler; tam olarak 2 nokta yoksa IllegalArgumentException.
     * "none" algoritmasıyla üretilmiş imzasız token'lar ("header.payload.") da geçerlidir
     * (signatureB64 boş string olur) — bu da tam olarak iki nokta içerir.
     */
    public static Parts split(String token) {
        if (token == null) {
            throw new IllegalArgumentException("Invalid JWT: exactly two '.' characters expected");
        }
        String trimmed = token.trim();
        int first = trimmed.indexOf('.');
        int second = first < 0 ? -1 : trimmed.indexOf('.', first + 1);
        int third = second < 0 ? -1 : trimmed.indexOf('.', second + 1);
        if (first < 0 || second < 0 || third >= 0) {
            throw new IllegalArgumentException("Invalid JWT: exactly two '.' characters expected");
        }
        return new Parts(trimmed.substring(0, first), trimmed.substring(first + 1, second),
                trimmed.substring(second + 1));
    }

    /**
     * Base64 URL-safe segmenti (padding olsun/olmasın kabul eder) UTF-8 metne çevirir.
     * Geçersiz Base64'te IllegalArgumentException.
     */
    public static String decodeSegment(String base64url) {
        return new String(decodeSegmentBytes(base64url), StandardCharsets.UTF_8);
    }

    /** UTF-8 metni Base64 URL-safe, PADDING'SİZ olarak kodlar. */
    public static String encodeSegment(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * headerText ve payloadText'i (kullanıcının düzenlediği HAM metin, JSON doğrulaması YAPILMAZ)
     * encodeSegment ile kodlayıp algorithm'e göre imzalayıp tam token'ı ("header.payload.signature")
     * birleştirir. algorithm "HS256"/"HS384"/"HS512" ya da "none" olabilir ("none" için imza boş
     * string olur, token "header.payload." şeklinde biter — imzasız token, alg confusion testleri
     * için). "none" dışında secret null/boş ise ya da algoritma bilinmiyorsa IllegalArgumentException.
     */
    public static String assemble(String headerText, String payloadText, String algorithm, String secret) {
        String headerB64 = encodeSegment(headerText);
        String payloadB64 = encodeSegment(payloadText);
        String signingInput = headerB64 + "." + payloadB64;
        if ("none".equals(algorithm)) {
            return signingInput + ".";
        }
        String macAlgorithm = macAlgorithmFor(algorithm);
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("A secret is required for this algorithm");
        }
        byte[] signature = hmac(macAlgorithm, secret, signingInput);
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
    }

    /**
     * Token'ın imzasının, header+payload'ın verilen secret+algoritma ile yeniden hesaplanan HMAC
     * imzasına eşit olup olmadığını kontrol eder. Token formatı geçersizse ya da algoritma
     * desteklenmiyorsa (ör. "none") false döner, istisna fırlatmaz.
     */
    public static boolean verifyHs(String token, String algorithm, String secret) {
        Parts parts;
        String macAlgorithm;
        try {
            parts = split(token);
            macAlgorithm = macAlgorithmFor(algorithm);
        } catch (IllegalArgumentException e) {
            return false;
        }
        try {
            byte[] expected = hmac(macAlgorithm, secret == null ? "" : secret,
                    parts.headerB64() + "." + parts.payloadB64());
            byte[] actual = decodeSegmentBytes(parts.signatureB64());
            return MessageDigest.isEqual(expected, actual);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * wordlist'teki (boş satırlar atlanır) her satırı sırayla HMAC secret olarak dener
     * (verifyHs mantığıyla), eşleşen İLK satırı döner; hiçbiri eşleşmezse null. En fazla
     * {@value #MAX_WORDLIST_LINES} satır işler (listenin ilk {@value #MAX_WORDLIST_LINES}
     * elemanı, fazlası sessizce yok sayılır). Token formatı geçersizse IllegalArgumentException
     * fırlatır (kullanıcı hatası, yutulmaz); algoritma desteklenmiyorsa (ör. "none") hiçbir
     * secret eşleşemeyeceğinden null döner.
     */
    public static String crackHmacSecret(String token, String algorithm, List<String> wordlist) {
        Parts parts = split(token);
        String macAlgorithm;
        byte[] expected;
        try {
            macAlgorithm = macAlgorithmFor(algorithm);
            expected = decodeSegmentBytes(parts.signatureB64());
        } catch (IllegalArgumentException e) {
            return null;
        }
        String signingInput = parts.headerB64() + "." + parts.payloadB64();
        int limit = Math.min(wordlist.size(), MAX_WORDLIST_LINES);
        for (int i = 0; i < limit; i++) {
            String candidate = wordlist.get(i);
            if (candidate == null || candidate.isEmpty()) {
                continue;
            }
            byte[] actual;
            try {
                actual = hmac(macAlgorithm, candidate, signingInput);
            } catch (RuntimeException e) {
                continue;
            }
            if (MessageDigest.isEqual(expected, actual)) {
                return candidate;
            }
        }
        return null;
    }

    // ---- JWK anahtarlarıyla imzalama / doğrulama ----

    /**
     * {@link #assemble(String, String, String, String)} gibi, ama anahtar bir JWK: HS256/384/512 için {@code oct}, RS ve PS ailesi için
     * özel kısmı olan RSA, ES ailesi için özel kısmı olan doğru eğrideki EC anahtarı. "none" anahtar istemez.
     *
     * @throws IllegalArgumentException desteklenmeyen algoritma, yanlış anahtar türü/eğri ya da özel kısım yok
     */
    public static String sign(String headerText, String payloadText, String algorithm, Jwk key) {
        String signingInput = encodeSegment(headerText) + "." + encodeSegment(payloadText);
        if ("none".equals(algorithm)) {
            return signingInput + ".";
        }
        if (key == null) {
            throw new IllegalArgumentException("A key is required for " + algorithm);
        }
        byte[] input = signingInput.getBytes(StandardCharsets.UTF_8);
        byte[] signature;
        if (isHmac(algorithm)) {
            signature = hmacBytes(macAlgorithmFor(algorithm), octSecret(algorithm, key), input);
        } else {
            checkKey(algorithm, key);
            if (key.privateKey() == null) {
                throw new IllegalArgumentException("Signing with " + algorithm + " needs a private key (the JWK has no \"d\")");
            }
            try {
                Signature sig = signatureFor(algorithm);
                sig.initSign(key.privateKey());
                sig.update(input);
                signature = sig.sign();
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("Signing with " + algorithm + " failed: " + e.getMessage(), e);
            }
        }
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
    }

    /**
     * Verifies {@code token} with a JWK. A bad signature is {@code false}; an algorithm/key mismatch or an
     * unsupported algorithm is an {@link IllegalArgumentException} with a clear message, never a silent
     * {@code false}. "none" never verifies.
     */
    public static boolean verify(String token, String algorithm, Jwk key) {
        Parts parts = split(token);
        if ("none".equals(algorithm)) {
            return false;
        }
        if (key == null) {
            throw new IllegalArgumentException("A key is required to verify " + algorithm);
        }
        byte[] input = (parts.headerB64() + "." + parts.payloadB64()).getBytes(StandardCharsets.UTF_8);
        byte[] actual;
        try {
            actual = decodeSegmentBytes(parts.signatureB64());
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (isHmac(algorithm)) {
            return MessageDigest.isEqual(hmacBytes(macAlgorithmFor(algorithm), octSecret(algorithm, key), input), actual);
        }
        checkKey(algorithm, key);
        try {
            Signature sig = signatureFor(algorithm);
            sig.initVerify(key.publicKey());
            sig.update(input);
            return sig.verify(actual);
        } catch (java.security.SignatureException e) {
            return false; // bozuk/yanlış uzunlukta imza: geçersiz
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Verifying with " + algorithm + " failed: " + e.getMessage(), e);
        }
    }

    /** {@code null} when {@code text} is a JSON object, otherwise a short reason (informational). */
    public static String jsonProblem(String text) {
        try {
            JsonNode n = Json.parse(text == null ? "" : text);
            return n.isObject() ? null : "not a JSON object";
        } catch (IllegalArgumentException e) {
            return "not valid JSON";
        }
    }

    /**
     * Informational notes about a token header and the key in use: unsigned tokens, RS→HS key confusion, key
     * URLs or embedded keys in the header, a kid that is not in the loaded set, a key declared for another
     * algorithm. Nothing here sends traffic or changes the token; it only explains what a server should reject.
     *
     * @param key the key selected for verify/sign, or {@code null}
     * @param set the loaded JWKS, or {@code null}
     */
    public static List<String> notes(String headerText, String selectedAlg, Jwk key, List<Jwk> set) {
        List<String> out = new ArrayList<>();
        JsonNode h = null;
        try {
            JsonNode n = Json.parse(headerText == null ? "" : headerText);
            h = n.isObject() ? n : null;
        } catch (IllegalArgumentException ignored) {
            // aşağıda not olarak söylenir
        }
        if (h == null) {
            out.add("The header is not a JSON object; most servers reject such a token outright.");
            return out;
        }
        String alg = h.path("alg").asText("");
        if (alg.isEmpty()) {
            out.add("The header has no \"alg\".");
        } else if (alg.equalsIgnoreCase("none")) {
            out.add("alg is \"" + alg + "\": the token is unsigned. A server must reject it.");
        } else if (!ALGORITHMS.contains(alg)) {
            out.add("alg \"" + alg + "\" is not one Harpoon can verify.");
        }
        if (selectedAlg != null && !alg.isEmpty() && !selectedAlg.equals(alg)) {
            out.add("The selected algorithm (" + selectedAlg + ") differs from the header's (" + alg + ").");
        }
        String effective = selectedAlg != null ? selectedAlg : alg;
        if (isHmac(effective) && key != null && key.type() != Jwk.Type.OCT) {
            out.add("Key confusion: " + effective + " with a " + key.type() + " public key. A server that accepts "
                    + "HMAC tokens checked against its public key would accept anything signed with that public key "
                    + "as the secret; a correct server pins one algorithm per key.");
        }
        if (h.has("jku") || h.has("x5u")) {
            out.add("The header names a key URL (" + (h.has("jku") ? "jku" : "x5u") + "). Servers must only use "
                    + "allow-listed key URLs; Harpoon never fetches it.");
        }
        if (h.has("jwk")) {
            out.add("The header embeds its own key (jwk). Servers must not trust a key that comes with the token.");
        }
        if (h.has("crit")) {
            out.add("The header has \"crit\"; a server must reject it unless it understands every listed extension.");
        }
        String kid = h.path("kid").asText("");
        if (!kid.isEmpty() && set != null && !set.isEmpty() && Jwk.byKid(set, kid) == null) {
            out.add("kid \"" + kid + "\" is not in the loaded key set.");
        }
        if (key != null && !key.alg().isEmpty() && effective != null && !effective.isEmpty()
                && !effective.equals("none") && !key.alg().equals(effective)) {
            out.add("The key is declared for " + key.alg() + ", the token uses " + effective + ".");
        }
        return out;
    }

    private static boolean isHmac(String algorithm) {
        return algorithm != null && algorithm.startsWith("HS");
    }

    private static byte[] octSecret(String algorithm, Jwk key) {
        if (key.type() != Jwk.Type.OCT) {
            throw new IllegalArgumentException(algorithm + " needs a symmetric (oct) key; this key is " + key.type()
                    + ". Paste the secret in the Secret field instead, or use an oct JWK.");
        }
        return key.secret();
    }

    /** Algorithm family vs key type, and for ES the curve (ES256 = P-256, ES384 = P-384, ES512 = P-521). */
    private static void checkKey(String algorithm, Jwk key) {
        String family = algorithm.length() >= 2 ? algorithm.substring(0, 2) : "";
        switch (family) {
            case "RS", "PS" -> {
                if (key.type() != Jwk.Type.RSA || !(key.publicKey() instanceof RSAKey)) {
                    throw new IllegalArgumentException(algorithm + " needs an RSA key; this key is " + key.type());
                }
            }
            case "ES" -> {
                if (key.type() != Jwk.Type.EC || !(key.publicKey() instanceof ECKey ec)) {
                    throw new IllegalArgumentException(algorithm + " needs an EC key; this key is " + key.type());
                }
                String needed = switch (algorithm) {
                    case "ES256" -> "P-256";
                    case "ES384" -> "P-384";
                    case "ES512" -> "P-521";
                    default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
                };
                if (!needed.equals(key.curve())) {
                    throw new IllegalArgumentException(algorithm + " needs a " + needed + " key; this key is " + key.curve());
                }
            }
            default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        }
    }

    private static Signature signatureFor(String algorithm) throws GeneralSecurityException {
        return switch (algorithm) {
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "RS384" -> Signature.getInstance("SHA384withRSA");
            case "RS512" -> Signature.getInstance("SHA512withRSA");
            case "PS256" -> pss("SHA-256", MGF1ParameterSpec.SHA256, 32);
            case "PS384" -> pss("SHA-384", MGF1ParameterSpec.SHA384, 48);
            case "PS512" -> pss("SHA-512", MGF1ParameterSpec.SHA512, 64);
            // JOSE ECDSA imzası DER değil, sabit uzunluklu R||S (IEEE P1363) biçimindedir.
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
            case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
            default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        };
    }

    private static Signature pss(String hash, MGF1ParameterSpec mgf, int salt) throws GeneralSecurityException {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(new PSSParameterSpec(hash, "MGF1", mgf, salt, PSSParameterSpec.TRAILER_FIELD_BC));
        return s;
    }

    private static byte[] hmacBytes(String macAlgorithm, byte[] key, byte[] input) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("The oct key is empty");
        }
        try {
            Mac mac = Mac.getInstance(macAlgorithm);
            mac.init(new SecretKeySpec(key, macAlgorithm));
            return mac.doFinal(input);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("Failed to compute HMAC: " + e.getMessage(), e);
        }
    }

    // ---- yardımcılar ----

    private static byte[] decodeSegmentBytes(String base64url) {
        int rem = base64url.length() % 4;
        String padded = rem == 0 ? base64url : base64url + "=".repeat(4 - rem);
        try {
            return Base64.getUrlDecoder().decode(padded);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64url segment: " + e.getMessage(), e);
        }
    }

    /** "HS256"/"HS384"/"HS512" -> "HmacSHA256" vb.; başka her değer için IllegalArgumentException. */
    private static String macAlgorithmFor(String algorithm) {
        if (algorithm == null) {
            throw new IllegalArgumentException("Unsupported algorithm: null");
        }
        return switch (algorithm) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        };
    }

    private static byte[] hmac(String macAlgorithm, String secret, String signingInput) {
        try {
            Mac mac = Mac.getInstance(macAlgorithm);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), macAlgorithm));
            return mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("Failed to compute HMAC: " + e.getMessage(), e);
        }
    }
}
