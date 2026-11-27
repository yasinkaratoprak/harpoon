package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One JSON Web Key (RFC 7517 / 7518): RSA, EC (P-256, P-384, P-521) or a symmetric {@code oct} key, parsed with the
 * shared {@link Json} codec into {@code java.security} keys. A JWKS ({@code {"keys": [...]}}) is a list of these,
 * looked up by {@code kid}. Unsupported key types and curves fail with a clear message instead of being skipped.
 *
 * <p>Key material is never printed: {@link #describe()} and {@link #toString()} show type, size, kid and whether a
 * private part is present.
 */
public final class Jwk {

    public enum Type { RSA, EC, OCT }

    private final Type type;
    private final String kid;
    private final String alg;
    private final String curve;
    private final PublicKey publicKey;
    private final PrivateKey privateKey;
    private final byte[] secret;

    private Jwk(Type type, String kid, String alg, String curve, PublicKey publicKey, PrivateKey privateKey, byte[] secret) {
        this.type = type;
        this.kid = kid;
        this.alg = alg;
        this.curve = curve;
        this.publicKey = publicKey;
        this.privateKey = privateKey;
        this.secret = secret;
    }

    public Type type() {
        return type;
    }

    /** {@code kid}, or {@code ""}. */
    public String kid() {
        return kid;
    }

    /** The {@code alg} the key declares, or {@code ""}. */
    public String alg() {
        return alg;
    }

    /** {@code P-256}, {@code P-384} or {@code P-521} for EC keys, else {@code ""}. */
    public String curve() {
        return curve;
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    /** {@code null} when the JWK has no private part ({@code d}). */
    public PrivateKey privateKey() {
        return privateKey;
    }

    public boolean hasPrivate() {
        return privateKey != null || secret != null;
    }

    /** HMAC key bytes of an {@code oct} key, else {@code null}. */
    public byte[] secret() {
        return secret == null ? null : secret.clone();
    }

    /** "RSA 2048-bit, kid=abc, public" — never key material. */
    public String describe() {
        String size = switch (type) {
            case RSA -> ((RSAPublicKey) publicKey).getModulus().bitLength() + "-bit";
            case EC -> curve;
            case OCT -> secret.length * 8 + "-bit";
        };
        return type + " " + size + (kid.isEmpty() ? "" : ", kid=" + kid) + (alg.isEmpty() ? "" : ", alg=" + alg)
                + (type == Type.OCT ? ", secret" : hasPrivate() ? ", private" : ", public");
    }

    @Override
    public String toString() {
        return "Jwk[" + describe() + "]";
    }

    // ---- parsing ----

    /** A single JWK object. */
    public static Jwk parse(String json) {
        return parse(Json.parse(json));
    }

    /**
     * A JWKS ({@code {"keys": [...]}}) or a single JWK. Every key must parse; the first bad one is reported with its
     * position.
     */
    public static List<Jwk> parseSet(String json) {
        JsonNode root = Json.parse(json);
        if (!root.has("keys")) {
            return List.of(parse(root));
        }
        if (!root.get("keys").isArray()) {
            throw new IllegalArgumentException("JWKS \"keys\" must be an array");
        }
        List<Jwk> out = new ArrayList<>();
        int i = 0;
        for (JsonNode k : root.get("keys")) {
            try {
                out.add(parse(k));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Key #" + (i + 1) + ": " + e.getMessage(), e);
            }
            i++;
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("The JWKS contains no keys");
        }
        return List.copyOf(out);
    }

    /** The key with this {@code kid}, or {@code null}. */
    public static Jwk byKid(List<Jwk> keys, String kid) {
        if (keys == null || kid == null) {
            return null;
        }
        for (Jwk k : keys) {
            if (kid.equals(k.kid())) {
                return k;
            }
        }
        return null;
    }

    public static Jwk parse(JsonNode n) {
        if (n == null || !n.isObject()) {
            throw new IllegalArgumentException("A JWK must be a JSON object");
        }
        String kty = text(n, "kty");
        String kid = n.path("kid").asText("");
        String alg = n.path("alg").asText("");
        try {
            return switch (kty) {
                case "RSA" -> rsa(n, kid, alg);
                case "EC" -> ec(n, kid, alg);
                case "oct" -> new Jwk(Type.OCT, kid, alg, "", null, null, bytes(n, "k"));
                case "" -> throw new IllegalArgumentException("The JWK has no \"kty\"");
                default -> throw new IllegalArgumentException("Unsupported key type \"" + kty + "\" (RSA, EC and oct are supported)");
            };
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Invalid " + kty + " key: " + e.getMessage(), e);
        }
    }

    private static Jwk rsa(JsonNode n, String kid, String alg) throws GeneralSecurityException {
        BigInteger mod = big(n, "n");
        BigInteger pub = big(n, "e");
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PublicKey publicKey = kf.generatePublic(new RSAPublicKeySpec(mod, pub));
        PrivateKey privateKey = null;
        if (n.has("d")) {
            BigInteger d = big(n, "d");
            if (n.has("p") && n.has("q") && n.has("dp") && n.has("dq") && n.has("qi")) {
                privateKey = kf.generatePrivate(new RSAPrivateCrtKeySpec(mod, pub, d, big(n, "p"), big(n, "q"),
                        big(n, "dp"), big(n, "dq"), big(n, "qi")));
            } else {
                privateKey = kf.generatePrivate(new RSAPrivateKeySpec(mod, d));
            }
        }
        return new Jwk(Type.RSA, kid, alg, "", publicKey, privateKey, null);
    }

    private static Jwk ec(JsonNode n, String kid, String alg) throws GeneralSecurityException {
        String crv = text(n, "crv");
        String std = switch (crv) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            case "P-521" -> "secp521r1";
            case "" -> throw new IllegalArgumentException("The EC key has no \"crv\"");
            default -> throw new IllegalArgumentException("Unsupported curve \"" + crv + "\" (P-256, P-384 and P-521 are supported)");
        };
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec(std));
        ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
        KeyFactory kf = KeyFactory.getInstance("EC");
        PublicKey publicKey = kf.generatePublic(new ECPublicKeySpec(new ECPoint(big(n, "x"), big(n, "y")), spec));
        PrivateKey privateKey = n.has("d") ? kf.generatePrivate(new ECPrivateKeySpec(big(n, "d"), spec)) : null;
        return new Jwk(Type.EC, kid, alg, crv, publicKey, privateKey, null);
    }

    // ---- export (generated test keys, "public part" display) ----

    /** The JWK JSON of a key pair (RSA or EC); {@code includePrivate} adds {@code d} (and the RSA CRT values). */
    public static String toJson(PublicKey pub, PrivateKey priv, String kid, boolean includePrivate) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (pub instanceof RSAPublicKey r) {
            m.put("kty", "RSA");
            if (kid != null && !kid.isEmpty()) {
                m.put("kid", kid);
            }
            m.put("n", b64(r.getModulus()));
            m.put("e", b64(r.getPublicExponent()));
            if (includePrivate && priv instanceof RSAPrivateCrtKey c) {
                m.put("d", b64(c.getPrivateExponent()));
                m.put("p", b64(c.getPrimeP()));
                m.put("q", b64(c.getPrimeQ()));
                m.put("dp", b64(c.getPrimeExponentP()));
                m.put("dq", b64(c.getPrimeExponentQ()));
                m.put("qi", b64(c.getCrtCoefficient()));
            } else if (includePrivate && priv instanceof RSAPrivateKey p) {
                m.put("d", b64(p.getPrivateExponent()));
            }
        } else if (pub instanceof ECPublicKey e) {
            int bits = e.getParams().getCurve().getField().getFieldSize();
            int len = (bits + 7) / 8;
            m.put("kty", "EC");
            if (kid != null && !kid.isEmpty()) {
                m.put("kid", kid);
            }
            m.put("crv", bits == 256 ? "P-256" : bits == 384 ? "P-384" : bits == 521 ? "P-521" : "?");
            m.put("x", b64(e.getW().getAffineX(), len));
            m.put("y", b64(e.getW().getAffineY(), len));
            if (includePrivate && priv instanceof ECPrivateKey p) {
                m.put("d", b64(p.getS(), len));
            }
        } else {
            throw new IllegalArgumentException("Only RSA and EC keys can be exported as JWK");
        }
        return Json.write(m);
    }

    // ---- helpers ----

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || !v.isTextual() ? "" : v.asText();
    }

    private static byte[] bytes(JsonNode n, String field) {
        String v = text(n, field);
        if (v.isEmpty()) {
            throw new IllegalArgumentException("The JWK has no \"" + field + "\"");
        }
        try {
            return Base64.getUrlDecoder().decode(v.replace("=", ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("\"" + field + "\" is not valid Base64url");
        }
    }

    private static BigInteger big(JsonNode n, String field) {
        return new BigInteger(1, bytes(n, field));
    }

    private static String b64(BigInteger v) {
        byte[] b = v.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            b = java.util.Arrays.copyOfRange(b, 1, b.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Fixed-length big-endian (EC coordinates, RFC 7518 6.2.1.2). */
    private static String b64(BigInteger v, int len) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[len];
        int copy = Math.min(raw.length, len);
        System.arraycopy(raw, raw.length - copy, out, len - copy, copy);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(out);
    }
}
