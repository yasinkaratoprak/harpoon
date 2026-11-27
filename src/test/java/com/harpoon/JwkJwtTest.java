package com.harpoon;

import com.harpoon.core.Jwk;
import com.harpoon.core.Jwt;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JWK/JWKS parsing and RS/PS/ES signing and verification with generated keys; RFC 7515 vectors for interop. */
class JwkJwtTest {

    private static final String PAYLOAD = "{\"sub\":\"alice\",\"admin\":false}";

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec(curve));
        return g.generateKeyPair();
    }

    private static void roundTrip(String alg, KeyPair kp) {
        Jwk priv = Jwk.parse(Jwk.toJson(kp.getPublic(), kp.getPrivate(), "k1", true));
        Jwk pub = Jwk.parse(Jwk.toJson(kp.getPublic(), null, "k1", false));
        assertTrue(priv.hasPrivate());
        assertFalse(pub.hasPrivate());
        String header = "{\"alg\":\"" + alg + "\",\"kid\":\"k1\"}";
        String token = Jwt.sign(header, PAYLOAD, alg, priv);
        assertTrue(Jwt.verify(token, alg, pub), alg + " must verify with the public JWK");
        assertTrue(Jwt.verify(token, alg, priv), alg + " must verify with the private JWK too");

        Jwt.Parts p = Jwt.split(token);
        String tampered = p.headerB64() + "." + Jwt.encodeSegment("{\"sub\":\"alice\",\"admin\":true}") + "." + p.signatureB64();
        assertFalse(Jwt.verify(tampered, alg, pub), alg + " must reject a changed payload");
        assertFalse(Jwt.verify(p.headerB64() + "." + p.payloadB64() + ".AAAA", alg, pub), alg + " must reject a junk signature");
        assertThrows(IllegalArgumentException.class, () -> Jwt.sign(header, PAYLOAD, alg, pub),
                "signing needs the private part");
    }

    @Test
    void rsassaPkcs1() throws Exception {
        KeyPair kp = rsa();
        for (String alg : List.of("RS256", "RS384", "RS512")) {
            roundTrip(alg, kp);
        }
    }

    @Test
    void rsassaPss() throws Exception {
        KeyPair kp = rsa();
        for (String alg : List.of("PS256", "PS384", "PS512")) {
            roundTrip(alg, kp);
        }
    }

    @Test
    void ecdsaPerCurveWithFixedLengthSignatures() throws Exception {
        roundTrip("ES256", ec("secp256r1"));
        roundTrip("ES384", ec("secp384r1"));
        roundTrip("ES512", ec("secp521r1"));

        KeyPair kp = ec("secp256r1");
        Jwk k = Jwk.parse(Jwk.toJson(kp.getPublic(), kp.getPrivate(), "", true));
        String token = Jwt.sign("{\"alg\":\"ES256\"}", PAYLOAD, "ES256", k);
        assertEquals(64, Base64.getUrlDecoder().decode(Jwt.split(token).signatureB64()).length,
                "JOSE ES256 signatures are R||S, 32 + 32 bytes, not DER");
    }

    @Test
    void mismatchedAlgorithmKeyOrCurveFailsClearly() throws Exception {
        Jwk p256 = Jwk.parse(Jwk.toJson(ec("secp256r1").getPublic(), null, "", false));
        Jwk rsa = Jwk.parse(Jwk.toJson(rsa().getPublic(), null, "", false));
        String token = "eyJhbGciOiJFUzM4NCJ9.e30.AAAA";
        IllegalArgumentException curve = assertThrows(IllegalArgumentException.class, () -> Jwt.verify(token, "ES384", p256));
        assertEquals("ES384 needs a P-384 key; this key is P-256", curve.getMessage());
        IllegalArgumentException family = assertThrows(IllegalArgumentException.class, () -> Jwt.verify(token, "RS256", p256));
        assertTrue(family.getMessage().contains("needs an RSA key"), family.getMessage());
        IllegalArgumentException hs = assertThrows(IllegalArgumentException.class, () -> Jwt.verify(token, "HS256", rsa));
        assertTrue(hs.getMessage().contains("symmetric (oct)"), hs.getMessage());
        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> Jwt.verify(token, "EdDSA", rsa));
        assertTrue(unknown.getMessage().contains("Unsupported algorithm"), unknown.getMessage());
        assertFalse(Jwt.verify(token, "none", rsa), "none never verifies");
    }

    @Test
    void unsupportedKeyTypesAndCurvesAreReported() {
        IllegalArgumentException crv = assertThrows(IllegalArgumentException.class,
                () -> Jwk.parse("{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"AA\",\"y\":\"AA\"}"));
        assertTrue(crv.getMessage().contains("Unsupported curve \"secp256k1\""), crv.getMessage());
        IllegalArgumentException kty = assertThrows(IllegalArgumentException.class,
                () -> Jwk.parse("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AA\"}"));
        assertTrue(kty.getMessage().contains("Unsupported key type \"OKP\""), kty.getMessage());
        assertThrows(IllegalArgumentException.class, () -> Jwk.parse("{\"kty\":\"RSA\",\"e\":\"AQAB\"}"));
        assertThrows(IllegalArgumentException.class, () -> Jwk.parse("not json"));
        IllegalArgumentException set = assertThrows(IllegalArgumentException.class,
                () -> Jwk.parseSet("{\"keys\":[{\"kty\":\"oct\",\"k\":\"AQID\"},{\"kty\":\"nope\"}]}"));
        assertTrue(set.getMessage().startsWith("Key #2:"), set.getMessage());
    }

    @Test
    void jwksLookupByKid() throws Exception {
        KeyPair a = rsa();
        KeyPair b = ec("secp256r1");
        String jwks = "{\"keys\":[" + Jwk.toJson(a.getPublic(), null, "rsa-1", false) + ","
                + Jwk.toJson(b.getPublic(), null, "ec-1", false) + "]}";
        List<Jwk> keys = Jwk.parseSet(jwks);
        assertEquals(2, keys.size());
        assertEquals(Jwk.Type.EC, Jwk.byKid(keys, "ec-1").type());
        assertEquals("P-256", Jwk.byKid(keys, "ec-1").curve());
        assertEquals(Jwk.Type.RSA, Jwk.byKid(keys, "rsa-1").type());
        assertNull(Jwk.byKid(keys, "missing"));

        String token = Jwt.sign("{\"alg\":\"ES256\",\"kid\":\"ec-1\"}", PAYLOAD, "ES256",
                Jwk.parse(Jwk.toJson(b.getPublic(), b.getPrivate(), "ec-1", true)));
        String kid = Jwt.decodeSegment(Jwt.split(token).headerB64()).replaceAll(".*\"kid\":\"([^\"]+)\".*", "$1");
        assertTrue(Jwt.verify(token, "ES256", Jwk.byKid(keys, kid)));
        assertEquals(1, Jwk.parseSet(Jwk.toJson(a.getPublic(), null, "single", false)).size(), "a single JWK is a set of one");
        assertFalse(Jwk.byKid(keys, "rsa-1").describe().contains(Jwk.toJson(a.getPublic(), null, "", false)),
                "describe() never prints key material");
    }

    @Test
    void rfc7515HmacExampleVerifiesWithAnOctJwk() {
        // RFC 7515 Appendix A.1
        Jwk k = Jwk.parse("{\"kty\":\"oct\",\"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\"}");
        String token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
                + ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
                + ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assertTrue(Jwt.verify(token, "HS256", k));
        assertFalse(Jwt.verify(token, "HS384", k));
    }

    @Test
    void rfc7515Es256ExampleVerifies() {
        // RFC 7515 Appendix A.3
        Jwk k = Jwk.parse("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\","
                + "\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}");
        String token = "eyJhbGciOiJFUzI1NiJ9"
                + ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
                + ".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        assertTrue(Jwt.verify(token, "ES256", k));
    }

    @Test
    void existingHmacAndNoneBehaviourIsUnchanged() {
        String t = Jwt.assemble("{\"alg\":\"HS256\"}", PAYLOAD, "HS256", "secret");
        assertTrue(Jwt.verifyHs(t, "HS256", "secret"));
        assertEquals(Jwt.assemble("{\"alg\":\"none\"}", PAYLOAD, "none", null),
                Jwt.sign("{\"alg\":\"none\"}", PAYLOAD, "none", null));
        Jwk oct = Jwk.parse("{\"kty\":\"oct\",\"k\":\"" + Base64.getUrlEncoder().withoutPadding().encodeToString("secret".getBytes()) + "\"}");
        assertEquals(t, Jwt.sign("{\"alg\":\"HS256\"}", PAYLOAD, "HS256", oct), "an oct JWK signs like the same secret string");
    }

    @Test
    void notesExplainConfusionWithoutActingOnIt() throws Exception {
        Jwk rsaPub = Jwk.parse(Jwk.toJson(rsa().getPublic(), null, "r1", false));
        assertTrue(String.join("\n", Jwt.notes("{\"alg\":\"none\"}", "none", null, null)).contains("unsigned"));
        assertTrue(String.join("\n", Jwt.notes("{\"alg\":\"HS256\"}", "HS256", rsaPub, null)).contains("Key confusion"));
        String jku = String.join("\n", Jwt.notes("{\"alg\":\"RS256\",\"jku\":\"https://x/jwks\",\"kid\":\"zz\"}",
                "RS256", rsaPub, List.of(rsaPub)));
        assertTrue(jku.contains("key URL (jku)") && jku.contains("never fetches"), jku);
        assertTrue(jku.contains("kid \"zz\" is not in the loaded key set"), jku);
        assertTrue(String.join("\n", Jwt.notes("{\"alg\":\"RS256\",\"jwk\":{}}", "RS256", null, null)).contains("embeds its own key"));
        assertTrue(Jwt.notes("{\"alg\":\"RS256\",\"kid\":\"r1\"}", "RS256", rsaPub, List.of(rsaPub)).isEmpty());
        assertTrue(Jwt.notes("not json", "HS256", null, null).get(0).contains("not a JSON object"));
        assertNull(Jwt.jsonProblem("{\"a\":1}"));
        assertNotNull(Jwt.jsonProblem("{\"a\":"));
        assertNotNull(Jwt.jsonProblem("[1]"));
    }
}
