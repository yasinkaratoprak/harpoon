package com.harpoon;

import com.harpoon.core.Jwt;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtTest {

    @Test
    void assembleAndVerifyRoundTrip() {
        String token = Jwt.assemble("{\"alg\":\"HS256\"}", "{\"sub\":\"ali\"}", "HS256", "gizli-anahtar");
        assertTrue(Jwt.verifyHs(token, "HS256", "gizli-anahtar"));
        assertFalse(Jwt.verifyHs(token, "HS256", "yanlis-anahtar"));
    }

    @Test
    void noneAlgorithmProducesEmptySignature() {
        String token = Jwt.assemble("{\"alg\":\"none\"}", "{\"sub\":\"ali\"}", "none", null);
        assertTrue(token.endsWith("."), "none algoritmasinda imza bos olmali: " + token);
        Jwt.Parts parts = Jwt.split(token);
        assertEquals("", parts.signatureB64());
    }

    @Test
    void assembleWithoutSecretThrowsForHmac() {
        assertThrows(IllegalArgumentException.class, () -> Jwt.assemble("{}", "{}", "HS256", ""));
    }

    @Test
    void splitRejectsMalformedToken() {
        assertThrows(IllegalArgumentException.class, () -> Jwt.split("not-a-jwt"));
        assertThrows(IllegalArgumentException.class, () -> Jwt.split("a.b.c.d"));
    }

    @Test
    void encodeDecodeSegmentRoundTrip() {
        String encoded = Jwt.encodeSegment("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
        assertFalse(encoded.contains("="), "padding olmamali: " + encoded);
        assertEquals("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", Jwt.decodeSegment(encoded));
    }

    @Test
    void crackHmacSecretFindsCorrectCandidate() {
        String token = Jwt.assemble("{\"alg\":\"HS256\"}", "{}", "HS256", "sifre123");
        String found = Jwt.crackHmacSecret(token, "HS256", List.of("123456", "password", "sifre123", "admin"));
        assertEquals("sifre123", found);
    }

    @Test
    void crackHmacSecretReturnsNullWhenNoMatch() {
        String token = Jwt.assemble("{\"alg\":\"HS256\"}", "{}", "HS256", "gercek-sifre");
        assertNull(Jwt.crackHmacSecret(token, "HS256", List.of("123456", "password", "admin")));
    }

    @Test
    void rewriteHeaderAlgUpdatesExistingAlgFieldToNone() {
        String rewritten = Jwt.rewriteHeaderAlg("{\n  \"alg\": \"HS256\",\n  \"typ\": \"JWT\"\n}", "none");
        assertTrue(rewritten.contains("\"alg\": \"none\""), rewritten);
        String token = Jwt.assemble(rewritten, "{\"sub\":\"admin\"}", "none", null);
        Jwt.Parts parts = Jwt.split(token);
        assertTrue(Jwt.decodeSegment(parts.headerB64()).contains("\"alg\": \"none\""));
        assertEquals("", parts.signatureB64());
    }

    @Test
    void splitAndVerifyTolerateSurroundingWhitespaceAndNewlines() {
        String token = Jwt.assemble("{\"alg\":\"HS256\"}", "{\"sub\":\"ali\"}", "HS256", "gizli");
        assertTrue(Jwt.verifyHs("  " + token + "\r\n", "HS256", "gizli"));
        assertEquals("ali", Jwt.decodeSegment(Jwt.split("\n" + token + " \n").payloadB64()).contains("ali") ? "ali" : "");
    }
}
