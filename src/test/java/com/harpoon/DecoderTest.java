package com.harpoon;

import com.harpoon.core.DecodeOp;
import com.harpoon.core.Decoder;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DecoderTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    @Test
    void urlRoundTrip() {
        byte[] original = bytes("Harpoon test: a b+c&d=%20şğü");
        byte[] encoded = Decoder.apply(DecodeOp.URL_ENCODE, original);
        byte[] decoded = Decoder.apply(DecodeOp.URL_DECODE, encoded);
        assertArrayEquals(original, decoded);
    }

    @Test
    void urlEncodeUsesPlusForSpace() {
        byte[] encoded = Decoder.apply(DecodeOp.URL_ENCODE, bytes("a b"));
        assertEquals("a+b", text(encoded));
    }

    @Test
    void base64RoundTrip() {
        byte[] original = bytes("Harpoon Base64 testi 123");
        byte[] encoded = Decoder.apply(DecodeOp.BASE64_ENCODE, original);
        byte[] decoded = Decoder.apply(DecodeOp.BASE64_DECODE, encoded);
        assertArrayEquals(original, decoded);
    }

    @Test
    void hexRoundTrip() {
        byte[] original = bytes("Hex round-trip: \u0000\u0001ÿ");
        byte[] encoded = Decoder.apply(DecodeOp.HEX_ENCODE, original);
        byte[] decoded = Decoder.apply(DecodeOp.HEX_DECODE, encoded);
        assertArrayEquals(original, decoded);
    }

    @Test
    void hexDecodeAcceptsUppercase() {
        byte[] decoded = Decoder.apply(DecodeOp.HEX_DECODE, bytes("4D697A"));
        assertEquals("Miz", text(decoded));
    }

    @Test
    void htmlRoundTrip() {
        byte[] original = bytes("<b>\"Harpoon\" & 'dostları'</b>");
        byte[] encoded = Decoder.apply(DecodeOp.HTML_ENCODE, original);
        byte[] decoded = Decoder.apply(DecodeOp.HTML_DECODE, encoded);
        assertArrayEquals(original, decoded);
    }

    @Test
    void htmlDecodeHandlesNumericEntities() {
        byte[] decoded = Decoder.apply(DecodeOp.HTML_DECODE, bytes("&#65;&#x42;"));
        assertEquals("AB", text(decoded));
    }

    @Test
    void gzipRoundTrip() {
        byte[] original = bytes("Gzip ile gidip gelen metin ".repeat(5));
        byte[] compressed = Decoder.apply(DecodeOp.GZIP_COMPRESS, original);
        byte[] decompressed = Decoder.apply(DecodeOp.GZIP_DECOMPRESS, compressed);
        assertArrayEquals(original, decompressed);
    }

    @Test
    void urlDecodeRejectsBrokenPercentEscape() {
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.URL_DECODE, bytes("abc%2")));
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.URL_DECODE, bytes("abc%zz")));
    }

    @Test
    void hexDecodeRejectsOddLengthOrInvalidChar() {
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.HEX_DECODE, bytes("abc")));
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.HEX_DECODE, bytes("zz")));
    }

    @Test
    void base64DecodeRejectsInvalidInput() {
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.BASE64_DECODE, bytes("not!!valid base64")));
    }

    @Test
    void gzipDecompressRejectsInvalidInput() {
        assertThrows(IllegalArgumentException.class, () -> Decoder.apply(DecodeOp.GZIP_DECOMPRESS, bytes("gzip değilim")));
    }

    @Test
    void md5KnownVectors() {
        assertEquals("d41d8cd98f00b204e9800998ecf8427e", text(Decoder.apply(DecodeOp.MD5, bytes(""))));
        assertEquals("900150983cd24fb0d6963f7d28e17f72", text(Decoder.apply(DecodeOp.MD5, bytes("abc"))));
    }

    @Test
    void sha1KnownVectors() {
        assertEquals("da39a3ee5e6b4b0d3255bfef95601890afd80709", text(Decoder.apply(DecodeOp.SHA1, bytes(""))));
        assertEquals("a9993e364706816aba3e25717850c26c9cd0d89d", text(Decoder.apply(DecodeOp.SHA1, bytes("abc"))));
    }

    @Test
    void sha256KnownVectors() {
        assertEquals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                text(Decoder.apply(DecodeOp.SHA256, bytes(""))));
        assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                text(Decoder.apply(DecodeOp.SHA256, bytes("abc"))));
    }

    @Test
    void guessChainReturnsEmptyForPlainText() {
        List<DecodeOp> chain = Decoder.guessChain(bytes("Merhaba dünya, bu düz bir metin!"));
        assertTrue(chain.isEmpty());
    }

    @Test
    void guessChainFindsBase64Decode() {
        byte[] original = bytes("Harpoon akilli coz testi");
        byte[] encoded = Decoder.apply(DecodeOp.BASE64_ENCODE, original);
        List<DecodeOp> chain = Decoder.guessChain(encoded);
        assertTrue(chain.contains(DecodeOp.BASE64_DECODE), chain.toString());
        byte[] result = encoded;
        for (DecodeOp op : chain) {
            result = Decoder.apply(op, result);
        }
        assertArrayEquals(original, result);
    }

    @Test
    void guessChainFindsBase64WrappedGzip() {
        byte[] original = bytes("Harpoon Base64 ve Gzip zincir testi metni: 1, 2, 3! ".repeat(3));
        byte[] gzipped = Decoder.apply(DecodeOp.GZIP_COMPRESS, original);
        byte[] b64 = Decoder.apply(DecodeOp.BASE64_ENCODE, gzipped);

        List<DecodeOp> chain = Decoder.guessChain(b64);
        assertEquals(List.of(DecodeOp.BASE64_DECODE, DecodeOp.GZIP_DECOMPRESS), chain);
        byte[] result = b64;
        for (DecodeOp op : chain) {
            result = Decoder.apply(op, result);
        }
        assertArrayEquals(original, result);
    }

    @Test
    void htmlDecodeHandlesManyAmpersandsWithoutSemicolonQuickly() {
        byte[] input = bytes("&a=1".repeat(25_000));
        long start = System.nanoTime();
        byte[] decoded = Decoder.apply(DecodeOp.HTML_DECODE, input);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertArrayEquals(input, decoded);
        assertTrue(elapsedMs < 1_000, "htmlDecode took too long (" + elapsedMs + " ms) on unclosed ampersands");
    }

    @Test
    void guessChainDoesNotMisdetectPlainPlusExpressionAsUrlEncoded() {
        assertTrue(Decoder.guessChain(bytes("1+1=2")).isEmpty());
        assertEquals(List.of(DecodeOp.URL_DECODE), Decoder.guessChain(bytes("hello%20world+test")));
    }

    @Test
    void base64DecodeAcceptsWhitespaceUrlSafeAndUnpaddedInputs() {
        assertEquals("hello world!", text(Decoder.apply(DecodeOp.BASE64_DECODE, bytes("  aGVsbG8g\r\nd29ybGQh  \n"))));
        String urlSafeUnpadded = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(new byte[]{(byte) 0xfb, (byte) 0xff, (byte) 0xfe});
        assertArrayEquals(new byte[]{(byte) 0xfb, (byte) 0xff, (byte) 0xfe},
                Decoder.apply(DecodeOp.BASE64_DECODE, bytes(urlSafeUnpadded)));
    }

    @Test
    void gzipDecompressRejectsOversizedBomb() {
        byte[] bigZeroes = new byte[33 * 1024 * 1024];
        byte[] compressed = Decoder.apply(DecodeOp.GZIP_COMPRESS, bigZeroes);
        assertThrows(IllegalArgumentException.class,
                () -> Decoder.apply(DecodeOp.GZIP_DECOMPRESS, compressed));
    }
}
