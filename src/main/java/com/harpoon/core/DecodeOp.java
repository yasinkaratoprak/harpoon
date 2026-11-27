package com.harpoon.core;

/** Decoder sekmesinde uygulanabilecek dönüştürme/özet işlemleri. */
public enum DecodeOp {
    URL_ENCODE("URL Encode"),
    URL_DECODE("URL Decode"),
    BASE64_ENCODE("Base64 Encode"),
    BASE64_DECODE("Base64 Decode"),
    HEX_ENCODE("Hex Encode"),
    HEX_DECODE("Hex Decode"),
    HTML_ENCODE("HTML Encode"),
    HTML_DECODE("HTML Decode"),
    GZIP_COMPRESS("Gzip Compress"),
    GZIP_DECOMPRESS("Gzip Decompress"),
    MD5("MD5 (digest, one-way)"),
    SHA1("SHA-1 (digest, one-way)"),
    SHA256("SHA-256 (digest, one-way)");

    private final String label;

    DecodeOp(String label) {
        this.label = label;
    }

    /** Arayüzde gösterilen Türkçe isim. */
    public String label() {
        return label;
    }
}
