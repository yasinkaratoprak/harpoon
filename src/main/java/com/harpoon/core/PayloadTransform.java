package com.harpoon.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Fuzzer'da bir payload, istek şablonuna yerleştirilmeden önce sırayla uygulanan tek bir
 * dönüştürme adımı. 
 *
 * <p>{@link #apply(String)} hiçbir zaman istisna fırlatmaz: uygulanamayan bir adım (geçersiz
 * {@link DecodeOp} adı, {@link Decoder#apply} istisnası vb.) payload'ı DEĞİŞTİRMEDEN aynen
 * döndürür; böylece Fuzzer akışı asla kesilmez.
 */
public final class PayloadTransform {

    /** Tek bir dönüştürme adımının türü. */
    public enum Type {
        /** param: bir {@link DecodeOp} enum adı (ör. "BASE64_ENCODE"); {@link Decoder#apply} ile uygulanır. */
        DECODE_OP,
        /** param: bir {@link EncodingPreset} enum adı; {@link Decoder#apply} ile uygulanır. */
        ENCODING_PRESET,
        /** param: payload'ın BAŞINA eklenecek sabit metin. */
        ADD_PREFIX,
        /** param: payload'ın SONUNA eklenecek sabit metin. */
        ADD_SUFFIX,
        /** param kullanılmaz (null/boş olabilir); payload büyük harfe çevrilir. */
        UPPERCASE,
        /** param kullanılmaz (null/boş olabilir); payload küçük harfe çevrilir. */
        LOWERCASE
    }

    private final Type type;
    private final String param;

    public PayloadTransform(Type type, String param) {
        this.type = type;
        this.param = param == null ? "" : param;
    }

    public Type type() {
        return type;
    }

    public String param() {
        return param;
    }

    /**
     * payload (UTF-8 metin) üzerine bu kuralı uygular, sonucu UTF-8 metin olarak döner.
     *
     * <p>DECODE_OP için: {@code payload.getBytes(UTF_8) -> Decoder.apply(op, bytes) ->
     * new String(result, UTF_8)}. {@code param} geçerli bir {@link DecodeOp} adı değilse ya da
     * {@link Decoder#apply} istisna fırlatırsa, payload DEĞİŞTİRMEDEN aynen döner — Fuzzer
     * akışı asla kesilmez.
     */
    public String apply(String payload) {
        if (payload == null || type == null) {
            return payload;
        }
        return switch (type) {
            case DECODE_OP -> applyDecodeOp(payload);
            case ENCODING_PRESET -> applyEncodingPreset(payload);
            case ADD_PREFIX -> param + payload;
            case ADD_SUFFIX -> payload + param;
            case UPPERCASE -> payload.toUpperCase(Locale.ROOT);
            case LOWERCASE -> payload.toLowerCase(Locale.ROOT);
        };
    }

    private String applyDecodeOp(String payload) {
        DecodeOp op;
        try {
            op = DecodeOp.valueOf(param);
        } catch (RuntimeException e) {
            return payload; // geçersiz enum adı: yut, aynen döndür
        }
        try {
            byte[] result = Decoder.apply(op, payload.getBytes(StandardCharsets.UTF_8));
            return new String(result, StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return payload; // Decoder.apply istisnası: yut, Fuzzer akışını kesme
        }
    }

    private String applyEncodingPreset(String payload) {
        EncodingPreset preset;
        try {
            preset = EncodingPreset.valueOf(param);
        } catch (RuntimeException e) {
            return payload;
        }
        try {
            byte[] result = Decoder.apply(preset, payload.getBytes(StandardCharsets.UTF_8));
            try {
                return StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(result)).toString();
            } catch (CharacterCodingException e) {
                return payload;
            }
        } catch (RuntimeException e) {
            return payload;
        }
    }
}
