package com.harpoon.core;

/**
 * Kullanıcının kendi yazdığı bir Java sınıfının uygulayacağı basit eklenti arayüzü.
 * ÖNEMLİ: Bu scriptler sandbox'sız çalışır, tüm JVM yetkilerine sahiptir — güven sınırı yoktur.
 */
public interface HarpoonExtension {
    /** Proxy'den geçen her istek için çağrılır; döndürülen bayt dizisi gönderilecek isteği belirler
     *  (değiştirmeden dönmek için parametreyi aynen geri ver). İstisna fırlatırsa çağıran yakalayıp
     *  isteği değiştirmeden geçirmelidir (ExtensionManager bunu garanti eder, sen burada endişelenme). */
    default byte[] onRequest(byte[] requestWire) { return requestWire; }
    /** Aynı şekilde yanıt için. */
    default byte[] onResponse(byte[] responseWire) { return responseWire; }
    /**
     * Köprülenen bir WebSocket veri frame'i için çağrılır. {@code direction} "C2S" veya "S2C",
     * {@code opcode} TEXT/BINARY, {@code connectionId} açık köprünün kimliğidir. Dönen payload
     * karşı tarafa iletilir; değiştirmeden geçirmek için {@code payload}'ı aynen döndür.
     */
    default byte[] onWebSocketFrame(long connectionId, String direction, String opcode, byte[] payload) {
        return payload;
    }
    /** Arayüzde gösterilecek isim; override edilmezse sınıf adı kullanılır. */
    default String name() { return getClass().getSimpleName(); }
}
