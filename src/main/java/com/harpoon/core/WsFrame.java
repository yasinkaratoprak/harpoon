package com.harpoon.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Köprülenen bir WebSocket bağlantısında aktarılan tek bir çerçeve (frame).
 * Yük (payload) ham bayt olarak saklanır; arayüzde {@link #asText()} ile okunur hâle getirilir.
 *
 * @param id           çerçevenin artan sıra numarası (tüm bağlantılarda tekil, liste "#" sütunu)
 * @param connectionId çerçevenin ait olduğu WebSocket köprüsünün kimliği (elle gönderimde kullanılır)
 * @param timeMillis   çerçevenin yakalandığı an (epoch ms)
 * @param direction    "C2S" (istemci→sunucu) ya da "S2C" (sunucu→istemci)
 * @param opcode       "TEXT", "BINARY", "PING", "PONG" ya da "CLOSE"
 * @param payload      çerçeve yükü (ham bayt; kopyalanmış, salt-okunur)
 */
public record WsFrame(long id, long connectionId, long timeMillis, String direction,
                      String opcode, byte[] payload) {

    /**
     * Yükü UTF-8 metin olarak göstermeye çalışır. Geçerli UTF-8 değilse ISO-8859-1'e düşer
     * (bayt kaybı olmadan). İkili verideki kontrol baytları görünür kılınır: NUL → ␀,
     * diğer kontroller → · ; satır sonu ve sekme korunur. Bu metot asla hata fırlatmaz.
     */
    public String asText() {
        if (payload == null || payload.length == 0) {
            return "";
        }
        var cs = isUtf8(payload) ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
        String raw = new String(payload, cs);
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                sb.append(c);
            } else if (c == '\0') {
                sb.append('␀'); // görünür NUL (␀)
            } else if (c < 0x20 || c == 0x7f) {
                sb.append('·'); // diğer kontrol baytları (·)
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** Yük uzunluğu (null-güvenli). */
    public int size() {
        return payload == null ? 0 : payload.length;
    }

    private static boolean isUtf8(byte[] b) {
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(b));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }
}
