package com.harpoon.core;

import java.util.Map;

/**
 * Bir {@link SessionRule} tetiklendiğinde çalışan, adla seçilen eylem: değer üretip
 * (değişken adı -&gt; değer) döner; kural bunlardan {@link SessionRule#extractedVariableName()} olanı isteğe
 * enjekte eder. Şu an iki türü var: {@link Macro} (sıralı istek dizisi) ve {@link OAuth2TokenAcquirer}
 * (RFC 6749 client_credentials / refresh_token ile erişim token'ı). Kural mekanizması ikisi için aynıdır.
 */
public interface SessionAction {

    String name();

    /**
     * Eylemi çalıştırır (bloklayıcı; Netty olay döngüsünde çağrılmaz). {@code host/port/tls}, kuralı tetikleyen
     * isteğin hedefidir; kendi adresini bilen eylemler (OAuth2 token uç noktası) bunu yok sayar.
     */
    Map<String, String> run(RequestSender sender, String host, int port, boolean tls);
}
