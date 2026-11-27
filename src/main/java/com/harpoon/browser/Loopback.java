package com.harpoon.browser;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Locale;

/**
 * CDP trafiğinin yalnızca yerel (loopback) tarayıcıya gitmesini sağlayan sıkı denetim. Yalnızca
 * {@code 127.0.0.1} ve {@code ::1} kabul edilir; {@code localhost} bile kabul edilmez (ad çözümü
 * değiştirilebilir). Hedeften gelen URL'ler (ör. {@code /json/list} yanıtındaki webSocketDebuggerUrl) güvenilmez
 * veridir ve bağlanmadan önce aynı denetimden geçer.
 */
public final class Loopback {

    private Loopback() {
    }

    /** Host tam olarak 127.0.0.1 ya da ::1 mi ("[::1]" URI biçimi dahil). */
    public static boolean isLoopbackHost(String host) {
        if (host == null) {
            return false;
        }
        String h = host.strip();
        return h.equals("127.0.0.1") || h.equals("::1") || h.equals("[::1]");
    }

    /** URL izinli bir şemada, kullanıcı bilgisi içermeyen ve loopback bir hosta mı gidiyor? */
    public static boolean isLoopbackUrl(String url, String... schemes) {
        try {
            require(url, schemes);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * URL'yi çözer. Şema izinli değilse, kullanıcı bilgisi ("user@") varsa ya da host loopback değilse
     * {@link IllegalArgumentException} fırlatır; ağa hiçbir şey gönderilmeden önce çağrılmalıdır.
     */
    static URI require(String url, String... schemes) {
        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("Empty URL");
        }
        URI uri;
        try {
            uri = new URI(url.strip());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Invalid URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!List.of(schemes).contains(scheme)) {
            throw new IllegalArgumentException("Unsupported URL scheme: " + scheme);
        }
        if (uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Credentials in the URL are not allowed");
        }
        if (!isLoopbackHost(uri.getHost())) {
            throw new IllegalArgumentException("Refusing non-loopback host (only 127.0.0.1 and ::1 are allowed): "
                    + uri.getHost());
        }
        return uri;
    }
}
