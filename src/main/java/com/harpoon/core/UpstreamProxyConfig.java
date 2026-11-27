package com.harpoon.core;

/**
 * Harpoon'un giden isteklerini hedefe doğrudan göndermek yerine bir üst (upstream) proxy
 * üzerinden yönlendirme ayarı. Kurumsal bir HTTP proxy'ye, başka bir araca ya da anonim
 * recon için bir SOCKS5/Tor uç noktasına zincirleme yapılabilir.
 *
 * <p>{@link #NONE} her zaman varsayılandır ve bugünkü doğrudan-bağlantı davranışını değiştirmez.
 */
public final class UpstreamProxyConfig {

    public enum Mode { NONE, HTTP, SOCKS5 }

    /** Yapılandırılmamış durum: doğrudan bağlantı (mevcut davranış, değişmez). */
    public static final UpstreamProxyConfig NONE = new UpstreamProxyConfig(Mode.NONE, "", 0, "", "");

    private final Mode mode;
    private final String host;
    private final int port;
    private final String username;
    private final String password;

    private UpstreamProxyConfig(Mode mode, String host, int port, String username, String password) {
        this.mode = mode;
        this.host = host == null ? "" : host;
        this.port = port;
        this.username = username == null ? "" : username;
        this.password = password == null ? "" : password;
    }

    public static UpstreamProxyConfig none() {
        return NONE;
    }

    public static UpstreamProxyConfig http(String host, int port, String username, String password) {
        return new UpstreamProxyConfig(Mode.HTTP, host, port, username, password);
    }

    public static UpstreamProxyConfig socks5(String host, int port, String username, String password) {
        return new UpstreamProxyConfig(Mode.SOCKS5, host, port, username, password);
    }

    public Mode mode() {
        return mode;
    }

    public String host() {
        return host;
    }

    public int port() {
        return port;
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }

    /** Kimlik doğrulama bilgisi girilmiş mi (hem kullanıcı adı hem parola dolu olmalı). */
    public boolean hasCredentials() {
        return !username.isEmpty() && !password.isEmpty();
    }

    public boolean isEnabled() {
        return mode != Mode.NONE;
    }
}
