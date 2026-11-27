package com.harpoon.core;

import java.io.IOException;
import java.util.List;

/**
 * {@link OobServer} (bu süreçte yerel olarak çalışan dinleyici) ve {@link RemoteOobClient}
 * (kullanıcının kendi VPS'inde {@code OobServerMain} ile ayrı bir süreç olarak çalışan bir
 * OobServer'a ağ üzerinden bağlanan istemci) için ortak sözleşme. {@link ActiveScanner} ve
 * OOB sekmesi bu arayüze bağlı kalır; aktif arka ucun yerel mi uzak mı olduğu onlar için
 * önemsizdir — {@link RequestSender}'ın {@code Upstream}/{@code SessionAwareSender} için
 * yaptığı ayrımın aynısı.
 */
public interface OobBackend {

    /** Dinlemeyi/bağlantıyı başlatır. Zaten çalışıyorsa {@link IllegalStateException} fırlatır. */
    void start() throws IOException;

    /** Dinlemeyi/bağlantıyı durdurur. Çalışmıyorsa no-op. */
    void stop();

    boolean isRunning();

    /** OOB etkileşimlerinin tetiklendiği temel alan adı (ör. {@code oob.example.com}). */
    String baseDomain();

    /** Bilgilendirme amaçlı: DNS sorgularının beklendiği port. */
    int dnsPort();

    /** Bilgilendirme amaçlı: HTTP callback'lerinin beklendiği port. */
    int httpPort();

    /** Yeni, rastgele bir OOB token'ı üretir (sunucuya kayıt gerekmez; her token kabul edilir). */
    String newToken();

    /** {@code token + "." + baseDomain()} — DNS tabanlı testler için hostname. */
    String dnsHost(String token);

    /**
     * Hedefe enjekte edilecek tam HTTP URL'si. {@code bindHost}, kendi genel adresini bilmeyen
     * arka uçlar (ör. {@link OobServer} yerel modda) için çağıranın verdiği bir ipucudur; kendi
     * adresini zaten bilen arka uçlar (ör. {@link RemoteOobClient}, alan adı üzerinden) bu
     * parametreyi yok sayabilir.
     */
    String httpUrl(String bindHost, String token);

    /** Belirli bir token için kaydedilmiş olayları döner (boş liste olabilir, null olmaz). */
    List<OobEvent> events(String token);

    /** Tüm tokenlar için kaydedilmiş tüm olayları döner. */
    List<OobEvent> allEvents();

    /** Kaydedilmiş tüm olayları temizler. */
    void clear();
}
