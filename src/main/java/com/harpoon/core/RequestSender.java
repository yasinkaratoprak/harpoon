package com.harpoon.core;

import java.util.concurrent.CompletableFuture;

/**
 * {@link Upstream} ve {@link SessionAwareSender}'ın ortak gönderim sözleşmesi. ActiveScanner,
 * CrawlerEngine, FuzzerEngine ve Requester gibi çağıranlar bu arayüze bağlı kalırsa, somut
 * gönderici olarak ister düz {@code Upstream} (oturum kuralı farkındalığı yok) ister
 * {@code SessionAwareSender} (oturum süresi dolunca macro ile yeniler) verilebilir.
 */
public interface RequestSender {

    CompletableFuture<byte[]> send(String host, int port, boolean tls, byte[] requestWire);
}
