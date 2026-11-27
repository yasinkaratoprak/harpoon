package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Tarayıcının gönderdiği adlandırılmış bir olay (ör. {@code Network.requestWillBeSent}).
 *
 * @param method    olay adı
 * @param sessionId olayın ait olduğu oturum ({@code Target.attachToTarget} ile açılan); tarayıcı düzeyi olayda null
 * @param params    olay parametreleri (hiç yoksa boş/eksik düğüm); güvenilmez veridir, yalnızca okunur
 */
public record CdpEvent(String method, String sessionId, JsonNode params) {
}
