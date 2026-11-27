package com.harpoon;

import com.harpoon.core.ExtensionManager;
import com.harpoon.core.InterceptManager;
import com.harpoon.core.ProxyServer;
import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRule.Target;
import com.harpoon.core.RewriteRules;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link ProxyServer#buildFinalUpgradeWire} WS yükseltme isteğine, normal HTTP isteklerinin gördüğü
 * AYNI ön işlemi (Rewrite Rules, eklentiler, intercept) uyguladığını doğrular — bu, WebSocketTunnel'e
 * verilmeden önce çalışan ve Netty/bir bağlantı olmadan izole test edilebilen adımdır (bilinen
 * sınırlamanın giderildiği kısım: el sıkışma yanıtı/çerçeveler hâlâ kapsam dışı).
 */
class ProxyServerTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static final byte[] UPGRADE_REQUEST = b(
            "GET /chat HTTP/1.1\r\n"
            + "Host: example.com\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            + "Sec-WebSocket-Version: 13\r\n"
            + "X-Test: before\r\n"
            + "\r\n");

    @Test
    void rewriteRuleRuleAppliesToUpgradeRequestBeforeBridge() {
        RewriteRules rewriteRules = new RewriteRules();
        rewriteRules.add(new RewriteRule(true, Target.REQUEST, "X-Test: before", "X-Test: after"));
        ExtensionManager extensions = new ExtensionManager();
        InterceptManager intercept = new InterceptManager(); // kapalı: istek değişmeden geçer

        byte[] result = ProxyServer.buildFinalUpgradeWire(
                UPGRADE_REQUEST, "example.com", 80, false, rewriteRules, extensions, intercept).join();

        assertTrue(s(result).contains("X-Test: after"), "Rewrite Rules kuralı upgrade isteğine uygulanmalı");
        assertFalse(s(result).contains("X-Test: before"));
    }

    @Test
    void extensionAppliesToUpgradeRequestBeforeBridge(@TempDir Path dir) throws Exception {
        Path extFile = dir.resolve("HeaderExt.java");
        Files.writeString(extFile, """
                import com.harpoon.core.HarpoonExtension;
                import java.nio.charset.StandardCharsets;

                public class HeaderExt implements HarpoonExtension {
                    @Override
                    public byte[] onRequest(byte[] requestWire) {
                        String text = new String(requestWire, StandardCharsets.ISO_8859_1);
                        int end = text.indexOf("\\r\\n");
                        return (text.substring(0, end + 2) + "X-Ext-Applied: yes\\r\\n" + text.substring(end + 2))
                                .getBytes(StandardCharsets.ISO_8859_1);
                    }
                }
                """, StandardCharsets.UTF_8);

        RewriteRules rewriteRules = new RewriteRules();
        ExtensionManager extensions = new ExtensionManager();
        extensions.load(extFile);
        InterceptManager intercept = new InterceptManager();

        byte[] result = ProxyServer.buildFinalUpgradeWire(
                UPGRADE_REQUEST, "example.com", 80, false, rewriteRules, extensions, intercept).join();

        assertTrue(s(result).contains("X-Ext-Applied: yes"), "Yüklü eklenti upgrade isteğine uygulanmalı");
    }

    @Test
    void interceptHoldLetsListenerEditWireBeforeBridge() {
        RewriteRules rewriteRules = new RewriteRules();
        ExtensionManager extensions = new ExtensionManager();
        InterceptManager intercept = new InterceptManager();
        intercept.setEnabled(true);
        intercept.setListener(held -> held.forward(b(s(held.wire).replace("before", "edited-by-intercept"))));

        byte[] result = ProxyServer.buildFinalUpgradeWire(
                UPGRADE_REQUEST, "example.com", 80, false, rewriteRules, extensions, intercept).join();

        assertTrue(s(result).contains("X-Test: edited-by-intercept"),
                "Intercept'te tutulup düzenlenen bayt dizisi WebSocketTunnel.bridge'e verilecek nihai sürüm olmalı");
    }

    @Test
    void interceptDropYieldsNullFinalWire() {
        RewriteRules rewriteRules = new RewriteRules();
        ExtensionManager extensions = new ExtensionManager();
        InterceptManager intercept = new InterceptManager();
        intercept.setEnabled(true);
        intercept.setListener(InterceptManager.Held::drop);

        CompletableFuture<byte[]> future = ProxyServer.buildFinalUpgradeWire(
                UPGRADE_REQUEST, "example.com", 80, false, rewriteRules, extensions, intercept);

        assertNull(future.join(), "Intercept'te düşürülen upgrade isteği WebSocketTunnel.bridge'e hiç verilmemeli");
    }

    @Test
    void rewriteAndExtensionsRunBeforeInterceptSeesTheWire() {
        RewriteRules rewriteRules = new RewriteRules();
        rewriteRules.add(new RewriteRule(true, Target.REQUEST, "X-Test: before", "X-Test: after"));
        ExtensionManager extensions = new ExtensionManager();
        InterceptManager intercept = new InterceptManager();
        intercept.setEnabled(true);
        byte[][] seenByIntercept = new byte[1][];
        intercept.setListener(held -> {
            seenByIntercept[0] = held.wire;
            held.forward(held.wire);
        });

        ProxyServer.buildFinalUpgradeWire(
                UPGRADE_REQUEST, "example.com", 80, false, rewriteRules, extensions, intercept).join();

        assertTrue(s(seenByIntercept[0]).contains("X-Test: after"),
                "Intercept, Rewrite Rules'ten SONRAKİ sürümü görmeli (normal HTTP akışıyla aynı sıra)");
    }
}
