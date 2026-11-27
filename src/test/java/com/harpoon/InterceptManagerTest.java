package com.harpoon;

import com.harpoon.core.InterceptManager;
import com.harpoon.core.InterceptManager.Held;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * İstek intercept'inin tutma/serbest bırakma davranışını doğrular. ProxyServer.process(...) tam
 * olarak bu davranışa güvenir: Intercept kapalıyken wire değişmeden geçer, açıkken ve kullanıcı
 * "forward" derse düzenlenmiş baytlar döner, "drop" derse future {@code null} ile tamamlanır
 * (ProxyServer bunu "hedefe hiç gitme, History'ye düşürüldü olarak yaz" sinyali olarak okur).
 */
class InterceptManagerTest {

    private static final byte[] REQ = b("GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n");

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void disabledInterceptPassesWireThrough() {
        InterceptManager im = new InterceptManager();
        assertSame(REQ, im.submit("example.com", 443, true, REQ).join());
        assertFalse(im.isEnabled());
    }

    @Test
    void forwardingEditedRequestReturnsEditedWire() {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        byte[] edited = b("GET /edited HTTP/1.1\r\nHost: example.com\r\n\r\n");
        im.setListener(h -> h.forward(edited));

        CompletableFuture<byte[]> decision = im.submit("example.com", 80, false, REQ);
        assertSame(edited, decision.join());
    }

    @Test
    void droppedRequestResolvesToNull() {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        im.setListener(Held::drop);

        CompletableFuture<byte[]> decision = im.submit("example.com", 80, false, REQ);
        assertNull(decision.join());
    }

    @Test
    void heldCarriesTargetInfo() {
        InterceptManager im = new InterceptManager();
        im.setEnabled(true);
        Held[] captured = new Held[1];
        im.setListener(h -> {
            captured[0] = h;
            h.forward(h.wire);
        });

        im.submit("api.example.com", 443, true, b("GET /x HTTP/1.1\r\n\r\n"));
        assertTrue(captured[0] != null);
        assertTrue(captured[0].tls);
        assertTrue(captured[0].port == 443);
        assertTrue(captured[0].host.equals("api.example.com"));
    }
}
