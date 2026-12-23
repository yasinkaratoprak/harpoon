package com.harpoon;

import com.harpoon.core.ExtensionHealth;
import com.harpoon.core.ExtensionManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExtensionErrorLogTest {

    private static final byte[] WIRE = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8);

    /** Her hook'u sayan, onRequest'i her zaman patlayan eklenti. */
    private static final String FLAKY_SRC = """
            import com.harpoon.core.HarpoonExtension;
            public class Flaky implements HarpoonExtension {
                public byte[] onRequest(byte[] w) { throw new IllegalStateException("boom request"); }
            }
            """;

    private static ExtensionHealth.Snapshot health(ExtensionManager m, String name) {
        return m.health(name);
    }

    private static boolean enabled(ExtensionManager m, String name) {
        return m.loaded().stream().filter(l -> l.name().equals(name)).findFirst().orElseThrow().enabled();
    }

    @Test
    void requestFailureIsRecordedWithHookAndTimestamp(@TempDir Path dir) throws Exception {
        Path src = write(dir, "Flaky", FLAKY_SRC);
        ExtensionManager manager = new ExtensionManager();
        manager.load(src);

        Instant before = Instant.now();
        byte[] out = manager.applyRequest(WIRE);
        Instant after = Instant.now();

        assertSame(WIRE, out, "a failing hook must not change the wire");
        ExtensionHealth.Snapshot s = health(manager, "Flaky");
        assertEquals(1, s.totalErrors());
        assertEquals(1, s.consecutiveFailures());
        ExtensionHealth.Error e = s.recent().get(0);
        assertEquals(ExtensionHealth.Hook.REQUEST, e.hook());
        assertFalse(e.at().isBefore(before));
        assertFalse(e.at().isAfter(after));
        assertTrue(e.summary().contains("IllegalStateException"), e.summary());
        assertTrue(e.summary().contains("boom request"), e.summary());
        assertTrue(e.stackTrace().contains("IllegalStateException"));
        assertTrue(enabled(manager, "Flaky"), "one failure must not disable the extension");
    }

    @Test
    void responseAndWebSocketFailuresAreRecordedWithTheirOwnHook(@TempDir Path dir) throws Exception {
        Path src = write(dir, "AllHooks", """
                import com.harpoon.core.HarpoonExtension;
                public class AllHooks implements HarpoonExtension {
                    public byte[] onResponse(byte[] w) { throw new RuntimeException("resp"); }
                    public byte[] onWebSocketFrame(long id, String d, String o, byte[] p) { throw new RuntimeException("ws"); }
                }
                """);
        ExtensionManager manager = new ExtensionManager();
        manager.load(src);

        manager.applyResponse(WIRE);
        manager.applyWebSocketFrame(1, "C2S", "TEXT", WIRE);

        ExtensionHealth.Snapshot s = health(manager, "AllHooks");
        assertEquals(2, s.totalErrors());
        assertEquals(ExtensionHealth.Hook.WEBSOCKET, s.recent().get(0).hook(), "newest first");
        assertEquals(ExtensionHealth.Hook.RESPONSE, s.recent().get(1).hook());
    }

    @Test
    void consecutiveFailuresAutoDisableTheExtension(@TempDir Path dir) throws Exception {
        ExtensionManager manager = new ExtensionManager(3);
        manager.load(write(dir, "Flaky", FLAKY_SRC));

        manager.applyRequest(WIRE);
        manager.applyRequest(WIRE);
        assertTrue(enabled(manager, "Flaky"));
        assertFalse(health(manager, "Flaky").autoDisabled());

        manager.applyRequest(WIRE); // 3. ardışık hata
        assertFalse(enabled(manager, "Flaky"), "threshold reached: must be auto-disabled");
        ExtensionHealth.Snapshot s = health(manager, "Flaky");
        assertTrue(s.autoDisabled());
        assertTrue(s.autoDisableReason().contains("3 consecutive"), s.autoDisableReason());

        // Devre dışı eklenti artık çağrılmaz: hata sayısı artmamalı.
        manager.applyRequest(WIRE);
        assertEquals(3, health(manager, "Flaky").totalErrors());
    }

    @Test
    void defaultThresholdIsFive(@TempDir Path dir) throws Exception {
        assertEquals(5, new ExtensionManager().autoDisableThreshold());
        ExtensionManager manager = new ExtensionManager();
        manager.load(write(dir, "Flaky", FLAKY_SRC));
        for (int i = 0; i < 4; i++) manager.applyRequest(WIRE);
        assertTrue(enabled(manager, "Flaky"));
        manager.applyRequest(WIRE);
        assertFalse(enabled(manager, "Flaky"));
    }

    @Test
    void successResetsTheConsecutiveCounter(@TempDir Path dir) throws Exception {
        Path src = write(dir, "Conditional", """
                import com.harpoon.core.HarpoonExtension;
                public class Conditional implements HarpoonExtension {
                    public byte[] onRequest(byte[] w) {
                        if (new String(w, java.nio.charset.StandardCharsets.UTF_8).startsWith("BAD")) throw new IllegalStateException("bad");
                        return w;
                    }
                }
                """);
        ExtensionManager manager = new ExtensionManager(3);
        manager.load(src);
        byte[] bad = "BAD".getBytes(StandardCharsets.UTF_8);
        byte[] good = "GOOD".getBytes(StandardCharsets.UTF_8);

        manager.applyRequest(bad);
        manager.applyRequest(bad);
        assertEquals(2, health(manager, "Conditional").consecutiveFailures());

        manager.applyRequest(good); // başarı: ardışık sayaç sıfırlanmalı
        assertEquals(0, health(manager, "Conditional").consecutiveFailures());
        assertEquals(2, health(manager, "Conditional").totalErrors(), "history must be kept");

        manager.applyRequest(bad);
        manager.applyRequest(bad);
        assertTrue(enabled(manager, "Conditional"), "2 consecutive after a reset must not reach threshold 3");

        manager.applyRequest(bad);
        assertFalse(enabled(manager, "Conditional"));
    }

    /** Every exchange also runs the default, successful onResponse; that must not hide an onRequest that always fails. */
    @Test
    void aWorkingHookDoesNotKeepAnotherFailingHookOutOfQuarantine(@TempDir Path dir) throws Exception {
        try (ExtensionManager manager = new ExtensionManager(3)) {
            manager.load(write(dir, "Flaky", FLAKY_SRC));
            for (int i = 0; i < 2; i++) {
                manager.applyRequest(WIRE);
                manager.applyResponse(WIRE);
            }
            assertTrue(enabled(manager, "Flaky"));
            assertEquals(2, health(manager, "Flaky").consecutiveFailures());
            manager.applyRequest(WIRE);
            assertFalse(enabled(manager, "Flaky"), "onRequest failed three times in a row");
            assertTrue(health(manager, "Flaky").autoDisableReason().contains("3 consecutive"));
        }
    }

    @Test
    void reEnableResetsCounterAndKeepsHistory(@TempDir Path dir) throws Exception {
        ExtensionManager manager = new ExtensionManager(2);
        manager.load(write(dir, "Flaky", FLAKY_SRC));
        manager.applyRequest(WIRE);
        manager.applyRequest(WIRE);
        assertFalse(enabled(manager, "Flaky"));

        manager.setEnabled("Flaky", true);

        assertTrue(enabled(manager, "Flaky"));
        ExtensionHealth.Snapshot s = health(manager, "Flaky");
        assertFalse(s.autoDisabled());
        assertEquals(0, s.consecutiveFailures());
        assertEquals(2, s.totalErrors());

        // Yeniden etkinleştirmeden sonra tek hata artık devre dışı bırakmaz (sayaç sıfırdan başladı).
        manager.applyRequest(WIRE);
        assertTrue(enabled(manager, "Flaky"));
        manager.applyRequest(WIRE);
        assertFalse(enabled(manager, "Flaky"));
    }

    @Test
    void historyIsBoundedToRingSize(@TempDir Path dir) throws Exception {
        ExtensionManager manager = new ExtensionManager(1_000);
        manager.load(write(dir, "Flaky", FLAKY_SRC));
        for (int i = 0; i < 25; i++) manager.applyRequest(WIRE);

        ExtensionHealth.Snapshot s = health(manager, "Flaky");
        assertEquals(25, s.totalErrors());
        assertEquals(ExtensionHealth.RING_SIZE, s.recent().size());
        assertEquals(20, s.recent().size());
    }

    @Test
    void reloadAndRemoveResetHealth(@TempDir Path dir) throws Exception {
        Path src = write(dir, "Flaky", FLAKY_SRC);
        ExtensionManager manager = new ExtensionManager(1);
        manager.load(src);
        manager.applyRequest(WIRE);
        assertEquals(1, health(manager, "Flaky").totalErrors());

        manager.load(src); // yeniden yükleme: taze kayıt
        assertEquals(0, health(manager, "Flaky").totalErrors());
        assertTrue(enabled(manager, "Flaky"));

        manager.remove("Flaky");
        assertEquals(0, health(manager, "Flaky").totalErrors());
        assertTrue(manager.loaded().isEmpty());
    }

    @Test
    void healthOfUnknownExtensionIsEmpty() {
        ExtensionHealth.Snapshot s = new ExtensionManager().health("nope");
        assertEquals(0, s.totalErrors());
        assertFalse(s.autoDisabled());
        assertTrue(s.recent().isEmpty());
    }

    @Test
    void thresholdMustBeAtLeastOne() {
        assertThrows(IllegalArgumentException.class, () -> new ExtensionManager(0));
    }

    private static Path write(Path dir, String name, String source) throws Exception {
        Path file = dir.resolve(name + ".java");
        Files.writeString(file, source, StandardCharsets.UTF_8);
        return file;
    }
}
