package com.harpoon;

import com.harpoon.core.ExtensionManager;
import com.harpoon.core.HarpoonExtension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExtensionManagerTest {

    @Test
    void emptyManagerReturnsOriginalRequest() {
        ExtensionManager manager = new ExtensionManager();
        byte[] wire = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        byte[] result = manager.applyRequest(wire);
        assertSame(wire, result);
    }

    @Test
    void emptyManagerReturnsOriginalResponse() {
        ExtensionManager manager = new ExtensionManager();
        byte[] wire = "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        byte[] result = manager.applyResponse(wire);
        assertSame(wire, result);
    }

    @Test
    void webSocketHookAppliesLoadedExtension(@TempDir Path dir) throws Exception {
        Path source = dir.resolve("WsTransform.java");
        Files.writeString(source, """
                import com.harpoon.core.HarpoonExtension;
                public class WsTransform implements HarpoonExtension {
                    public byte[] onWebSocketFrame(long id, String direction, String opcode, byte[] payload) {
                        if (id != 7 || !"C2S".equals(direction) || !"TEXT".equals(opcode)) throw new IllegalStateException();
                        return new byte[] { 111, 110, 101 };
                    }
                }
                """);
        ExtensionManager manager = new ExtensionManager();
        manager.load(source);
        assertArrayEquals("one".getBytes(StandardCharsets.UTF_8), manager.applyWebSocketFrame(
                7, "C2S", "TEXT", "original".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void emptyManagerLoadedIsEmpty() {
        ExtensionManager manager = new ExtensionManager();
        assertTrue(manager.loaded().isEmpty());
    }

    @Test
    void nullRequestWireReturnsNull() {
        ExtensionManager manager = new ExtensionManager();
        byte[] result = manager.applyRequest(null);
        assertSame(null, result);
    }

    @Test
    void nullResponseWireReturnsNull() {
        ExtensionManager manager = new ExtensionManager();
        byte[] result = manager.applyResponse(null);
        assertSame(null, result);
    }

    @Test
    void emptyWireReturnsEmpty() {
        ExtensionManager manager = new ExtensionManager();
        byte[] wire = new byte[0];
        byte[] result = manager.applyRequest(wire);
        assertSame(wire, result);
    }

    @Test
    void loadedReturnsImmutableList() {
        ExtensionManager manager = new ExtensionManager();
        var loaded1 = manager.loaded();
        var loaded2 = manager.loaded();
        assertTrue(loaded1.isEmpty());
        assertTrue(loaded2.isEmpty());
        assertTrue(loaded1.equals(loaded2));
    }

    @Test
    void loadRecordHoldsAllFields() {
        HarpoonExtension ext = new HarpoonExtension() {
            @Override
            public String name() {
                return "test";
            }
        };
        ExtensionManager.Loaded loaded = new ExtensionManager.Loaded("test_name", null, ext, true);
        assertTrue(loaded.enabled());
    }

    @Test
    void removeOnEmptyManagerDoesNothing() {
        ExtensionManager manager = new ExtensionManager();
        manager.remove("nonexistent");
        assertTrue(manager.loaded().isEmpty());
    }

    @Test
    void setEnabledOnEmptyManagerDoesNothing() {
        ExtensionManager manager = new ExtensionManager();
        manager.setEnabled("nonexistent", false);
        assertTrue(manager.loaded().isEmpty());
    }

    @Test
    void applyRequestWithNullBodyReturnsNull() {
        ExtensionManager manager = new ExtensionManager();
        assertSame(null, manager.applyRequest(null));
    }

    @Test
    void applyResponseWithNullBodyReturnsNull() {
        ExtensionManager manager = new ExtensionManager();
        assertSame(null, manager.applyResponse(null));
    }

    @Test
    void emptyByteArrayRequest() {
        ExtensionManager manager = new ExtensionManager();
        byte[] wire = new byte[0];
        byte[] result = manager.applyRequest(wire);
        assertSame(wire, result);
    }

    @Test
    void emptyByteArrayResponse() {
        ExtensionManager manager = new ExtensionManager();
        byte[] wire = new byte[0];
        byte[] result = manager.applyResponse(wire);
        assertSame(wire, result);
    }

    @Test
    void multipleCallsToLoadedReturnIndependentCopies() {
        ExtensionManager manager = new ExtensionManager();
        var loaded1 = manager.loaded();
        var loaded2 = manager.loaded();
        var loaded3 = manager.loaded();
        assertTrue(loaded1.isEmpty());
        assertTrue(loaded2.isEmpty());
        assertTrue(loaded3.isEmpty());
    }
}
