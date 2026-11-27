package com.harpoon;

import com.harpoon.core.WebSocketInterceptManager;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class WebSocketInterceptManagerTest {
    @Test void disabledInterceptForwardsOriginalPayload() {
        WebSocketInterceptManager manager = new WebSocketInterceptManager();
        byte[] payload = "original".getBytes(StandardCharsets.UTF_8);
        assertSame(payload, manager.submit(4, "C2S", "TEXT", payload).join());
    }

    @Test void enabledInterceptExposesFrameMetadataAndEditedPayload() {
        WebSocketInterceptManager manager = new WebSocketInterceptManager();
        manager.setEnabled(true);
        manager.setListener(held -> {
            assertEquals(7, held.connectionId);
            assertEquals("S2C", held.direction);
            assertEquals("BINARY", held.opcode);
            held.forward(new byte[] {9, 8});
        });
        assertArrayEquals(new byte[] {9, 8}, manager.submit(7, "S2C", "BINARY", new byte[] {1}).join());
    }

    @Test void enabledInterceptCanDropFrame() {
        WebSocketInterceptManager manager = new WebSocketInterceptManager();
        manager.setEnabled(true);
        manager.setListener(WebSocketInterceptManager.Held::drop);
        assertNull(manager.submit(1, "C2S", "TEXT", new byte[0]).join());
    }

    @Test void disablingInterceptAutomaticallyForwardsAllPendingHeldFramesInOrder() {
        WebSocketInterceptManager manager = new WebSocketInterceptManager();
        manager.setEnabled(true);
        java.util.List<WebSocketInterceptManager.Held> heldList = new java.util.ArrayList<>();
        manager.setListener(heldList::add);

        byte[] p1 = "frame-1".getBytes(StandardCharsets.UTF_8);
        byte[] p2 = "frame-2".getBytes(StandardCharsets.UTF_8);
        var f1 = manager.submit(1, "C2S", "TEXT", p1);
        var f2 = manager.submit(1, "C2S", "TEXT", p2);

        assertFalse(f1.isDone());
        assertFalse(f2.isDone());
        assertEquals(2, heldList.size());

        manager.setEnabled(false);

        assertTrue(f1.isDone());
        assertTrue(f2.isDone());
        assertArrayEquals(p1, f1.join());
        assertArrayEquals(p2, f2.join());
        assertTrue(heldList.get(0).isDone());
        assertTrue(heldList.get(1).isDone());
    }
}
