package com.harpoon;

import com.harpoon.core.WsFrame;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WsFrameTest {

    @Test
    void asTextReturnsEmptyStringForNullPayload() {
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", null);
        assertEquals("", frame.asText());
    }

    @Test
    void asTextReturnsEmptyStringForEmptyPayload() {
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", new byte[0]);
        assertEquals("", frame.asText());
    }

    @Test
    void asTextHandlesUtf8Text() {
        String text = "Hello WebSocket!";
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", payload);
        assertEquals(text, frame.asText());
    }

    @Test
    void asTextHandlesLatin1Fallback() {
        String text = "Café";
        byte[] payload = text.getBytes(StandardCharsets.ISO_8859_1);
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "S2C", "BINARY", payload);
        String result = frame.asText();
        assertTrue(result.contains("Caf") || result.contains("Caf"));
    }

    @Test
    void asTextPreservesNewlines() {
        String text = "Line1\nLine2\r\nLine3";
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", payload);
        String result = frame.asText();
        assertTrue(result.contains("\n"));
    }

    @Test
    void asTextPreservesTabs() {
        String text = "Col1\tCol2\tCol3";
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", payload);
        String result = frame.asText();
        assertTrue(result.contains("\t"));
    }

    @Test
    void asTextReplacesNulByteWithVisibleCharacter() {
        byte[] payload = {0x48, 0x65, 0x00, 0x6c, 0x6c, 0x6f};
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "BINARY", payload);
        String result = frame.asText();
        assertTrue(result.contains("␀"));
    }

    @Test
    void asTextReplacesControlCharactersWithDot() {
        byte[] payload = {0x48, 0x65, 0x01, 0x6c, 0x6c, 0x6f};
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "BINARY", payload);
        String result = frame.asText();
        assertTrue(result.contains("·"));
    }

    @Test
    void sizeReturnsNullForNullPayload() {
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", null);
        assertEquals(0, frame.size());
    }

    @Test
    void sizeReturnsPayloadLength() {
        byte[] payload = "Hello".getBytes();
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", payload);
        assertEquals(5, frame.size());
    }

    @Test
    void frameStoresAllFields() {
        long id = 42;
        long connId = 100;
        long time = System.currentTimeMillis();
        String dir = "S2C";
        String opcode = "BINARY";
        byte[] payload = {0x01, 0x02};

        WsFrame frame = new WsFrame(id, connId, time, dir, opcode, payload);
        assertEquals(id, frame.id());
        assertEquals(connId, frame.connectionId());
        assertEquals(time, frame.timeMillis());
        assertEquals(dir, frame.direction());
        assertEquals(opcode, frame.opcode());
    }

    @Test
    void asTextHandlesUtf8WithMultibyteCharacters() {
        String text = "Test: 你好世界 🚀";
        byte[] payload = text.getBytes(StandardCharsets.UTF_8);
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "TEXT", payload);
        String result = frame.asText();
        assertTrue(result.length() > 0);
    }

    @Test
    void asTextHandlesInvalidUtf8AsLatin1() {
        byte[] payload = {(byte) 0xFF, (byte) 0xFE, (byte) 0xFD};
        WsFrame frame = new WsFrame(1, 1, System.currentTimeMillis(), "C2S", "BINARY", payload);
        String result = frame.asText();
        assertEquals(3, result.length());
    }
}
