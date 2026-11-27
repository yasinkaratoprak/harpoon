package com.harpoon.core;

import java.util.List;

/** Bounded replay template. Received data never modifies this sequence or its destination. */
public record WsSession(String name, String host, int port, boolean tls, byte[] handshake, List<Message> messages) {
    public static final int MAX_PAYLOAD = 512 * 1024;
    public record Message(String opcode, byte[] payload, long delayMillis) {
        public Message {
            if (!List.of("TEXT", "BINARY", "PING", "PONG", "CLOSE").contains(opcode)) throw new IllegalArgumentException("Unsupported frame type");
            payload = payload == null ? new byte[0] : payload.clone();
            if (payload.length > MAX_PAYLOAD || (!opcode.equals("TEXT") && !opcode.equals("BINARY") && payload.length > 125))
                throw new IllegalArgumentException("Frame payload exceeds limit");
            if (opcode.equals("CLOSE")) {
                if (payload.length == 1) throw new IllegalArgumentException("Close payload needs a two-byte code");
                if (payload.length >= 2) {
                    int code = ((payload[0] & 255) << 8) | (payload[1] & 255);
                    if (!io.netty.handler.codec.http.websocketx.WebSocketCloseStatus.isValidStatusCode(code)) throw new IllegalArgumentException("Invalid close code");
                    validUtf8(java.util.Arrays.copyOfRange(payload, 2, payload.length));
                }
            }
            if (opcode.equals("TEXT")) validUtf8(payload);
            if (delayMillis < 0 || delayMillis > 60000) throw new IllegalArgumentException("Delay must be 0–60000 ms");
        }
        private static void validUtf8(byte[] bytes) {
            try { java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)); }
            catch (java.nio.charset.CharacterCodingException ex) { throw new IllegalArgumentException("Text and close reasons must be valid UTF-8"); }
        }
        @Override public byte[] payload() { return payload.clone(); }
        @Override public String toString() { return opcode + " · " + payload.length + " bytes · " + delayMillis + " ms"; }
    }
    public WsSession {
        name = name == null ? "" : name.strip();
        if (name.isEmpty() || name.length() > 100) throw new IllegalArgumentException("Session name must be 1–100 characters");
        if (host == null || host.isBlank() || host.length() > 253 || host.chars().anyMatch(c -> c <= 32 || c == '/' || c == '@'))
            throw new IllegalArgumentException("Invalid target host");
        if (port < 1 || port > 65535) throw new IllegalArgumentException("Invalid target port");
        handshake = handshake == null ? new byte[0] : handshake.clone();
        if (handshake.length > 65536) throw new IllegalArgumentException("Handshake is limited to 64 KiB");
        messages = messages == null ? List.of() : List.copyOf(messages);
        if (messages.size() > 1000 || messages.stream().mapToLong(m -> m.payload.length).sum() > 4 * 1024 * 1024)
            throw new IllegalArgumentException("Sequence exceeds 1000 frames or 4 MiB");
    }
    @Override public byte[] handshake() { return handshake.clone(); }
}
