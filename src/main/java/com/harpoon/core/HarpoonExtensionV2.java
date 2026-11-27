package com.harpoon.core;

import java.util.Set;

/**
 * Version 2 of the extension API: the same three byte hooks as {@link HarpoonExtension}, plus an
 * {@link ExtensionContext} (flow metadata, logger, settings, approved capabilities) and life-cycle methods.
 * Old extensions keep implementing {@link HarpoonExtension}; Harpoon runs them through {@link #adapt}.
 *
 * <p>Execution contract, the same for both versions:
 * <ul>
 *   <li>Hooks run on Harpoon's extension worker threads, never on a network event loop, and each call has a
 *       deadline (250 ms by default). A hook that is late, throws or returns {@code null} is skipped and the
 *       original bytes pass through unchanged (fail-open).</li>
 *   <li>Byte ownership: the array a hook receives is a private copy it may modify or keep; the array it returns
 *       is copied before Harpoon uses it, so changing it later has no effect.</li>
 *   <li>Hooks of different extensions run one after another in load order, each seeing the previous result.</li>
 *   <li>After several failures in a row the extension is quarantined (disabled) until the user re-enables it.</li>
 * </ul>
 * Not a sandbox: extension code has all the rights of the JVM.
 */
public interface HarpoonExtensionV2 {

    /** The API version this interface describes. */
    int API_VERSION = 2;

    /** Shown in the Extensions tab; the class name by default. */
    default String name() {
        return getClass().getSimpleName();
    }

    /** Capabilities this extension would like; each stays denied until the user approves it. */
    default Set<ExtensionContext.Capability> requestedCapabilities() {
        return Set.of();
    }

    /** Called once after loading and whenever the extension is enabled again; {@code ctx.flow()} is null. */
    default void init(ExtensionContext ctx) {
    }

    /** Return the request to send; return the argument to leave it unchanged. */
    default byte[] onRequest(byte[] requestWire, ExtensionContext ctx) {
        return requestWire;
    }

    default byte[] onResponse(byte[] responseWire, ExtensionContext ctx) {
        return responseWire;
    }

    /** {@code opcode} is TEXT or BINARY; the direction is in {@code ctx.flow()}. */
    default byte[] onWebSocketFrame(String opcode, byte[] payload, ExtensionContext ctx) {
        return payload;
    }

    /** Called when the extension is removed, replaced or Harpoon shuts down. */
    default void close() {
    }

    /** Runs a version-1 {@link HarpoonExtension} through the version-2 contract, behaving exactly as before. */
    static HarpoonExtensionV2 adapt(HarpoonExtension legacy) {
        return new Legacy(legacy);
    }

    /** The adapter; {@link #legacy()} gives the wrapped instance back. */
    final class Legacy implements HarpoonExtensionV2 {
        private final HarpoonExtension legacy;

        Legacy(HarpoonExtension legacy) {
            this.legacy = legacy;
        }

        public HarpoonExtension legacy() {
            return legacy;
        }

        @Override
        public String name() {
            return legacy.name();
        }

        @Override
        public byte[] onRequest(byte[] requestWire, ExtensionContext ctx) {
            return legacy.onRequest(requestWire);
        }

        @Override
        public byte[] onResponse(byte[] responseWire, ExtensionContext ctx) {
            return legacy.onResponse(responseWire);
        }

        @Override
        public byte[] onWebSocketFrame(String opcode, byte[] payload, ExtensionContext ctx) {
            ExtensionContext.Flow f = ctx == null ? null : ctx.flow();
            String direction = f != null && f.direction() == ExtensionContext.Direction.WS_SERVER_TO_CLIENT ? "S2C" : "C2S";
            return legacy.onWebSocketFrame(f == null ? 0 : f.correlationId(), direction, opcode, payload);
        }
    }
}
