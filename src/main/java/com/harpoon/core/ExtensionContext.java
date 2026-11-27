package com.harpoon.core;

import java.util.Map;

/**
 * What a {@link HarpoonExtensionV2} hook gets besides the bytes: who the traffic is for ({@link #flow()}), a
 * logger that writes to Harpoon's diagnostics log, a small persistent settings store of its own, and the
 * capabilities the user approved for it.
 *
 * <p>Capabilities are denied until the user approves them in the Extensions tab; calling a denied one throws
 * {@link CapabilityDeniedException}. This is a permission <em>convention</em> enforced by Harpoon's API, not a
 * sandbox: extension code runs with the full rights of the JVM (the JDK no longer has a SecurityManager), so
 * only load code you trust.
 */
public interface ExtensionContext {

    /** What an extension may ask for. Each one is off until the user approves it. */
    enum Capability {
        /** Report findings to the Issues workbench through {@link #issues()}. */
        ADD_ISSUE,
        /** Ask whether a host is in the target scope through {@link #scope()}. */
        READ_SCOPE
    }

    enum Direction { REQUEST, RESPONSE, WS_CLIENT_TO_SERVER, WS_SERVER_TO_CLIENT }

    /**
     * Immutable metadata of the traffic being processed. {@code correlationId} is the same for a request and its
     * response (and is the connection id for WebSocket frames), so an extension can pair them. {@code path} is
     * the request path when known, otherwise empty.
     */
    record Flow(Direction direction, String host, int port, boolean tls, String path, long correlationId) {
        public Flow {
            host = host == null ? "" : host;
            path = path == null ? "" : path;
        }

        /** For calls that have no proxy flow behind them (direct API use, tests). */
        public static Flow unknown(Direction direction) {
            return new Flow(direction, "", 0, false, "", 0);
        }
    }

    /** Thrown when an extension uses a capability the user has not approved. */
    final class CapabilityDeniedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public CapabilityDeniedException(Capability c) {
            super("capability " + c + " has not been approved for this extension (Extensions tab > Approve)");
        }
    }

    /** Writes to Harpoon's diagnostics log, prefixed with the extension name; secrets are redacted there. */
    interface Logger {
        void info(String message);

        void warn(String message);

        void error(String message, Throwable t);
    }

    /**
     * Per-extension key/value settings kept in the project's {@code extensions.json}. Small by design: at most
     * {@link #MAX_KEYS} keys and {@link #MAX_VALUE_LENGTH} characters per value. Values are stored as plain text,
     * so do not keep passwords here.
     */
    interface Settings {
        int MAX_KEYS = 100;
        int MAX_VALUE_LENGTH = 10_000;

        String get(String key);

        /** {@code null} removes the key. @throws IllegalArgumentException beyond the limits */
        void put(String key, String value);

        Map<String, String> all();
    }

    /** {@link Capability#ADD_ISSUE}: adds a finding for the current flow's host (and request path when known). */
    interface IssueSink {
        void add(Severity severity, String title, String detail);
    }

    /** {@link Capability#READ_SCOPE}. */
    interface ScopeView {
        boolean inScope(String host);
    }

    /** The flow of the current hook call; {@code null} in {@link HarpoonExtensionV2#init}. */
    Flow flow();

    Logger log();

    Settings settings();

    boolean isApproved(Capability capability);

    /** @throws CapabilityDeniedException unless {@link Capability#ADD_ISSUE} is approved */
    IssueSink issues();

    /** @throws CapabilityDeniedException unless {@link Capability#READ_SCOPE} is approved */
    ScopeView scope();
}
