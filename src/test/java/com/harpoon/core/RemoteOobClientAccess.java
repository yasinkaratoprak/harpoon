package com.harpoon.core;

/** Test access to {@link RemoteOobClient}'s package-private helpers. */
public final class RemoteOobClientAccess {
    private RemoteOobClientAccess() {
    }

    public static int parse(String healthBody) {
        return RemoteOobClient.parseReportedHttpPort(healthBody);
    }
}
