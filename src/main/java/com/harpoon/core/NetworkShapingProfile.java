package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Optional slow-network simulation for Harpoon's own outbound connections: a bytes/second cap per direction and an
 * extra latency (fixed, plus up to {@code jitterMs} random) before each write. Zero means "no limit". This is
 * application-level shaping on each connection, not network emulation: there is no packet loss or reordering.
 */
public record NetworkShapingProfile(boolean enabled, long readBytesPerSecond, long writeBytesPerSecond,
                                    int latencyMs, int jitterMs) {
    public static final NetworkShapingProfile OFF = new NetworkShapingProfile(false, 0, 0, 0, 0);
    public static final int MAX_DELAY_MS = 60_000;

    public NetworkShapingProfile {
        if (readBytesPerSecond < 0 || writeBytesPerSecond < 0) throw new IllegalArgumentException("Byte rates cannot be negative");
        if (latencyMs < 0 || latencyMs > MAX_DELAY_MS || jitterMs < 0 || jitterMs > MAX_DELAY_MS)
            throw new IllegalArgumentException("Latency and jitter must be between 0 and " + MAX_DELAY_MS + " ms");
    }

    /** Enabled and at least one limit set. */
    public boolean active() {
        return enabled && (readBytesPerSecond > 0 || writeBytesPerSecond > 0 || latencyMs > 0 || jitterMs > 0);
    }

    public boolean delays() {
        return latencyMs > 0 || jitterMs > 0;
    }

    public boolean limitsBandwidth() {
        return readBytesPerSecond > 0 || writeBytesPerSecond > 0;
    }

    /** One line for the status bar. */
    public String summary() {
        StringBuilder out = new StringBuilder();
        if (readBytesPerSecond > 0) out.append("↓ ").append(rate(readBytesPerSecond)).append(' ');
        if (writeBytesPerSecond > 0) out.append("↑ ").append(rate(writeBytesPerSecond)).append(' ');
        if (delays()) out.append("+").append(latencyMs).append(jitterMs > 0 ? "±" + jitterMs : "").append(" ms");
        return out.toString().strip();
    }

    private static String rate(long bytesPerSecond) {
        return bytesPerSecond >= 1024 * 1024 ? (bytesPerSecond / (1024 * 1024)) + " MiB/s"
                : bytesPerSecond >= 1024 ? (bytesPerSecond / 1024) + " KiB/s" : bytesPerSecond + " B/s";
    }

    /** {@code key=value} lines; a missing or unreadable file is {@link #OFF}. */
    public static NetworkShapingProfile load(Path file) {
        if (!Files.isRegularFile(file)) return OFF;
        try {
            Map<String, String> v = new LinkedHashMap<>();
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                String s = line.strip();
                int eq = s.indexOf('=');
                if (s.isEmpty() || s.startsWith("#") || eq < 0) continue;
                v.put(s.substring(0, eq).strip(), s.substring(eq + 1).strip());
            }
            return new NetworkShapingProfile(Boolean.parseBoolean(v.getOrDefault("enabled", "false")),
                    Long.parseLong(v.getOrDefault("readBytesPerSecond", "0")),
                    Long.parseLong(v.getOrDefault("writeBytesPerSecond", "0")),
                    Integer.parseInt(v.getOrDefault("latencyMs", "0")),
                    Integer.parseInt(v.getOrDefault("jitterMs", "0")));
        } catch (IOException | RuntimeException e) {
            return OFF;
        }
    }

    public void save(Path file) throws IOException {
        String text = "# Harpoon network shaping for outbound connections (0 = no limit)\n"
                + "enabled=" + enabled + "\nreadBytesPerSecond=" + readBytesPerSecond
                + "\nwriteBytesPerSecond=" + writeBytesPerSecond + "\nlatencyMs=" + latencyMs + "\njitterMs=" + jitterMs + "\n";
        PrivateFiles.replace(file, text.getBytes(StandardCharsets.UTF_8));
    }
}
