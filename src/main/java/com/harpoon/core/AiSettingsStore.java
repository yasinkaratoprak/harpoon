package com.harpoon.core;

import com.harpoon.ai.AiSettings;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Global, owner-only storage; callers run file operations off the FX thread. */
public final class AiSettingsStore {
    private AiSettingsStore() { }
    public static AiSettings load(Path global) throws IOException {
        Path file = global.resolve("ai-settings.json");
        return Files.exists(file) ? Json.parse(Files.readAllBytes(file), AiSettings.class) : AiSettings.defaults();
    }
    public static String key(Path global) throws IOException {
        Path file = global.resolve("ai-provider.key");
        return Files.exists(file) ? Files.readString(file).strip() : "";
    }
    public static synchronized void save(Path global, AiSettings settings, String key) throws IOException {
        CertAuthority.writePrivate(global.resolve("ai-provider.key"), key.strip().getBytes(StandardCharsets.UTF_8));
        CertAuthority.writePrivate(global.resolve("ai-settings.json"), Json.write(settings).getBytes(StandardCharsets.UTF_8));
    }
}
