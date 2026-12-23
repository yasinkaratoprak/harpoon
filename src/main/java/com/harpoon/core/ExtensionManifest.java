package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The project's {@code extensions.json}: which extension source files belong to the project, the SHA-256 of
 * each file as the user approved it, whether it is enabled, the capabilities granted to it, its API version and
 * its settings. On the next start an entry whose file hash differs is not loaded until the user re-approves it,
 * so changed code is never enabled automatically.
 */
public final class ExtensionManifest {

    public static final String FILE_NAME = "extensions.json";
    public static final int FORMAT_VERSION = 1;

    public record Entry(String name, String path, String sha256, boolean enabled,
                        Set<ExtensionContext.Capability> approved, int apiVersion, Map<String, String> settings,
                        String quarantineReason) {
        /** An entry that is not quarantined. */
        public Entry(String name, String path, String sha256, boolean enabled,
                     Set<ExtensionContext.Capability> approved, int apiVersion, Map<String, String> settings) {
            this(name, path, sha256, enabled, approved, apiVersion, settings, null);
        }

        public Entry {
            quarantineReason = quarantineReason == null || quarantineReason.isBlank() ? null : quarantineReason;
            approved = approved == null || approved.isEmpty() ? Set.of() : Set.copyOf(approved);
            settings = settings == null ? Map.of() : Map.copyOf(new LinkedHashMap<>(settings));
        }
    }

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(ExtensionManifest.class);

    private ExtensionManifest() {
    }

    public static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            for (int n; (n = in.read(buf)) > 0; ) {
                d.update(buf, 0, n);
            }
            return HexFormat.of().formatHex(d.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads the manifest; a missing file is an empty list, a damaged one is an empty list too (never fatal). */
    public static List<Entry> read(Path file) {
        List<Entry> out = new ArrayList<>();
        if (file == null || !Files.isRegularFile(file)) {
            return out;
        }
        try {
            JsonNode root = Json.parse(Files.readAllBytes(file));
            for (JsonNode e : root.path("extensions")) {
                String path = e.path("path").asText("");
                if (path.isEmpty()) {
                    continue;
                }
                Set<ExtensionContext.Capability> caps = EnumSet.noneOf(ExtensionContext.Capability.class);
                for (JsonNode c : e.path("approvedCapabilities")) {
                    try {
                        caps.add(ExtensionContext.Capability.valueOf(c.asText()));
                    } catch (IllegalArgumentException ignored) {
                        // a capability this version does not know is not granted
                    }
                }
                Map<String, String> settings = new LinkedHashMap<>();
                e.path("settings").properties().forEach(f -> settings.put(f.getKey(), f.getValue().asText("")));
                out.add(new Entry(e.path("name").asText(""), path, e.path("sha256").asText(""),
                        e.path("enabled").asBoolean(false), caps, e.path("apiVersion").asInt(1), settings,
                        e.path("quarantineReason").asText("")));
            }
        } catch (IOException e) {
            out.clear();
            LOGGER.warn("{} could not be read", file, e);
        } catch (RuntimeException e) {
            out.clear();
            // The next change writes a new manifest: keep the damaged one, with its paths, settings and approvals.
            PrivateFiles.keepDamaged(file, LOGGER);
        }
        return out;
    }

    public static void write(Path file, List<Entry> entries) throws IOException {
        List<Object> list = new ArrayList<>();
        for (Entry e : entries) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", e.name());
            m.put("path", e.path());
            m.put("sha256", e.sha256());
            m.put("enabled", e.enabled());
            m.put("approvedCapabilities", e.approved().stream().map(Enum::name).sorted().toList());
            m.put("apiVersion", e.apiVersion());
            m.put("settings", new java.util.TreeMap<>(e.settings()));
            if (e.quarantineReason() != null) {
                m.put("quarantineReason", e.quarantineReason());   // why it is disabled; shown again after a restart
            }
            list.add(m);
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("formatVersion", FORMAT_VERSION);
        doc.put("extensions", list);
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(tmp, Json.writeIndented(doc) + "\n", StandardCharsets.UTF_8);
        try {
            Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
