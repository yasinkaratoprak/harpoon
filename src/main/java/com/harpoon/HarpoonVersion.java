package com.harpoon;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/** The application version, written into {@code version.properties} by the build from {@code build.gradle.kts}. */
public final class HarpoonVersion {

    private static final String VERSION = load();

    private HarpoonVersion() {
    }

    /** For example {@code 0.1.0}; {@code "dev"} when the resource is missing or was not filled in by the build. */
    public static String get() {
        return VERSION;
    }

    private static String load() {
        try (InputStream in = HarpoonVersion.class.getResourceAsStream("version.properties")) {
            if (in == null) {
                return "dev";
            }
            Properties p = new Properties();
            p.load(in);
            String v = p.getProperty("version", "").trim();
            return v.isEmpty() || v.contains("${") ? "dev" : v;
        } catch (IOException e) {
            return "dev";
        }
    }
}
