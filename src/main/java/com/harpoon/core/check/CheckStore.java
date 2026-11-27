package com.harpoon.core.check;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * The set of custom checks available to the scanner: the three bundled, non-destructive examples plus any
 * {@code *.hcheck.json} the user has dropped into the project's {@code checks/} folder or {@code ~/.harpoon/checks/}.
 * There is no download and no marketplace — a check only ever comes from a file the user put there.
 *
 * <p>Each file is loaded eagerly so a broken one shows up with its validation error instead of silently vanishing. A
 * check is enabled by default; the UI toggles that.
 */
public final class CheckStore {

    /**
     * A check and where it came from, or the error that stopped it from loading.
     *
     * @param origin "bundled", "project" or "user"
     * @param note   something the user should know about a check that did load (it replaced another one), or ""
     */
    public record Loaded(HCheck check, String source, String error, String origin, String note) {
        public boolean ok() {
            return check != null && error == null;
        }

        public String id() {
            return check != null ? check.id() : source;
        }

        public String displayName() {
            return check != null ? check.name() : source;
        }
    }

    /** The bundled example checks, on the classpath. */
    static final List<String> BUNDLED = List.of(
            "security-header-value-policy.hcheck.json",
            "debug-banner.hcheck.json",
            "open-redirect-reflection.hcheck.json");

    private final List<Loaded> loaded = new ArrayList<>();
    private final Set<String> disabled = ConcurrentHashMap.newKeySet();
    private final Path projectChecksDir;
    private final Path userChecksDir;
    private final Path stateFile;

    private CheckStore(Path projectChecksDir, Path userChecksDir, Path stateFile) {
        this.projectChecksDir = projectChecksDir;
        this.userChecksDir = userChecksDir;
        this.stateFile = stateFile;
        loadState();
        reload();
    }

    /**
     * Bundled checks plus {@code <project>/checks} and {@code ~/.harpoon/checks}. Which checks the user switched off
     * is remembered in {@code <project>/custom-checks.json}.
     */
    public static CheckStore discover(Path projectDir) {
        Path home = Path.of(System.getProperty("user.home", "."));
        return new CheckStore(projectDir == null ? null : projectDir.resolve("checks"),
                home.resolve(".harpoon").resolve("checks"),
                projectDir == null ? null : projectDir.resolve("custom-checks.json"));
    }

    /** Bundled checks plus the two directories given (either may be null); nothing is remembered. Used by tests. */
    public static CheckStore discover(Path projectChecksDir, Path userChecksDir) {
        return new CheckStore(projectChecksDir, userChecksDir, null);
    }

    /** As above, remembering the switched-off checks in {@code stateFile}. */
    public static CheckStore discover(Path projectChecksDir, Path userChecksDir, Path stateFile) {
        return new CheckStore(projectChecksDir, userChecksDir, stateFile);
    }

    /**
     * Re-reads every source (bundled files never change; the two folders may). Reads files, so call it off the
     * JavaFX thread. A later source replaces an earlier check with the same id (project over bundled, user over
     * both) and says so in the replacing check's {@link Loaded#note()}, so a shadowed check is never a surprise.
     */
    public synchronized void reload() {
        Map<String, Loaded> byKey = new LinkedHashMap<>();
        for (String name : BUNDLED) {
            put(byKey, loadBundled(name));
        }
        for (Loaded l : loadDir(projectChecksDir, "project")) {
            put(byKey, l);
        }
        for (Loaded l : loadDir(userChecksDir, "user")) {
            put(byKey, l);
        }
        loaded.clear();
        loaded.addAll(byKey.values());
    }

    private static void put(Map<String, Loaded> byKey, Loaded l) {
        if (!l.ok()) {
            byKey.put("!" + l.origin() + "/" + l.source(), l);   // a broken file never hides or is hidden by a check
            return;
        }
        Loaded old = byKey.get(l.id());
        if (old != null) {
            l = new Loaded(l.check(), l.source(), null, l.origin(),
                    "replaces the " + old.origin() + " check from " + old.source());
        }
        byKey.put(l.id(), l);
    }

    public synchronized List<Loaded> all() {
        return List.copyOf(loaded);
    }

    /** The valid, enabled checks (what a run uses). */
    public synchronized List<HCheck> enabled() {
        List<HCheck> out = new ArrayList<>();
        for (Loaded l : loaded) {
            if (l.ok() && !disabled.contains(l.id())) {
                out.add(l.check());
            }
        }
        return out;
    }

    public boolean isEnabled(String id) {
        return !disabled.contains(id);
    }

    /** Switches a check on or off and remembers it (the small state file is written off the calling thread). */
    public void setEnabled(String id, boolean enabled) {
        boolean changed = enabled ? disabled.remove(id) : disabled.add(id);
        if (changed && stateFile != null) {
            Thread.ofVirtual().name("custom-checks-state").start(this::saveState);
        }
    }

    private void loadState() {
        if (stateFile == null || !Files.isRegularFile(stateFile)) {
            return;
        }
        try {
            if (Files.size(stateFile) > CheckLoader.MAX_FILE_BYTES) {
                return;
            }
            JsonNode off = Json.parse(Files.readAllBytes(stateFile)).get("disabled");
            if (off != null && off.isArray()) {
                for (JsonNode n : off) {
                    if (n.isTextual()) {
                        disabled.add(n.asText());
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            // an unreadable state file only means every check starts enabled
        }
    }

    /** Writes the state file atomically; the latest state wins however the writers interleave. */
    synchronized void saveState() {
        if (stateFile == null) {
            return;
        }
        try {
            Path dir = stateFile.toAbsolutePath().getParent();
            Files.createDirectories(dir);
            Path tmp = Files.createTempFile(dir, "custom-checks", ".tmp");
            try {
                Files.writeString(tmp, Json.writePretty(Map.of("disabled", new TreeSet<>(disabled))));
                try {
                    Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException | RuntimeException e) {
            // not being able to remember a toggle must not break the tab
        }
    }

    private static List<Loaded> loadDir(Path dir, String origin) {
        if (dir == null || !Files.isDirectory(dir)) {
            return List.of();
        }
        List<Loaded> out = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            files.filter(p -> p.getFileName().toString().endsWith(".hcheck.json")).sorted().forEach(p -> {
                String name = p.getFileName().toString();
                try {
                    out.add(new Loaded(CheckLoader.load(p), name, null, origin, ""));
                } catch (CheckValidationException e) {
                    out.add(new Loaded(null, name, e.getMessage(), origin, ""));
                } catch (RuntimeException | StackOverflowError e) {
                    // whatever a hostile file provokes, it costs that one file, never the rest of the list
                    out.add(new Loaded(null, name, name + ": $: could not be loaded (" + e + ")", origin, ""));
                }
            });
        } catch (IOException | java.io.UncheckedIOException e) {
            // unreadable directory: skip
        }
        return out;
    }

    private static Loaded loadBundled(String name) {
        String resource = "/com/harpoon/core/check/bundled/" + name;
        try (InputStream in = CheckStore.class.getResourceAsStream(resource)) {
            if (in == null) {
                return new Loaded(null, name, "bundled check not found on classpath: " + resource, "bundled", "");
            }
            byte[] bytes = in.readAllBytes();
            return new Loaded(CheckLoader.parse(bytes, name), name, null, "bundled", "");
        } catch (IOException e) {
            return new Loaded(null, name, "cannot read bundled check: " + e.getMessage(), "bundled", "");
        } catch (CheckValidationException e) {
            return new Loaded(null, name, e.getMessage(), "bundled", "");
        }
    }

    static String readBundled(String name) throws IOException {
        try (InputStream in = CheckStore.class.getResourceAsStream("/com/harpoon/core/check/bundled/" + name)) {
            return in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
