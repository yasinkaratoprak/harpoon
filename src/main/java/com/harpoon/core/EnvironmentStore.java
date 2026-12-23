package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Named, switchable variable sets per project ("dev", "staging", users, tokens, hosts) for manual testing in
 * Requester and Fuzzer. This is deliberately separate from Macro/SessionRule variables, which live for one run.
 *
 * <p>Substitution of {@code {{key}}} only happens when a caller asks for it with {@link #apply}; nothing is
 * rewritten behind the user's back. It is a single left-to-right pass, so a value that itself contains
 * {@code {{other}}} is never expanded again, and a key without a value is left exactly as typed and reported.
 *
 * <p>Files in the project folder: {@code environments.json} holds names, keys, secret flags and the values of
 * non-secret variables (safe to look at or archive); the values of secret variables live only in
 * {@code environments.secrets}, written owner-only like the other secret files. Plain exports
 * ({@link #exportJson}, {@link #exportCsv}) and {@link Variable#toString} never contain a secret value.
 */
public final class EnvironmentStore {

    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(EnvironmentStore.class);

    public static final String JSON_FILE = "environments.json";
    public static final String SECRETS_FILE = "environments.secrets";
    /** What every view shows instead of a secret value. */
    public static final String MASK = "••••";
    public static final int MAX_KEY_LENGTH = 64;
    public static final int MAX_NAME_LENGTH = 80;
    public static final int MAX_VALUE_LENGTH = 100_000;

    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9_.\\-]{1," + MAX_KEY_LENGTH + "}");
    private static final Pattern TOKEN = Pattern.compile("\\{\\{([A-Za-z0-9_.\\-]{1," + MAX_KEY_LENGTH + "})\\}\\}");

    public record Variable(String key, String value, boolean secret) {
        /** Never prints a secret value (logs, assertion messages, debuggers' string views). */
        @Override
        public String toString() {
            return "Variable[key=" + key + ", value=" + (secret ? MASK : value) + ", secret=" + secret + "]";
        }

        /** The value as a view should show it. */
        public String display() {
            return secret ? MASK : value;
        }
    }

    public record Environment(String name, List<Variable> variables) {
        public Environment {
            variables = List.copyOf(variables);
        }
    }

    /**
     * @param substituted keys that were replaced, in order of first use
     * @param unresolved  {@code {{keys}}} found in the text that the environment does not define; they were left as-is
     */
    public record Applied(byte[] wire, String text, List<String> substituted, List<String> unresolved) {
        public boolean changed() {
            return !substituted.isEmpty();
        }

        /** One-line summary for a status label; names keys only, never values. */
        public String summary() {
            StringBuilder sb = new StringBuilder();
            if (!substituted.isEmpty()) {
                sb.append("Substituted: ").append(String.join(", ", substituted));
            }
            if (!unresolved.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append("   ");
                }
                sb.append("⚠ Unresolved (sent as typed): ");
                for (int i = 0; i < unresolved.size(); i++) {
                    sb.append(i > 0 ? ", " : "").append("{{").append(unresolved.get(i)).append("}}");
                }
            }
            return sb.toString();
        }
    }

    private final Map<String, Environment> envs = new LinkedHashMap<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Path jsonFile;
    /** Set when a file could not be read although it may be intact: saving would replace what it holds. */
    private boolean savingSuspended;
    private final Path secretsFile;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-environments-save");
        t.setDaemon(true);
        return t;
    });
    private Future<?> pendingSave;

    private EnvironmentStore(Path projectDir) {
        this.jsonFile = projectDir == null ? null : projectDir.resolve(JSON_FILE);
        this.secretsFile = projectDir == null ? null : projectDir.resolve(SECRETS_FILE);
    }

    /** In-memory only (tests, tabs built without a project). */
    public static EnvironmentStore inMemory() {
        return new EnvironmentStore(null);
    }

    /** Loads the project's environments; a missing or damaged file just means "none yet". */
    public static EnvironmentStore open(Path projectDir) {
        EnvironmentStore store = new EnvironmentStore(projectDir);
        store.load();
        return store;
    }

    /** True when the stored data could not be read: changes of this session are not saved, so that it is not replaced. */
    public synchronized boolean savingSuspended() {
        return savingSuspended;
    }

    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    // ---- validation ----

    public static String normalizeName(String name) {
        if (name == null) {
            return null;
        }
        String n = name.strip();
        if (n.isEmpty() || n.length() > MAX_NAME_LENGTH || n.chars().anyMatch(Character::isISOControl)) {
            return null;
        }
        return n;
    }

    public static boolean isValidKey(String key) {
        return key != null && KEY.matcher(key).matches();
    }

    // ---- CRUD ----

    public synchronized List<String> names() {
        List<String> names = new ArrayList<>();
        for (Environment e : envs.values()) {
            names.add(e.name());
        }
        names.sort(String.CASE_INSENSITIVE_ORDER);
        return names;
    }

    public synchronized Environment get(String name) {
        String n = normalizeName(name);
        return n == null ? null : envs.get(n.toLowerCase(Locale.ROOT));
    }

    /**
     * Adds or replaces the environment of that name (case-insensitive).
     *
     * @throws IllegalArgumentException for a bad name, a bad or duplicate key, or an oversized value
     */
    public void put(Environment env) {
        String name = normalizeName(env.name());
        if (name == null) {
            throw new IllegalArgumentException("Enter a name of 1 to " + MAX_NAME_LENGTH + " characters.");
        }
        List<Variable> clean = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Variable v : env.variables()) {
            if (!isValidKey(v.key())) {
                throw new IllegalArgumentException("Invalid key \"" + v.key()
                        + "\": use letters, digits, _ . - (max " + MAX_KEY_LENGTH + ").");
            }
            if (!seen.add(v.key())) {
                throw new IllegalArgumentException("Duplicate key \"" + v.key() + "\".");
            }
            String value = v.value() == null ? "" : v.value();
            if (value.length() > MAX_VALUE_LENGTH) {
                throw new IllegalArgumentException("Value of \"" + v.key() + "\" is too long.");
            }
            clean.add(new Variable(v.key(), value, v.secret()));
        }
        synchronized (this) {
            envs.put(name.toLowerCase(Locale.ROOT), new Environment(name, clean));
        }
        changed();
    }

    /** @return false when {@code oldName} does not exist or {@code newName} is invalid or taken by another environment */
    public boolean rename(String oldName, String newName) {
        String to = normalizeName(newName);
        synchronized (this) {
            Environment e = get(oldName);
            if (e == null || to == null) {
                return false;
            }
            String toKey = to.toLowerCase(Locale.ROOT);
            if (envs.containsKey(toKey) && !toKey.equals(e.name().toLowerCase(Locale.ROOT))) {
                return false;
            }
            envs.remove(e.name().toLowerCase(Locale.ROOT));
            envs.put(toKey, new Environment(to, e.variables()));
        }
        changed();
        return true;
    }

    public boolean delete(String name) {
        synchronized (this) {
            Environment e = get(name);
            if (e == null) {
                return false;
            }
            envs.remove(e.name().toLowerCase(Locale.ROOT));
        }
        changed();
        return true;
    }

    // ---- substitution ----

    /**
     * Replaces {@code {{key}}} in a raw request with the values of the named environment. Works on the bytes'
     * ISO-8859-1 view so every other byte (unusual framing, wrong Content-Length, binary bodies) is kept
     * exactly; values are inserted as UTF-8 bytes. Content-Length is not recomputed. A {@code null} or unknown
     * environment name changes nothing but still reports the {@code {{keys}}} it found as unresolved.
     */
    public Applied apply(byte[] wire, String envName) {
        if (wire == null) {
            return new Applied(null, "", List.of(), List.of());
        }
        String latin1 = new String(wire, StandardCharsets.ISO_8859_1);
        Applied r = substitute(latin1, get(envName), true);
        return new Applied(r.changed() ? r.text().getBytes(StandardCharsets.ISO_8859_1) : wire.clone(),
                r.text(), r.substituted(), r.unresolved());
    }

    /** Same for editor text (Fuzzer templates); values are inserted as typed. */
    public Applied applyText(String text, String envName) {
        return substitute(text == null ? "" : text, get(envName), false);
    }

    private static Applied substitute(String input, Environment env, boolean asUtf8Bytes) {
        if (input.indexOf("{{") < 0) {
            return new Applied(null, input, List.of(), List.of());
        }
        Map<String, String> values = new LinkedHashMap<>();
        if (env != null) {
            for (Variable v : env.variables()) {
                values.put(v.key(), v.value());
            }
        }
        List<String> substituted = new ArrayList<>();
        List<String> unresolved = new ArrayList<>();
        Matcher m = TOKEN.matcher(input);
        StringBuilder out = null;
        int pos = 0;
        while (m.find()) {
            String key = m.group(1);
            String value = values.get(key);
            if (value == null) {
                if (!unresolved.contains(key)) {
                    unresolved.add(key);
                }
                continue;
            }
            if (!substituted.contains(key)) {
                substituted.add(key);
            }
            if (out == null) {
                out = new StringBuilder(input.length() + 64);
            }
            out.append(input, pos, m.start());
            out.append(asUtf8Bytes ? new String(value.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1) : value);
            pos = m.end();
        }
        String text = input;
        if (out != null) {
            text = out.append(input, pos, input.length()).toString();
        }
        return new Applied(null, text, List.copyOf(substituted), List.copyOf(unresolved));
    }

    /**
     * Replaces every occurrence of a secret value of the named environment in {@code text} with {@link #MASK},
     * for views that show a request that was sent after substitution (Fuzzer results). Longest values first.
     */
    public String mask(String text, String envName) {
        Environment env = get(envName);
        if (env == null || text == null || text.isEmpty()) {
            return text;
        }
        List<String> secrets = new ArrayList<>();
        for (Variable v : env.variables()) {
            if (v.secret() && !v.value().isEmpty()) {
                secrets.add(v.value());
            }
        }
        secrets.sort((a, b) -> Integer.compare(b.length(), a.length()));
        String out = text;
        for (String secret : secrets) {
            out = out.replace(secret, MASK);
        }
        return out;
    }

    // ---- plain exports: secrets never included ----

    /** JSON of every environment; secret variables appear with {@code "secret": true} and no value. */
    public synchronized String exportJson() {
        List<Object> list = new ArrayList<>();
        for (String name : names()) {
            Environment e = get(name);
            List<Object> vars = new ArrayList<>();
            for (Variable v : e.variables()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("key", v.key());
                row.put("secret", v.secret());
                if (!v.secret()) {
                    row.put("value", v.value());
                }
                vars.add(row);
            }
            Map<String, Object> env = new LinkedHashMap<>();
            env.put("name", e.name());
            env.put("variables", vars);
            list.add(env);
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("environments", list);
        return Json.writePretty(doc);
    }

    /** CSV {@code environment,key,value,secret}; the value column of a secret row is empty. */
    public synchronized String exportCsv() {
        StringBuilder sb = new StringBuilder("environment,key,value,secret\n");
        for (String name : names()) {
            for (Variable v : get(name).variables()) {
                sb.append(csv(name)).append(',').append(csv(v.key())).append(',')
                        .append(v.secret() ? "" : csv(v.value())).append(',').append(v.secret()).append('\n');
            }
        }
        return sb.toString();
    }

    private static String csv(String s) {
        String safe = s;
        // spreadsheet formula injection guard for values that start like a formula
        if (!safe.isEmpty() && "=+-@".indexOf(safe.charAt(0)) >= 0) {
            safe = "'" + safe;
        }
        return safe.contains(",") || safe.contains("\"") || safe.contains("\n") || safe.contains("\r")
                ? "\"" + safe.replace("\"", "\"\"") + "\"" : safe;
    }

    // ---- persistence ----

    private void changed() {
        hooks.forEach(Runnable::run);
        scheduleSave();
    }

    private synchronized void scheduleSave() {
        if (jsonFile == null || savingSuspended) {
            return;
        }
        Snapshot snap = snapshot();
        pendingSave = writer.submit(() -> write(snap));
    }

    /** Waits for a queued write (call on shutdown). */
    public void flush() {
        Future<?> f;
        synchronized (this) {
            f = pendingSave;
        }
        if (f != null) {
            try {
                f.get(10, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) {
                // best effort on shutdown
            }
        }
    }

    private record Snapshot(List<Environment> environments) {
    }

    private synchronized Snapshot snapshot() {
        return new Snapshot(new ArrayList<>(envs.values()));
    }

    private void write(Snapshot snap) {
        try {
            List<Object> list = new ArrayList<>();
            Map<String, Map<String, String>> secrets = new LinkedHashMap<>();
            for (Environment e : snap.environments()) {
                List<Object> vars = new ArrayList<>();
                for (Variable v : e.variables()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("key", v.key());
                    row.put("secret", v.secret());
                    if (v.secret()) {
                        secrets.computeIfAbsent(e.name(), k -> new LinkedHashMap<>()).put(v.key(), v.value());
                    } else {
                        row.put("value", v.value());
                    }
                    vars.add(row);
                }
                Map<String, Object> env = new LinkedHashMap<>();
                env.put("name", e.name());
                env.put("variables", vars);
                list.add(env);
            }
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("version", 1);
            doc.put("environments", list);
            Json.writePretty(jsonFile, doc);
            if (secrets.isEmpty()) {
                Files.deleteIfExists(secretsFile);
            } else {
                CertAuthority.writePrivate(secretsFile, Json.write(secrets).getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException | RuntimeException e) {
            // persistence must never break the UI; the in-memory state stays authoritative
            LOGGER.warn("Could not save {}", jsonFile, e);
        }
    }

    private void load() {
        if (jsonFile == null || !Files.isRegularFile(jsonFile)) {
            return;
        }
        try {
            JsonNode secretsRoot = loadSecrets();
            JsonNode root = Json.parse(Files.readAllBytes(jsonFile));
            for (JsonNode e : root.path("environments")) {
                String name = normalizeName(e.path("name").asText(null));
                if (name == null) {
                    continue;
                }
                List<Variable> vars = new ArrayList<>();
                for (JsonNode v : e.path("variables")) {
                    String key = v.path("key").asText(null);
                    if (!isValidKey(key)) {
                        continue;
                    }
                    boolean secret = v.path("secret").asBoolean(false);
                    String value = secret
                            ? (secretsRoot == null ? "" : secretsRoot.path(name).path(key).asText(""))
                            : v.path("value").asText("");
                    vars.add(new Variable(key, value, secret));
                }
                envs.put(name.toLowerCase(Locale.ROOT), new Environment(name, vars));
            }
        } catch (IOException | RuntimeException e) {
            envs.clear();   // unreadable file: start empty rather than failing the project open
            unreadable(jsonFile, e);
        }
    }

    /** The secret values, or {@code null} without a readable file: the environments then load with empty secrets. */
    private JsonNode loadSecrets() {
        if (!Files.isRegularFile(secretsFile)) {
            return null;
        }
        try {
            return Json.parse(Files.readAllBytes(secretsFile));
        } catch (IOException | RuntimeException e) {
            unreadable(secretsFile, e);
            return null;
        }
    }

    private void unreadable(Path file, Exception problem) {
        if (problem instanceof IOException) {   // no access right now; damaged content is a RuntimeException
            savingSuspended = true;
            LOGGER.warn("An environments file could not be opened ({}); environment changes are not saved until the "
                    + "project is opened again", problem.getClass().getSimpleName());
        } else {
            keepAside(file, problem);
        }
    }

    /**
     * Renames a file that could not be read, because the next change writes a new one in its place. Only the kind of
     * error is logged, so the log cannot depend on what a secrets file contains.
     */
    private static void keepAside(Path file, Exception problem) {
        String suffix = ".corrupt-" + System.currentTimeMillis();
        String kind = problem.getClass().getSimpleName();
        try {
            Files.move(file, file.resolveSibling(file.getFileName() + suffix));
            LOGGER.warn("An environments file could not be read ({}); it was kept with the suffix {}", kind, suffix);
        } catch (IOException moveFailed) {
            LOGGER.warn("An environments file could not be read ({}) or moved aside ({})", kind,
                    moveFailed.getClass().getSimpleName());
        }
    }
}
