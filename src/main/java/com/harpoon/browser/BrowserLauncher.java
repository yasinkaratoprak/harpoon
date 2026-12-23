package com.harpoon.browser;

import com.harpoon.core.CertAuthority;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/** Starts supported browsers with private, disposable profiles; never invokes a shell. */
public final class BrowserLauncher implements AutoCloseable {
    public enum Family { CHROMIUM, FIREFOX }
    public record Request(Family family, String executableOverride, int port, boolean trustSpki) { }
    public record Plan(Path executable, Path profile, List<String> command, String warning) {
        public Plan { command = List.copyOf(command); }
    }

    private static final int PROCESS_TIMEOUT_SECONDS = 10;
    private final CertAuthority ca;
    private static final class Run {
        final Process process;
        final Set<ProcessHandle> descendants = ConcurrentHashMap.newKeySet();
        Run(Process process) { this.process = process; }
        void snapshot() { process.descendants().forEach(descendants::add); }
        boolean alive() { return process.isAlive() || descendants.stream().anyMatch(ProcessHandle::isAlive); }
    }
    private final Map<Plan, Run> profiles = new IdentityHashMap<>();
    private boolean closed;
    // Shutdown-hook state is deliberately outside the monitor: the hook must never wait for a thread that holds it.
    private final Set<Path> hookProfiles = ConcurrentHashMap.newKeySet();
    private final Set<Run> hookRuns = ConcurrentHashMap.newKeySet();
    private Thread shutdownHook;

    public BrowserLauncher(CertAuthority ca) { this.ca = java.util.Objects.requireNonNull(ca); }

    /** Resolve an installed executable. An explicit path is authoritative and must be executable. */
    public static Path discover(Family family, String override) throws IOException {
        return discover(family, override, System.getProperty("os.name", ""), System.getenv());
    }

    static Path discover(Family family, String override, String os, Map<String, String> env) throws IOException {
        java.util.Objects.requireNonNull(family);
        if (override != null && !override.isBlank()) {
            Path chosen = Path.of(override.strip()).toAbsolutePath().normalize();
            if (executable(chosen)) return chosen;
            throw new IOException("Browser executable is not an executable file: " + chosen);
        }
        boolean windows = os.toLowerCase(Locale.ROOT).contains("win") && !os.toLowerCase(Locale.ROOT).contains("darwin");
        boolean mac = os.toLowerCase(Locale.ROOT).contains("mac") || os.toLowerCase(Locale.ROOT).contains("darwin");
        List<Path> candidates = new ArrayList<>();
        if (mac) {
            if (family == Family.CHROMIUM) {
                for (String name : List.of("Google Chrome", "Chromium", "Microsoft Edge")) {
                    candidates.add(Path.of("/Applications", name + ".app", "Contents", "MacOS", name));
                    String home = env.get("HOME");
                    if (home != null && !home.isBlank()) candidates.add(Path.of(home, "Applications", name + ".app", "Contents", "MacOS", name));
                }
            } else {
                candidates.add(Path.of("/Applications/Firefox.app/Contents/MacOS/firefox"));
                String home = env.get("HOME");
                if (home != null && !home.isBlank()) candidates.add(Path.of(home, "Applications/Firefox.app/Contents/MacOS/firefox"));
            }
        } else if (windows) {
            for (String root : List.of(env.getOrDefault("PROGRAMFILES", ""), env.getOrDefault("PROGRAMFILES(X86)", ""), env.getOrDefault("LOCALAPPDATA", ""))) {
                if (root.isBlank()) continue;
                if (family == Family.CHROMIUM) {
                    candidates.add(Path.of(root, "Google", "Chrome", "Application", "chrome.exe"));
                    candidates.add(Path.of(root, "Microsoft", "Edge", "Application", "msedge.exe"));
                    candidates.add(Path.of(root, "Chromium", "Application", "chrome.exe"));
                } else candidates.add(Path.of(root, "Mozilla Firefox", "firefox.exe"));
            }
        } else {
            if (family == Family.CHROMIUM) {
                for (String name : List.of("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable")) candidates.add(Path.of("/usr/bin", name));
            } else candidates.add(Path.of("/usr/bin/firefox"));
        }
        return searchCandidates(family, windows, candidates, env);
    }

    static Path searchCandidates(Family family, boolean windows, List<Path> candidates, Map<String, String> env) throws IOException {
        for (Path p : candidates) if (executable(p)) return p.toAbsolutePath().normalize();
        String path = env.getOrDefault("PATH", "");
        String separator = windows ? ";" : ":";
        List<String> names = family == Family.CHROMIUM
                ? (windows ? List.of("chrome.exe", "chromium.exe", "msedge.exe") : List.of("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable"))
                : (windows ? List.of("firefox.exe") : List.of("firefox"));
        for (String dir : path.split(java.util.regex.Pattern.quote(separator))) {
            if (dir.isBlank()) continue; // never resolve an empty PATH component against the working directory
            for (String name : names) {
                Path p = Path.of(dir, name);
                if (executable(p)) return p.toAbsolutePath().normalize();
            }
        }
        throw new IOException("No " + family + " browser found; set the executable path explicitly.");
    }

    private static boolean executable(Path p) { return Files.isRegularFile(p) && Files.isExecutable(p); }

    /** Creates a profile and command for review; caller must discard an unused plan. Do not call on the FX thread. */
    public synchronized Plan prepare(Request request) throws Exception {
        if (closed) throw new IllegalStateException("Browser launcher is closed");
        java.util.Objects.requireNonNull(request);
        if (request.port() < 1 || request.port() > 65535) throw new IllegalArgumentException("Start the proxy and use a port from 1 to 65535");
        if (request.family() == Family.FIREFOX && request.trustSpki()) throw new IllegalArgumentException("The SPKI option is Chromium only");
        Path browser = discover(request.family(), request.executableOverride());
        Path profile = Files.createTempDirectory("harpoon-browser-").toAbsolutePath().normalize();
        try {
            try { Files.setPosixFilePermissions(profile, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)); }
            catch (UnsupportedOperationException ignored) { /* platform ACLs */ }
            Path certificate = profile.resolve("harpoon-ca.pem");
            ca.exportPem(certificate);
            String warning = "";
            String spki = request.trustSpki() ? spki(certificate) : null;
            if (request.family() == Family.FIREFOX) {
                writeFirefoxPreferences(profile, request.port());
                warning = importFirefoxCa(profile, certificate, System.getenv());
            }
            List<String> command = command(request.family(), browser, profile, request.port(), spki);
            Plan plan = new Plan(browser, profile, command, warning);
            profiles.put(plan, null);
            hookProfiles.add(profile);
            registerShutdownHook();
            return plan;
        } catch (Exception e) {
            deleteProfile(profile);
            throw e;
        }
    }

    /** Fixed crawler options; the generated command remains protected by the regular plan validator. */
    public synchronized Plan prepareHeadless(String executableOverride, int proxyPort) throws Exception {
        Plan original = prepare(new Request(Family.CHROMIUM, executableOverride, proxyPort, true));
        List<String> args = new ArrayList<>(original.command());
        args.addAll(List.of("--headless=new", "--disable-extensions", "--disable-quic",
                "--disable-component-update", "--disable-default-apps", "--disable-domain-reliability",
                "--disable-features=MediaRouter,OptimizationHints,Prerender2,SpeculationRulesPrefetch,WebTransport",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0"));
        Plan headless = new Plan(original.executable(), original.profile(), args, original.warning());
        profiles.remove(original);
        profiles.put(headless, null); // same profile directory, already tracked for the shutdown hook
        return headless;
    }

    static List<String> command(Family family, Path browser, Path profile, int port, String spki) {
        return command(family, browser, profile, port, spki, System.getProperty("os.name", "").startsWith("Windows"));
    }

    static List<String> command(Family family, Path browser, Path profile, int port, String spki, boolean windows) {
        List<String> args = new ArrayList<>();
        args.add(browser.toString());
        if (family == Family.CHROMIUM) {
            args.add("--user-data-dir=" + profile);
            args.add("--proxy-server=127.0.0.1:" + port);
            // Chromium otherwise bypasses an explicit proxy for loopback destinations.
            args.add("--proxy-bypass-list=<-loopback>");
            args.add("--no-first-run");
            args.add("--no-default-browser-check");
            args.add("--disable-background-networking");
            args.add("--disable-sync");
            if (spki != null) args.add("--ignore-certificate-errors-spki-list=" + spki);
        } else {
            // firefox.exe is a launcher process that starts the browser and exits; the profile would be deleted under
            // the running browser. This flag (LauncherProcessWin.cpp) keeps the launcher alive as long as the browser.
            if (windows) args.add("-wait-for-browser");
            args.add("-no-remote");
            args.add("-profile");
            args.add(profile.toString());
        }
        args.add("about:blank");
        return List.copyOf(args);
    }

    private static String spki(Path pem) throws Exception {
        try (InputStream in = Files.newInputStream(pem)) {
            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded()));
        }
    }

    static void writeFirefoxPreferences(Path profile, int port) throws IOException {
        Files.writeString(profile.resolve("user.js"), """
                user_pref("network.proxy.type", 1);
                user_pref("network.proxy.http", "127.0.0.1");
                user_pref("network.proxy.http_port", %1$d);
                user_pref("network.proxy.ssl", "127.0.0.1");
                user_pref("network.proxy.ssl_port", %1$d);
                user_pref("network.proxy.no_proxies_on", "");
                user_pref("network.proxy.allow_hijacking_localhost", true);
                user_pref("browser.startup.homepage", "about:blank");
                user_pref("browser.startup.page", 0);
                user_pref("browser.shell.checkDefaultBrowser", false);
                """.formatted(port));
    }

    private static String importFirefoxCa(Path profile, Path pem, Map<String, String> env) {
        Path certutil = findTool("certutil", env);
        if (certutil == null) return manualWarning(pem, "certutil is unavailable");
        try {
            if (!run(List.of(certutil.toString(), "-N", "-d", "sql:" + profile, "--empty-password"))
                    || !run(List.of(certutil.toString(), "-A", "-d", "sql:" + profile, "-n", "Harpoon CA", "-t", "C,,", "-i", pem.toString()))) {
                return manualWarning(pem, "certutil could not import the certificate");
            }
            return "Firefox profile trusts Harpoon's CA. Trust is limited to this temporary profile.";
        } catch (IOException e) {
            return manualWarning(pem, "certutil could not be run");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return manualWarning(pem, "certutil import was interrupted");
        }
    }

    private static String manualWarning(Path pem, String reason) {
        return "Firefox CA import not completed (" + reason + "). In the launched browser, open Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import, select " + pem + ", and trust it to identify websites. The file and profile are temporary.";
    }

    private static Path findTool(String name, Map<String, String> env) {
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
        for (String dir : env.getOrDefault("PATH", "").split(java.util.regex.Pattern.quote(windows ? ";" : ":"))) {
            if (dir.isBlank()) continue;
            Path p = Path.of(dir, windows ? name + ".exe" : name);
            if (executable(p)) return p;
        }
        return null;
    }

    private static boolean run(List<String> args) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(args).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            if (!p.waitFor(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                p.waitFor(2, TimeUnit.SECONDS);
                return false;
            }
            return p.exitValue() == 0;
        } catch (InterruptedException e) {
            p.destroyForcibly();
            throw e;
        }
    }

    /** Launch only reviewed, protected options; edited extra options are limited to an allowlist. */
    public synchronized void launch(Plan plan, List<String> editedCommand) throws IOException {
        if (closed || !profiles.containsKey(plan) || profiles.get(plan) != null) throw new IllegalStateException("Plan is no longer available");
        validateEdited(plan, editedCommand);
        Process p = new ProcessBuilder(List.copyOf(editedCommand)).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        Run run = new Run(p);
        run.snapshot();
        profiles.put(plan, run);
        hookRuns.add(run);
        Thread.ofVirtual().name("harpoon-browser-monitor").start(() -> monitor(plan, run));
    }

    static void validateEdited(Plan plan, List<String> edited) {
        if (edited == null || edited.isEmpty()) throw new IllegalArgumentException("Command is empty");
        List<String> remaining = new ArrayList<>(edited);
        for (String original : plan.command()) {
            if (remaining.isEmpty() || !remaining.removeFirst().equals(original))
                throw new IllegalArgumentException("Keep the generated executable and isolation, proxy and CA arguments unchanged and in order; add permitted options after them.");
        }
        for (String arg : remaining) {
            if (!(arg.equals("--start-maximized") || arg.equals("--incognito") || arg.equals("--disable-extensions")
                    || arg.equals("--headless=new") || arg.equals("--disable-gpu")
                    || arg.equals("--private-window") || arg.matches("--window-size=[0-9]{1,5},[0-9]{1,5}")
                    || arg.matches("--window-position=-?[0-9]{1,5},-?[0-9]{1,5}")))
                throw new IllegalArgumentException("Unsupported extra argument: " + arg + ". Only safe window/privacy options can be added.");
        }
    }

    private void monitor(Plan plan, Run run) {
        try {
            while (run.alive()) {
                if (run.process.isAlive()) run.snapshot();
                Thread.sleep(100);
            }
            synchronized (this) {
                if (profiles.get(plan) == run) {
                    // Keep failed deletions in the map so closeAll can report and retry them.
                    try { deleteProfile(plan.profile()); forget(plan, run); unregisterShutdownHookIfIdle(); } catch (IOException ignored) { }
                }
            }
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    /** Deletes a plan that has not been started. */
    public synchronized void discard(Plan plan) throws IOException {
        if (!profiles.containsKey(plan)) return;
        if (profiles.get(plan) != null) throw new IllegalStateException("Cannot discard a running browser; close it first");
        deleteProfile(plan.profile());
        forget(plan, null);
        unregisterShutdownHookIfIdle();
    }

    /** Stops only processes started by this launcher and removes their profiles. Do not call on the FX thread. */
    public synchronized void closeAll() throws IOException {
        IOException failure = null;
        for (var entry : new ArrayList<>(profiles.entrySet())) {
            Run run = entry.getValue();
            if (run != null) {
                run.snapshot();
                run.descendants.forEach(ProcessHandle::destroy);
                run.process.destroy();
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
                while (run.alive() && System.nanoTime() < until) {
                    try { Thread.sleep(25); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
                }
                run.descendants.stream().filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly);
                if (run.process.isAlive()) run.process.destroyForcibly();
                until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
                while (run.alive() && System.nanoTime() < until) {
                    try { Thread.sleep(25); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
                }
            }
            if (run == null || !run.alive()) {
                try { deleteProfile(entry.getKey().profile()); forget(entry.getKey(), run); }
                catch (IOException e) { if (failure == null) failure = new IOException("Could not remove browser profile: " + entry.getKey().profile(), e); }
            } else if (failure == null) {
                failure = new IOException("Browser processes are still exiting; profile retained: " + entry.getKey().profile());
            }
        }
        if (failure != null) throw failure;
        unregisterShutdownHookIfIdle();
    }

    @Override public synchronized void close() throws IOException { closed = true; closeAll(); }

    private void forget(Plan plan, Run run) {
        profiles.remove(plan); hookProfiles.remove(plan.profile());
        if (run != null) hookRuns.remove(run);
    }

    /**
     * A JVM that exits (System.exit, SIGINT, SIGTERM) without close() would otherwise leave Chromium running and its
     * profile in the temp dir. Registered once while this launcher owns something, removed when nothing is left.
     * No startup sweep exists on purpose: other harpoon-browser-* directories may belong to a live Harpoon instance.
     */
    private void registerShutdownHook() {
        if (shutdownHook != null) return;
        Thread hook = new Thread(this::killAndDeleteForShutdown, "harpoon-browser-shutdown");
        try { Runtime.getRuntime().addShutdownHook(hook); shutdownHook = hook; }
        catch (IllegalStateException shuttingDown) { /* too late to register; the hook would not run */ }
    }

    private void unregisterShutdownHookIfIdle() {
        if (shutdownHook == null || !profiles.isEmpty()) return;
        try { Runtime.getRuntime().removeShutdownHook(shutdownHook); } catch (IllegalStateException shuttingDown) { /* running */ }
        shutdownHook = null;
    }

    boolean shutdownHookRegistered() { return shutdownHook != null; }

    /** Best effort and lock-free: kills every tracked process tree, then deletes the tracked profiles. */
    void killAndDeleteForShutdown() {
        List<Run> runs = new ArrayList<>(hookRuns);
        for (Run run : runs) {
            try { run.snapshot(); } catch (RuntimeException ignored) { }
            run.descendants.forEach(ProcessHandle::destroyForcibly);
            run.process.destroyForcibly();
        }
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (System.nanoTime() < until && runs.stream().anyMatch(Run::alive)) {
            try { Thread.sleep(25); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        }
        for (Path profile : new ArrayList<>(hookProfiles)) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try { deleteProfile(profile); hookProfiles.remove(profile); break; } catch (IOException | RuntimeException ignored) { }
            }
        }
    }

    private static void deleteProfile(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var paths = Files.walk(root)) {
            for (Path p : paths.sorted(Collections.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }
}
