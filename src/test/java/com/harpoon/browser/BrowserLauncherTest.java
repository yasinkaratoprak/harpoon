package com.harpoon.browser;

import com.harpoon.core.CertAuthority;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class BrowserLauncherTest {
    @TempDir Path temp;

    private static final boolean WINDOWS = System.getProperty("os.name", "").startsWith("Windows");

    /** A program that starts and keeps running. Windows cannot run a shell script, so it gets the JVM's own launcher. */
    private Path fakeExecutable(String name) throws IOException {
        if (WINDOWS) return Path.of(ProcessHandle.current().info().command().orElseThrow());
        Path p = temp.resolve(name);
        Files.writeString(p, "#!/bin/sh\nexec sleep 60\n");
        assertTrue(p.toFile().setExecutable(true));
        return p;
    }

    @Test void discoveryRespectsExplicitPathAndSearchesPath() throws Exception {
        Path first = Files.createDirectory(temp.resolve("one"));
        Path second = Files.createDirectory(temp.resolve("two"));
        Path browser = Files.writeString(second.resolve(WINDOWS ? "chrome.exe" : "chromium"), "fake");
        assertTrue(browser.toFile().setExecutable(true));
        assertEquals(browser.toAbsolutePath(), BrowserLauncher.searchCandidates(BrowserLauncher.Family.CHROMIUM, WINDOWS, List.of(),
                Map.of("PATH", first + java.io.File.pathSeparator + second)));
        Path selected = fakeExecutable("selected");
        assertEquals(selected.toAbsolutePath(), BrowserLauncher.discover(BrowserLauncher.Family.CHROMIUM, selected.toString(), "test-os", Map.of("PATH", second.toString())));
        assertThrows(IOException.class, () -> BrowserLauncher.discover(BrowserLauncher.Family.CHROMIUM, temp.resolve("missing").toString(), "test-os", Map.of("PATH", second.toString())));
        assertThrows(IOException.class, () -> BrowserLauncher.searchCandidates(BrowserLauncher.Family.FIREFOX, WINDOWS, List.of(), Map.of("PATH", first.toString())));
    }

    @Test void commandsSetIsolatedProfilesProxyAndOptionalCaHash() {
        Path bin = Path.of("/browser"), profile = Path.of("/tmp/profile with spaces");
        // Path.toString() uses the platform's separator, so the expected strings come from the same Path objects.
        String b = bin.toString(), pr = profile.toString();
        assertEquals(List.of(b, "--user-data-dir=" + pr, "--proxy-server=127.0.0.1:18080",
                        "--proxy-bypass-list=<-loopback>", "--no-first-run", "--no-default-browser-check",
                        "--disable-background-networking", "--disable-sync", "about:blank"),
                BrowserLauncher.command(BrowserLauncher.Family.CHROMIUM, bin, profile, 18080, null));
        assertTrue(BrowserLauncher.command(BrowserLauncher.Family.CHROMIUM, bin, profile, 18080, "abcdef=")
                .contains("--ignore-certificate-errors-spki-list=abcdef="));
        assertEquals(List.of(b, "-no-remote", "-profile", pr, "about:blank"),
                BrowserLauncher.command(BrowserLauncher.Family.FIREFOX, bin, profile, 18080, null, false));
        // On Windows firefox.exe is a launcher that exits at once unless it is told to wait for the browser.
        assertEquals(List.of(b, "-wait-for-browser", "-no-remote", "-profile", pr, "about:blank"),
                BrowserLauncher.command(BrowserLauncher.Family.FIREFOX, bin, profile, 18080, null, true));
    }

    @Test void firefoxPreferencesSetHttpHttpsAndDoNotBypassLoopback() throws Exception {
        BrowserLauncher.writeFirefoxPreferences(temp, 12345);
        String prefs = Files.readString(temp.resolve("user.js"));
        assertTrue(prefs.contains("user_pref(\"network.proxy.http\", \"127.0.0.1\")"));
        assertTrue(prefs.contains("user_pref(\"network.proxy.ssl_port\", 12345)"));
        assertTrue(prefs.contains("user_pref(\"network.proxy.no_proxies_on\", \"\")"));
        assertTrue(prefs.contains("user_pref(\"network.proxy.allow_hijacking_localhost\", true)"));
    }

    @Test void profileCreationValidationAndCleanup() throws Exception {
        Path fake = fakeExecutable("fake-browser");
        CertAuthority ca = CertAuthority.loadOrCreate(temp.resolve("ca"));
        try (var launcher = new BrowserLauncher(ca)) {
            var request = new BrowserLauncher.Request(BrowserLauncher.Family.CHROMIUM, fake.toString(), 18080, true);
            var plan = launcher.prepare(request);
            var second = launcher.prepare(request);
            assertNotEquals(plan.profile(), second.profile());
            assertTrue(Files.isDirectory(plan.profile()));
            assertTrue(Files.isRegularFile(plan.profile().resolve("harpoon-ca.pem")));
            assertTrue(plan.command().stream().anyMatch(s -> s.startsWith("--ignore-certificate-errors-spki-list=")));
            var added = new ArrayList<>(plan.command());
            added.add("--user-data-dir=/home/user/profile");
            assertThrows(IllegalArgumentException.class, () -> launcher.launch(plan, added));
            var replaced = new ArrayList<>(plan.command());
            replaced.set(1, "--user-data-dir=/home/user/profile");
            assertThrows(IllegalArgumentException.class, () -> launcher.launch(plan, replaced));
            var forged = new BrowserLauncher.Plan(plan.executable(), plan.profile(), plan.command(), plan.warning());
            assertThrows(IllegalStateException.class, () -> launcher.launch(forged, forged.command()));
            launcher.discard(second);
            assertFalse(Files.exists(second.profile()));
            launcher.launch(plan, plan.command());
            launcher.closeAll();
            assertFalse(Files.exists(plan.profile()));
        }
    }

    @Test void reviewedCommandPermitsOnlyConstrainedExtras() {
        var args = BrowserLauncher.command(BrowserLauncher.Family.CHROMIUM, Path.of("/browser"), Path.of("/profile"), 80, null);
        var plan = new BrowserLauncher.Plan(Path.of("/browser"), Path.of("/profile"), args, "");
        var safe = new ArrayList<>(args); safe.add("--window-size=1200,800");
        assertDoesNotThrow(() -> BrowserLauncher.validateEdited(plan, safe));
        var unsafe = new ArrayList<>(args); unsafe.add("--ignore-certificate-errors");
        assertThrows(IllegalArgumentException.class, () -> BrowserLauncher.validateEdited(plan, unsafe));
    }

    @Test void shutdownHookKillsTheProcessTreeAndDeletesTheProfileWithoutClose() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name").startsWith("Windows"), "POSIX process fixture");
        Path pid = temp.resolve("child.pid"), executable = temp.resolve("tree-browser");
        Files.writeString(executable, "#!/bin/sh\nsleep 60 &\necho $! > '" + pid + "'\nwait\n");
        assertTrue(executable.toFile().setExecutable(true));
        var launcher = new BrowserLauncher(CertAuthority.loadOrCreate(temp.resolve("ca")));
        var plan = launcher.prepareHeadless(executable.toString(), 18081);
        assertTrue(launcher.shutdownHookRegistered());
        long child = -1;
        try {
            launcher.launch(plan, plan.command());
            long until = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
            while ((!Files.exists(pid) || Files.size(pid) == 0) && System.nanoTime() < until) Thread.sleep(20);
            child = Long.parseLong(Files.readString(pid).strip());
            Thread.sleep(150);
            launcher.killAndDeleteForShutdown(); // what the hook thread runs; no close() involved
            assertFalse(ProcessHandle.of(child).map(ProcessHandle::isAlive).orElse(false));
            assertFalse(Files.exists(plan.profile()));
        } finally {
            launcher.close();
            if (child > 0) ProcessHandle.of(child).ifPresent(ProcessHandle::destroyForcibly);
        }
        assertFalse(launcher.shutdownHookRegistered(), "close() removes the hook");
    }
}
