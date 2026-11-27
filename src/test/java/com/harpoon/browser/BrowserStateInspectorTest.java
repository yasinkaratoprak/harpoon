package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.archive.ProjectArchiver;
import com.harpoon.core.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Against the CDP contract's test transport ({@link FakeChromium}); no real browser needed. */
class BrowserStateInspectorTest {
    private static final String ORIGIN = "https://app.example.test";
    private FakeChromium fake;
    private CdpClient client;
    private BrowserStateInspector inspector;

    @TempDir Path dir;

    @BeforeEach
    void setUp() throws Exception {
        fake = new FakeChromium();
        client = CdpClient.connect(fake.browserUrl());
        String session = client.attachToTarget("T1").get(5, TimeUnit.SECONDS);
        inspector = new BrowserStateInspector(client, session);
    }

    @AfterEach
    void tearDown() throws Exception {
        client.close();
        fake.close();
    }

    private static Map<String, Object> cookie(String name, String value, String domain, boolean httpOnly) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("name", name); c.put("value", value); c.put("domain", domain); c.put("path", "/");
        c.put("expires", -1); c.put("secure", true); c.put("httpOnly", httpOnly); c.put("sameSite", "Lax");
        return c;
    }

    @Test
    void readsCookiesAndBothStorageAreasOfTheAttachedTabsOrigin() throws Exception {
        fake.cookies.add(cookie("sid", "s3cr3t", "app.example.test", true));
        fake.cookies.add(cookie("pref", "dark", ".example.test", false));
        fake.localStorage.put("token", "abc");
        fake.sessionStorage.put("step", "2");
        var state = inspector.read().get(5, TimeUnit.SECONDS);
        assertEquals(ORIGIN, state.origin());
        assertEquals(ORIGIN + "/app", state.url());
        assertEquals(List.of("sid", "pref"), state.cookies().stream().map(BrowserStateInspector.Cookie::name).toList());
        assertTrue(state.cookies().getFirst().httpOnly() && state.cookies().getFirst().session());
        assertEquals(List.of(new BrowserStateInspector.Item("token", "abc")), state.local());
        assertEquals(List.of(new BrowserStateInspector.Item("step", "2")), state.session());
        JsonNode getCookies = fake.awaitCommand("Network.getCookies", 2000);
        assertEquals(ORIGIN + "/app", getCookies.at("/params/urls/0").asText(), "only cookies visible to the tab's URL");
        assertEquals(getCookies.path("sessionId").asText(), "S-T1", "commands go to the attached tab's session");
    }

    @Test
    void adversarialKeysAndValuesReachThePageExactlyAndNeverBecomeCode() throws Exception {
        List<String> nasty = List.of("\"); alert(1); //", "back\\slash\\\\", "it's 'quoted'", "line\nbreak\r\u2028\u2029end",
                "</script><script>alert(2)</script>", "${x}`tpl`", "emoji ✓ 😀 ş", "\u0000nul", "' + location.href + '");
        for (int i = 0; i < nasty.size(); i++) {
            inspector.setItem(ORIGIN, BrowserStateInspector.Area.LOCAL, nasty.get(i), nasty.get(nasty.size() - 1 - i)).get(5, TimeUnit.SECONDS);
        }
        for (int i = 0; i < nasty.size(); i++) assertEquals(nasty.get(nasty.size() - 1 - i), fake.localStorage.get(nasty.get(i)));
        String template = null;
        for (String expression : fake.evaluated) {
            if (!expression.contains("setItem")) continue;
            assertTrue(expression.chars().allMatch(c -> c >= 0x20 && c < 0x7f), "pure printable ASCII: " + expression);
            int args = expression.lastIndexOf("})(");
            String code = expression.substring(0, args + 3);
            JsonNode literals = Json.parse("[" + expression.substring(args + 3, expression.length() - 1) + "]");
            assertEquals(3, literals.size(), "exactly three string arguments, nothing else after the code");
            if (template == null) template = code;
            assertEquals(template, code, "the code part never changes with the input");
            assertFalse(expression.substring(args + 3).contains("'"), "no raw quote can close a literal");
        }
        assertNotNull(template);
        assertEquals("\"\\u003c/script\\u003e\"", BrowserStateInspector.jsString("</script>"));
        assertEquals("\"\\u2028\"", BrowserStateInspector.jsString("\u2028"));

        inspector.removeItem(ORIGIN, BrowserStateInspector.Area.LOCAL, nasty.getFirst()).get(5, TimeUnit.SECONDS);
        assertFalse(fake.localStorage.containsKey(nasty.getFirst()));
        fake.sessionStorage.put("a", "1");
        inspector.clear(ORIGIN, BrowserStateInspector.Area.SESSION).get(5, TimeUnit.SECONDS);
        assertTrue(fake.sessionStorage.isEmpty());
        assertFalse(fake.localStorage.isEmpty(), "clearing one area leaves the other");
    }

    @Test
    void editsAreRefusedWhenTheTabIsNoLongerOnTheOriginTheTesterSaw() throws Exception {
        fake.localStorage.put("k", "original");
        fake.pageOrigin = "https://other.example";
        var storage = assertThrows(ExecutionException.class,
                () -> inspector.setItem(ORIGIN, BrowserStateInspector.Area.LOCAL, "k", "changed").get(5, TimeUnit.SECONDS));
        assertTrue(storage.getCause().getMessage().contains("now on https://other.example"), storage.getCause().getMessage());
        assertEquals("original", fake.localStorage.get("k"));
        var cookie = assertThrows(ExecutionException.class, () -> inspector.setCookie(ORIGIN,
                new BrowserStateInspector.Cookie("sid", "x", "app.example.test", "/", -1, true, true, "Lax")).get(5, TimeUnit.SECONDS));
        assertTrue(cookie.getCause().getMessage().contains("now on"), cookie.getCause().getMessage());
        assertNull(fake.awaitCommand("Network.setCookie", 200), "nothing was set");
    }

    @Test
    void cookieEditsStayWithinTheCurrentSite() throws Exception {
        var foreign = assertThrows(ExecutionException.class, () -> inspector.setCookie(ORIGIN,
                new BrowserStateInspector.Cookie("sid", "x", "bank.example", "/", -1, true, true, "Lax")).get(5, TimeUnit.SECONDS));
        assertTrue(foreign.getCause().getMessage().contains("does not belong to"), foreign.getCause().getMessage());
        inspector.setCookie(ORIGIN, new BrowserStateInspector.Cookie("sid", "new", ".example.test", "/", 1.9e9, true, true, "Strict"))
                .get(5, TimeUnit.SECONDS);
        inspector.setCookie(ORIGIN, new BrowserStateInspector.Cookie("hostonly", "v", "", "/x", -1, false, false, ""))
                .get(5, TimeUnit.SECONDS);
        assertEquals(2, fake.cookies.size());
        assertEquals(ORIGIN + "/x", fake.commands().stream().filter(c -> c.path("method").asText().equals("Network.setCookie"))
                .reduce((a, b) -> b).orElseThrow().at("/params/url").asText(), "a host-only cookie is set by URL");
        inspector.deleteCookie(ORIGIN, new BrowserStateInspector.Cookie("sid", "", ".example.test", "/", -1, false, false, ""))
                .get(5, TimeUnit.SECONDS);
        assertEquals(List.of("hostonly"), fake.cookies.stream().map(c -> c.get("name")).toList());
    }

    @Test
    void snapshotsAreEncryptedAndReapplyIntoAFreshTabOnTheSameOrigin() throws Exception {
        fake.cookies.add(cookie("sid", "s3cr3t-session", "app.example.test", true));
        fake.localStorage.put("token", "eyJ\"quoted\"\\");
        fake.sessionStorage.put("cart", "[1,2]");
        var snapshot = BrowserStateInspector.Snapshot.of(inspector.read().get(5, TimeUnit.SECONDS));
        char[] password = "correct horse".toCharArray();
        byte[] sealed = BrowserStateInspector.seal(snapshot, password);
        String asText = new String(sealed, java.nio.charset.StandardCharsets.ISO_8859_1);
        assertFalse(asText.contains("s3cr3t") || asText.contains("token") || asText.contains("example"), "nothing readable on disk");
        assertThrows(IOException.class, () -> BrowserStateInspector.open(sealed, "wrong password".toCharArray()));
        assertThrows(IOException.class, () -> BrowserStateInspector.seal(snapshot, "short".toCharArray()));
        var reopened = BrowserStateInspector.open(sealed, password);
        assertEquals(snapshot, reopened);

        fake.cookies.clear(); fake.localStorage.clear(); fake.sessionStorage.clear();   // a fresh tab
        assertEquals(3, inspector.apply(reopened, ORIGIN).get(5, TimeUnit.SECONDS));
        assertEquals("s3cr3t-session", fake.cookies.getFirst().get("value"));
        assertEquals(true, fake.cookies.getFirst().get("httpOnly"));
        assertEquals("eyJ\"quoted\"\\", fake.localStorage.get("token"));
        assertEquals("[1,2]", fake.sessionStorage.get("cart"));
        var elsewhere = assertThrows(ExecutionException.class, () -> inspector.apply(reopened, "https://other.example").get(5, TimeUnit.SECONDS));
        assertTrue(elsewhere.getCause().getMessage().contains("Open that origin"));
    }

    @Test
    void snapshotFilesStayOutOfUnencryptedProjectExports() throws Exception {
        Path project = Files.createDirectories(dir.resolve("project"));
        Files.writeString(project.resolve("scope.txt"), "app.example.test\n");
        Path states = Files.createDirectories(project.resolve(ProjectArchiver.SENSITIVE_DIR));
        Files.write(states.resolve("app" + BrowserStateInspector.SNAPSHOT_EXTENSION), new byte[] {1, 2, 3});
        Path plain = dir.resolve("plain.harpoonproj"), encrypted = dir.resolve("enc.harpoonproj");
        ProjectArchiver.export(project, plain, null);
        ProjectArchiver.export(project, encrypted, "archive password".toCharArray());
        try (var p = ProjectArchiver.prepareRestore(plain, null)) {
            assertEquals(List.of("scope.txt"), p.preview().files().stream().map(ProjectArchiver.FileInfo::path).toList());
        }
        try (var p = ProjectArchiver.prepareRestore(encrypted, "archive password".toCharArray())) {
            assertTrue(p.preview().files().stream().anyMatch(f -> f.path().equals("browser-state/app.hstate")),
                    "an encrypted export may carry them");
        }
    }
}
