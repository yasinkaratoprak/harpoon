package com.harpoon;

import com.harpoon.core.EnvironmentStore;
import com.harpoon.core.EnvironmentStore.Applied;
import com.harpoon.core.EnvironmentStore.Environment;
import com.harpoon.core.EnvironmentStore.Variable;
import com.harpoon.core.Macro;
import com.harpoon.core.SessionAwareSender;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRules;
import com.harpoon.core.Upstream;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EnvironmentStoreTest {

    @TempDir
    Path dir;

    private static byte[] wire(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String text(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static Environment env(String name, Variable... vars) {
        return new Environment(name, List.of(vars));
    }

    private static EnvironmentStore sample() {
        EnvironmentStore store = EnvironmentStore.inMemory();
        store.put(env("dev", new Variable("host", "dev.example", false), new Variable("user", "alice", false),
                new Variable("token", "S3CR3T-DEV", true)));
        store.put(env("prod", new Variable("host", "www.example", false), new Variable("user", "bob", false),
                new Variable("token", "S3CR3T-PROD", true)));
        return store;
    }

    // ---- substitution ----

    @Test
    void substitutesKeysAndReportsWhichOnesWereUsed() {
        Applied a = sample().apply(wire("GET /u/{{user}} HTTP/1.1\r\nHost: {{host}}\r\nAuthorization: Bearer {{token}}\r\n\r\n"), "dev");
        assertEquals("GET /u/alice HTTP/1.1\r\nHost: dev.example\r\nAuthorization: Bearer S3CR3T-DEV\r\n\r\n", text(a.wire()));
        assertEquals(List.of("user", "host", "token"), a.substituted());
        assertTrue(a.unresolved().isEmpty());
        assertTrue(a.summary().contains("Substituted: user, host, token"));
        assertFalse(a.summary().contains("S3CR3T"), "the status line must name keys, never values");
    }

    @Test
    void unresolvedKeysAreLeftAsTypedAndReported() {
        Applied a = sample().apply(wire("GET /{{user}}/{{missing}}/{{missing}} HTTP/1.1\r\n\r\n"), "dev");
        assertEquals("GET /alice/{{missing}}/{{missing}} HTTP/1.1\r\n\r\n", text(a.wire()));
        assertEquals(List.of("user"), a.substituted());
        assertEquals(List.of("missing"), a.unresolved());
        assertTrue(a.summary().contains("{{missing}}"));
        assertTrue(a.summary().contains("Unresolved"));
    }

    @Test
    void unknownOrNoEnvironmentChangesNothingButStillReportsUnresolved() {
        byte[] original = wire("GET /{{user}} HTTP/1.1\r\n\r\n");
        Applied none = sample().apply(original, null);
        assertEquals(text(original), text(none.wire()));
        assertEquals(List.of("user"), none.unresolved());
        Applied ghost = sample().apply(original, "no-such-env");
        assertEquals(text(original), text(ghost.wire()));
        assertEquals(List.of("user"), ghost.unresolved());
    }

    @Test
    void substitutionIsSinglePassSoValuesAreNeverExpandedAgain() {
        EnvironmentStore store = EnvironmentStore.inMemory();
        store.put(env("e", new Variable("a", "{{b}}", false), new Variable("b", "BOOM", false)));
        assertEquals("x={{b}} y=BOOM", text(store.apply(wire("x={{a}} y={{b}}"), "e").wire()));
    }

    @Test
    void otherBytesAndAWrongContentLengthSurviveUntouched() {
        byte[] request = new byte[] {'P', 'O', 'S', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\r', '\n',
                'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '9', '9', '9', '\r', '\n',
                '\r', '\n', (byte) 0xFF, (byte) 0x00, (byte) 0x80, '{', '{', 'u', 's', 'e', 'r', '}', '}'};
        byte[] out = sample().apply(request, "dev").wire();
        assertEquals(text(request).replace("{{user}}", "alice"), text(out));
        assertEquals((byte) 0xFF, out[text(request).indexOf('\u00FF')]);
        assertTrue(text(out).contains("Content-Length: 999"));
    }

    @Test
    void nonAsciiValuesAreInsertedAsUtf8Bytes() {
        EnvironmentStore store = EnvironmentStore.inMemory();
        store.put(env("e", new Variable("name", "Çağrı", false)));
        byte[] out = store.apply(wire("GET /{{name}} HTTP/1.1\r\n\r\n"), "e").wire();
        assertEquals("GET /Çağrı HTTP/1.1\r\n\r\n", new String(out, StandardCharsets.UTF_8));
    }

    @Test
    void applyTextWorksOnEditorText() {
        Applied a = sample().applyText("Host: {{host}} {{nope}}", "prod");
        assertEquals("Host: www.example {{nope}}", a.text());
        assertEquals(List.of("nope"), a.unresolved());
    }

    // ---- switching environments ----

    @Test
    void switchingEnvironmentsAndEditingThemTakesEffectImmediately() {
        EnvironmentStore store = sample();
        int[] changes = {0};
        store.onChange(() -> changes[0]++);
        byte[] req = wire("GET /{{user}} HTTP/1.1\r\n\r\n");
        assertEquals("GET /alice HTTP/1.1\r\n\r\n", text(store.apply(req, "dev").wire()));
        assertEquals("GET /bob HTTP/1.1\r\n\r\n", text(store.apply(req, "prod").wire()));
        assertEquals("GET /alice HTTP/1.1\r\n\r\n", text(store.apply(req, "DEV").wire()), "names are case-insensitive");
        store.put(env("dev", new Variable("user", "carol", false)));
        assertEquals("GET /carol HTTP/1.1\r\n\r\n", text(store.apply(req, "dev").wire()));
        assertTrue(store.rename("prod", "production"));
        assertEquals(List.of("dev", "production"), store.names());
        assertTrue(store.delete("dev"));
        assertNull(store.get("dev"));
        assertEquals(3, changes[0]);
    }

    // ---- ordering with session rules ----

    private static final class Server implements AutoCloseable {
        final ServerSocket socket;
        final List<String> requests = Collections.synchronizedList(new ArrayList<>());

        Server() throws IOException {
            socket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            Thread t = new Thread(() -> {
                while (!socket.isClosed()) {
                    try (Socket s = socket.accept()) {
                        String req = read(s.getInputStream());
                        requests.add(req);
                        String status;
                        String body;
                        if (req.startsWith("POST /login")) {
                            status = "200 OK";
                            body = "token=abc123";
                        } else if (req.contains("X-Token: abc123")) {
                            status = "200 OK";
                            body = "ok";
                        } else {
                            status = "401 Unauthorized";
                            body = "expired";
                        }
                        OutputStream out = s.getOutputStream();
                        out.write(("HTTP/1.1 " + status + "\r\nContent-Length: " + body.length()
                                + "\r\nConnection: close\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1));
                        out.flush();
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        private static String read(InputStream in) throws IOException {
            StringBuilder sb = new StringBuilder();
            while (!sb.toString().endsWith("\r\n\r\n")) {
                int c = in.read();
                if (c < 0) {
                    break;
                }
                sb.append((char) c);
            }
            String head = sb.toString();
            int idx = head.toLowerCase().indexOf("content-length:");
            if (idx >= 0) {
                int n = Integer.parseInt(head.substring(idx + 15, head.indexOf('\r', idx)).trim());
                for (int i = 0; i < n; i++) {
                    int c = in.read();
                    if (c < 0) {
                        break;
                    }
                    sb.append((char) c);
                }
            }
            return sb.toString();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    @Test
    void environmentIsAppliedBeforeTheSessionRuleAndTheRefreshedValueIsNotTouchedByIt() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(NioIoHandler.newFactory());
        try (Server server = new Server()) {
            Upstream upstream = new Upstream(group);
            SessionRules rules = new SessionRules();
            rules.add(new Macro("login", List.of(new Macro.Step(
                    "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nuser=admin", "token=([a-z0-9]+)", "token"))));
            rules.add(new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401", "127.0.0.1",
                    "login", "token", SessionRule.InjectTarget.HEADER, "X-Token"));
            EnvironmentStore store = EnvironmentStore.inMemory();
            // the env value itself contains a {{token}} look-alike: it must stay literal on both attempts
            store.put(env("dev", new Variable("q", "v1-{{token}}", false)));
            byte[] typed = wire("GET /secret?q={{q}} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            byte[] substituted = store.apply(typed, "dev").wire();
            try (SessionAwareSender sender = new SessionAwareSender(upstream, rules)) {
                byte[] response = sender.send("127.0.0.1", server.socket.getLocalPort(), false, substituted)
                        .get(20, TimeUnit.SECONDS);
                assertTrue(text(response).startsWith("HTTP/1.1 200"), text(response));
            }
            List<String> seen = List.copyOf(server.requests);
            assertEquals(3, seen.size());                                   // original, login macro, retry
            assertTrue(seen.get(0).startsWith("GET /secret?q=v1-{{token}} "), seen.get(0));
            assertTrue(seen.get(2).startsWith("GET /secret?q=v1-{{token}} "), seen.get(2));
            assertTrue(seen.get(2).contains("X-Token: abc123"), "session-refreshed value must reach the retry");
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).await(5, TimeUnit.SECONDS);
        }
    }

    // ---- secrets: masked, never in plain files or exports ----

    @Test
    void secretsNeverAppearInToStringExportsOrTheMaskedView() {
        EnvironmentStore store = sample();
        Variable secret = store.get("dev").variables().get(2);
        assertTrue(secret.secret());
        assertFalse(secret.toString().contains("S3CR3T"));
        assertTrue(secret.toString().contains(EnvironmentStore.MASK));
        assertEquals(EnvironmentStore.MASK, secret.display());
        assertEquals("alice", store.get("dev").variables().get(1).display());

        String json = store.exportJson();
        String csv = store.exportCsv();
        for (String export : new String[] {json, csv}) {
            assertFalse(export.contains("S3CR3T"), export);
            assertTrue(export.contains("token"));
        }
        assertTrue(json.contains("\"secret\" : true"));
        assertTrue(json.contains("alice"), "non-secret values are exported");
        assertTrue(csv.contains("dev,token,,true"), csv);

        assertEquals("Authorization: " + EnvironmentStore.MASK, store.mask("Authorization: S3CR3T-DEV", "dev"));
        assertEquals("S3CR3T-DEV", store.mask("S3CR3T-DEV", "prod"), "only the chosen environment's secrets are masked");
    }

    @Test
    void csvExportNeutralisesSpreadsheetFormulas() {
        EnvironmentStore store = EnvironmentStore.inMemory();
        store.put(env("e", new Variable("k", "=HYPERLINK(\"x\")", false)));
        assertTrue(store.exportCsv().contains("'=HYPERLINK"), store.exportCsv());
    }

    @Test
    void secretValuesLiveOnlyInTheOwnerOnlySecretsFileAndSurviveReopening() throws Exception {
        EnvironmentStore store = EnvironmentStore.open(dir);
        store.put(env("dev", new Variable("host", "dev.example", false), new Variable("token", "S3CR3T-DEV", true)));
        store.flush();

        String plain = Files.readString(dir.resolve(EnvironmentStore.JSON_FILE));
        assertTrue(plain.contains("dev.example"));
        assertFalse(plain.contains("S3CR3T"), "the plain project file must not hold secrets");
        Path secrets = dir.resolve(EnvironmentStore.SECRETS_FILE);
        assertTrue(Files.readString(secrets).contains("S3CR3T-DEV"));
        if (Files.getFileStore(secrets).supportsFileAttributeView("posix")) {
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                    Files.getPosixFilePermissions(secrets));
        }

        EnvironmentStore reopened = EnvironmentStore.open(dir);
        assertEquals(List.of("dev"), reopened.names());
        assertEquals("S3CR3T-DEV", reopened.get("dev").variables().get(1).value());
        assertTrue(reopened.get("dev").variables().get(1).secret());

        // the last secret turning non-secret removes the secrets file
        reopened.put(env("dev", new Variable("token", "plain-now", false)));
        reopened.flush();
        assertFalse(Files.exists(secrets));
    }

    @Test
    void damagedFilesStartEmptyInsteadOfFailing() throws Exception {
        Files.writeString(dir.resolve(EnvironmentStore.JSON_FILE), "{ not json");
        assertTrue(EnvironmentStore.open(dir).names().isEmpty());
    }

    @Test
    void aDamagedFileIsKeptAsideBeforeTheNextSaveReplacesIt() throws Exception {
        Files.writeString(dir.resolve(EnvironmentStore.JSON_FILE), "{ \"environments\": [ {\"name\":\"prod\" oops");
        EnvironmentStore store = EnvironmentStore.open(dir);
        store.put(env("dev", new Variable("a", "1", false)));
        store.flush();
        assertEquals(List.of("dev"), EnvironmentStore.open(dir).names());
        assertTrue(damagedCopy(EnvironmentStore.JSON_FILE).contains("prod"));
    }

    @Test
    void aDamagedSecretsFileDoesNotTakeTheEnvironmentsWithIt() throws Exception {
        EnvironmentStore store = EnvironmentStore.open(dir);
        store.put(env("dev", new Variable("host", "app.test", false), new Variable("token", "S3CR3T", true)));
        store.flush();
        Files.writeString(dir.resolve(EnvironmentStore.SECRETS_FILE), "{\"dev\":{\"token\":\"S3CR");

        EnvironmentStore reopened = EnvironmentStore.open(dir);
        assertEquals(List.of("dev"), reopened.names());
        assertEquals("app.test", reopened.get("dev").variables().get(0).value());
        assertEquals("", reopened.get("dev").variables().get(1).value());
        assertTrue(damagedCopy(EnvironmentStore.SECRETS_FILE).contains("S3CR"));
    }

    private String damagedCopy(String name) throws Exception {
        try (var files = Files.list(dir)) {
            return Files.readString(files.filter(f -> f.getFileName().toString().startsWith(name + ".corrupt-"))
                    .findFirst().orElseThrow());
        }
    }

    // ---- validation ----

    @Test
    void invalidNamesKeysAndDuplicatesAreRejected() {
        EnvironmentStore store = EnvironmentStore.inMemory();
        assertThrows(IllegalArgumentException.class, () -> store.put(env(" ")));
        assertThrows(IllegalArgumentException.class, () -> store.put(env("e", new Variable("bad key", "v", false))));
        assertThrows(IllegalArgumentException.class, () -> store.put(env("e", new Variable("", "v", false))));
        assertThrows(IllegalArgumentException.class, () -> store.put(env("e",
                new Variable("k", "1", false), new Variable("k", "2", false))));
        assertFalse(store.rename("missing", "x"));
        store.put(env("a"));
        store.put(env("b"));
        assertFalse(store.rename("a", "B"), "a name taken by another environment");
        assertFalse(store.delete("zzz"));
    }

    @Test
    void aDamagedSecretsFileIsNotQuotedInTheLog(@TempDir Path dir) throws Exception {
        java.nio.file.Files.writeString(dir.resolve(EnvironmentStore.JSON_FILE), "{\"version\":1,\"environments\":[]}");
        java.nio.file.Files.writeString(dir.resolve(EnvironmentStore.SECRETS_FILE), "hunter2secret");
        var logged = new java.util.concurrent.CopyOnWriteArrayList<String>();
        var handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                logged.add(r.getMessage() + " " + java.util.Arrays.toString(r.getParameters()) + " " + r.getThrown());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        var logger = java.util.logging.Logger.getLogger(EnvironmentStore.class.getName());
        logger.addHandler(handler);
        try {
            EnvironmentStore.open(dir);
        } finally {
            logger.removeHandler(handler);
        }
        assertTrue(!logged.isEmpty(), "the damaged file is reported");
        assertTrue(logged.stream().noneMatch(l -> l.contains("hunter2")), () -> "file content in the log: " + logged);
    }

    @Test
    void anUnreadableSecretsFileStaysInPlaceAndIsNotOverwritten() throws Exception {
        EnvironmentStore store = EnvironmentStore.open(dir);
        store.put(env("dev", new Variable("token", "S3CR3T", true)));
        store.flush();
        Path secrets = dir.resolve(EnvironmentStore.SECRETS_FILE);
        org.junit.jupiter.api.Assumptions.assumeTrue(secrets.toFile().setReadable(false) && !Files.isReadable(secrets),
                "needs a file system and a user for which a file can be made unreadable");
        try {
            EnvironmentStore blocked = EnvironmentStore.open(dir);
            blocked.put(env("other", new Variable("token", "x", true)));
            blocked.flush();
            assertTrue(Files.exists(secrets), "the file must not be moved aside: its content is not damaged");
        } finally {
            secrets.toFile().setReadable(true);
        }
        EnvironmentStore reopened = EnvironmentStore.open(dir);
        assertEquals(List.of("dev"), reopened.names());
        assertEquals("S3CR3T", reopened.get("dev").variables().get(0).value());
    }
}
