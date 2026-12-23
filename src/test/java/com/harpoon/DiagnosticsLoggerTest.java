package com.harpoon;

import com.harpoon.core.DiagnosticsLogger;
import com.harpoon.core.DiagnosticsRedactor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosticsLoggerTest {

    private static final Logger LOGGER = LoggerFactory.getLogger(DiagnosticsLoggerTest.class);

    @TempDir
    Path tmp;

    @AfterEach
    void tearDown() {
        DiagnosticsLogger.close();
    }

    @Test
    void theLogClosesWhenItsLastHolderReleasesIt() throws IOException {
        Path a = tmp.resolve("a"), b = tmp.resolve("b");
        long first = DiagnosticsLogger.init(a);
        long second = DiagnosticsLogger.init(a);
        assertEquals(first, second, "a second engine on the same folder shares the open log");
        DiagnosticsLogger.release(first);
        assertTrue(Files.exists(a.resolve("harpoon.log.0.lck")), "one holder is left, so the log stays open");
        DiagnosticsLogger.release(second);
        assertFalse(Files.exists(a.resolve("harpoon.log.0.lck")), "the last release closes the file handler");

        long old = DiagnosticsLogger.init(a);
        long moved = DiagnosticsLogger.init(b);
        DiagnosticsLogger.release(old); // a stale token from the earlier folder changes nothing
        assertTrue(Files.exists(b.resolve("harpoon.log.0.lck")), "the log in the new folder is still open");
        DiagnosticsLogger.release(moved);
        assertFalse(Files.exists(b.resolve("harpoon.log.0.lck")));
        assertFalse(Files.exists(a.resolve("harpoon.log.0.lck")));
    }

    // ---- 1. Redaction tests ----

    @Test
    void redactAuthorizationHeader() {
        String msg1 = "Sending request:\nAuthorization: Bearer secret_token_xyz_12345\nHost: api.test";
        String redacted1 = DiagnosticsRedactor.redact(msg1);
        assertFalse(redacted1.contains("secret_token_xyz_12345"));
        assertTrue(redacted1.contains("Authorization: [REDACTED]"));

        String msg2 = "Authorization: Basic dXNlcjpwYXNzd29yZA==";
        String redacted2 = DiagnosticsRedactor.redact(msg2);
        assertFalse(redacted2.contains("dXNlcjpwYXNzd29yZA=="));
        assertTrue(redacted2.contains("Authorization: [REDACTED]"));
    }

    @Test
    void redactCookieAndSetCookieHeaders() {
        String msg = "Cookie: session_id=987654321; secure_pref=1\r\nSet-Cookie: token=abcdefg; HttpOnly; Secure";
        String redacted = DiagnosticsRedactor.redact(msg);
        assertFalse(redacted.contains("987654321"));
        assertFalse(redacted.contains("abcdefg"));
        assertTrue(redacted.contains("Cookie: [REDACTED]"));
        assertTrue(redacted.contains("Set-Cookie: [REDACTED]"));
    }

    @Test
    void redactTokensAndCommonSecretPatterns() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        String msgJwt = "User authenticated with JWT: " + jwt;
        String redactedJwt = DiagnosticsRedactor.redact(msgJwt);
        assertFalse(redactedJwt.contains(jwt));
        assertTrue(redactedJwt.contains("[REDACTED_JWT]"));

        String msgKey = "Failed query with api_key=AIzaSyD1234567890abcdef1234567890abcdef and password='supersecretpassword'";
        String redactedKey = DiagnosticsRedactor.redact(msgKey);
        assertFalse(redactedKey.contains("AIzaSyD1234567890abcdef1234567890abcdef"));
        assertFalse(redactedKey.contains("supersecretpassword"));
        assertTrue(redactedKey.contains("api_key=[REDACTED]"));
        assertTrue(redactedKey.contains("password=[REDACTED]"));

        String pemKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0m...\n-----END RSA PRIVATE KEY-----";
        String msgPem = "Private key loaded: " + pemKey;
        String redactedPem = DiagnosticsRedactor.redact(msgPem);
        assertFalse(redactedPem.contains("MIIEowIBAAKCAQEA0m"));
        assertTrue(redactedPem.contains("[REDACTED_PRIVATE_KEY]"));
    }

    @Test
    void redactInlineAuthorizationAndMultiPairCookieInWrappedTraces() {
        String basicInline = "Failed request: Authorization: Basic dXNlcjpwYXNzd29yZA== on host api.test";
        String redactedBasic = DiagnosticsRedactor.redact(basicInline);
        assertFalse(redactedBasic.contains("dXNlcjpwYXNzd29yZA=="));
        assertTrue(redactedBasic.contains("Authorization: [REDACTED] on host api.test"), redactedBasic);

        String cookieInline = "Error with Cookie: theme=dark; session_id=987654321";
        String redactedCookie = DiagnosticsRedactor.redact(cookieInline);
        assertFalse(redactedCookie.contains("theme=dark"));
        assertFalse(redactedCookie.contains("987654321"));
        assertTrue(redactedCookie.contains("Cookie: [REDACTED]"), redactedCookie);

        String setCookieInline = "Response Set-Cookie: sid=secret123; HttpOnly; Secure";
        String redactedSetCookie = DiagnosticsRedactor.redact(setCookieInline);
        assertFalse(redactedSetCookie.contains("secret123"));
        assertTrue(redactedSetCookie.contains("Set-Cookie: [REDACTED]"), redactedSetCookie);

        String stackWrapped = "java.lang.RuntimeException: outer\n"
                + "\tDetail: Authorization: Basic YWRtaW46c2VjcmV0\n"
                + "\tCaused by: java.lang.IllegalStateException: Cookie: a=1; sid=xyz999\n"
                + "\tat com.harpoon.Test.run(Test.java:1)";
        String redactedStack = DiagnosticsRedactor.redact(stackWrapped);
        assertFalse(redactedStack.contains("YWRtaW46c2VjcmV0"));
        assertFalse(redactedStack.contains("xyz999"));
        assertTrue(redactedStack.contains("\tat com.harpoon.Test.run(Test.java:1)"));
    }

    @Test
    void redactJsonCredentials() {
        for (String msg : java.util.List.of("body {\"password\":\"LEAK1\"}", "{\"access_token\" : \"LEAK1\",\"x\":1}",
                "{\"refresh_token\":\"LEAK1\"}", "{\"token\":\"LEAK1\"}", "{\"db_password\":\"a\\\"LEAK1 LEAK2\"}",
                "\"{\\\"client_secret\\\":\\\"LEAK1\\\"}\"", "password='LEAK1 LEAK2'")) {
            String redacted = DiagnosticsRedactor.redact(msg);
            assertFalse(redacted.contains("LEAK"), redacted);
            assertTrue(redacted.contains("[REDACTED]"), redacted);
        }
        // the WebSocket session store uses it on JSON payloads, which must stay valid
        assertEquals("{\"token\":\"[REDACTED]\",\"password\":\"[REDACTED]\",\"secret\":null,\"user\":\"bob\"}",
                DiagnosticsRedactor.redact("{\"token\":\"a b\",\"password\":1234,\"secret\":null,\"user\":\"bob\"}"));
        String parser = "Unexpected token: } at line 3";
        assertEquals(parser, DiagnosticsRedactor.redact(parser));
    }

    @Test
    void redactLeavesHarmlessMessagesIntact() {
        String msg = "Proxy listening on 127.0.0.1:8080 (normal operation)";
        assertEquals(msg, DiagnosticsRedactor.redact(msg));
        assertNull(DiagnosticsRedactor.redact(null));
        assertEquals("", DiagnosticsRedactor.redact(""));
    }

    // ---- 2. Rotation settings and permissions tests ----

    @Test
    void rotationConstantsMeetSpecification() {
        assertEquals(2 * 1024 * 1024, DiagnosticsLogger.MAX_FILE_SIZE, "File size must be 2 MiB");
        assertEquals(5, DiagnosticsLogger.FILE_COUNT, "File count must be 5 files");
        assertEquals(2000, DiagnosticsLogger.MAX_TAIL_LINES, "Max tail lines must be 2000");
    }

    @Test
    void initCreatesPrivateDirectoryAndLogFile() throws IOException {
        Path logDir = tmp.resolve("test-logs");
        DiagnosticsLogger.init(logDir);

        LOGGER.info("Test log record: password=mysecretpassword");
        DiagnosticsLogger.close();

        assertTrue(Files.isDirectory(logDir));
        Path activeFile = DiagnosticsLogger.getActiveLogFile();
        assertTrue(Files.exists(activeFile), "Log file should exist: " + activeFile);

        String content = Files.readString(activeFile);
        assertTrue(content.contains("Test log record: password=[REDACTED]"));
        assertFalse(content.contains("mysecretpassword"));

        // POSIX izin kontrolü (Linux dev box)
        PosixFileAttributeView dirView = Files.getFileAttributeView(logDir, PosixFileAttributeView.class);
        if (dirView != null) {
            Set<PosixFilePermission> dirPerms = dirView.readAttributes().permissions();
            assertFalse(dirPerms.contains(PosixFilePermission.GROUP_READ));
            assertFalse(dirPerms.contains(PosixFilePermission.OTHERS_READ));

            PosixFileAttributeView fileView = Files.getFileAttributeView(activeFile, PosixFileAttributeView.class);
            if (fileView != null) {
                Set<PosixFilePermission> filePerms = fileView.readAttributes().permissions();
                assertFalse(filePerms.contains(PosixFilePermission.GROUP_READ));
                assertFalse(filePerms.contains(PosixFilePermission.OTHERS_READ));
            }
        }
    }

    @Test
    void rotationTightensNewLogFilePermissions() throws IOException {
        Path logDir = tmp.resolve("rot-logs");
        DiagnosticsLogger.init(logDir);

        String pad = "X".repeat(4000);
        for (int i = 0; i < 600; i++) {
            LOGGER.info("Rotation entry {} {}", i, pad);
        }
        DiagnosticsLogger.close();

        Path zero = logDir.resolve("harpoon.log.0");
        Path one = logDir.resolve("harpoon.log.1");
        assertTrue(Files.exists(zero), "New active file should exist after rotation");
        assertTrue(Files.exists(one), "Rotated file should exist");

        PosixFileAttributeView view0 = Files.getFileAttributeView(zero, PosixFileAttributeView.class);
        if (view0 != null) {
            Set<PosixFilePermission> perms0 = view0.readAttributes().permissions();
            assertFalse(perms0.contains(PosixFilePermission.GROUP_READ), "harpoon.log.0 must be owner-only");
            assertFalse(perms0.contains(PosixFilePermission.OTHERS_READ), "harpoon.log.0 must be owner-only");
            Set<PosixFilePermission> perms1 = Files.getFileAttributeView(one, PosixFileAttributeView.class)
                    .readAttributes().permissions();
            assertFalse(perms1.contains(PosixFilePermission.GROUP_READ), "harpoon.log.1 must be owner-only");
            assertFalse(perms1.contains(PosixFilePermission.OTHERS_READ), "harpoon.log.1 must be owner-only");
        }
    }

    // ---- 3. Tail reader logic tests ----

    @Test
    void readTailCapsAtMaxLines() throws IOException {
        Path testFile = tmp.resolve("lines.log");
        List<String> expectedLines = new ArrayList<>();
        for (int i = 1; i <= 2500; i++) {
            expectedLines.add("Log line " + i);
        }
        Files.write(testFile, expectedLines);

        List<String> tail = DiagnosticsLogger.readTail(testFile, 2000);
        assertEquals(2000, tail.size());
        assertEquals("Log line 501", tail.get(0));
        assertEquals("Log line 2500", tail.get(tail.size() - 1));
    }

    @Test
    void readTailReturnsAllLinesWhenUnderLimit() throws IOException {
        Path testFile = tmp.resolve("small.log");
        List<String> lines = List.of("line 1", "line 2", "line 3");
        Files.write(testFile, lines);

        List<String> tail = DiagnosticsLogger.readTail(testFile, 2000);
        assertEquals(lines, tail);
    }

    @Test
    void readTailHandlesNonExistentOrEmptyFile() throws IOException {
        Path nonExistent = tmp.resolve("none.log");
        assertEquals(List.of(), DiagnosticsLogger.readTail(nonExistent, 2000));

        Path empty = tmp.resolve("empty.log");
        Files.createFile(empty);
        assertEquals(List.of(), DiagnosticsLogger.readTail(empty, 2000));
    }

    @Test
    void readTailReadsLastLinesFromFileLargerThanTailCap() throws IOException {
        Path hugeFile = tmp.resolve("huge.log");
        String padding = "A".repeat(128);
        int totalLines = 40_000; // > 5 MiB (> MAX_TAIL_BYTES)
        try (var writer = Files.newBufferedWriter(hugeFile)) {
            for (int i = 1; i <= totalLines; i++) {
                writer.write("Line " + i + " " + padding + "\n");
            }
        }
        assertTrue(Files.size(hugeFile) > DiagnosticsLogger.MAX_TAIL_BYTES);

        List<String> tail = DiagnosticsLogger.readTail(hugeFile, 2000);
        assertEquals(2000, tail.size());
        assertTrue(tail.get(0).startsWith("Line 38001 "));
        assertTrue(tail.get(tail.size() - 1).startsWith("Line 40000 "));
    }

    @Test
    void redactsLongHeavilyEscapedJsonValues() {
        String line = "{\"password\":\"" + "a\\\" b".repeat(5000) + " LEAK\"}";
        assertFalse(com.harpoon.core.DiagnosticsRedactor.redact(line).contains("LEAK"));
    }
}
