package com.harpoon;

import com.harpoon.core.HistoryStore;
import com.harpoon.core.RewriteRule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for fixes that came out of docs/security-review-2026-11-03.md. */
class SecurityReviewFixesTest {

    /** SR-05: exponential backtracking that never overflows the stack used to run until it finished. */
    @Test
    void aRunawayRewriteRuleRegexGivesUpAndLeavesTheMessageAlone() {
        RewriteRule rule = new RewriteRule(true, RewriteRule.Target.RESPONSE, "(a+)+$", "x");
        String hostile = "a".repeat(40) + "!";      // 2^40 backtracking steps without a budget
        String out = assertTimeoutPreemptively(java.time.Duration.ofSeconds(20), () -> rule.apply(hostile));
        assertEquals(hostile, out, "the message passes unchanged when the budget is spent");
        // An ordinary rule on a large body is nowhere near the budget.
        RewriteRule plain = new RewriteRule(true, RewriteRule.Target.RESPONSE, "foo(\\d+)", "bar$1");
        String big = "foo1 lorem ipsum ".repeat(200_000);
        assertTrue(plain.apply(big).startsWith("bar1 lorem ipsum bar1"));
    }

    /** SR-07: the project folder holds captured credentials in plain text. */
    @Test
    void aProjectFolderIsOwnerOnly(@TempDir Path dir) throws Exception {
        if (!dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return;
        }
        Path fresh = dir.resolve("new-project");
        new HistoryStore(fresh.resolve("history.db")).close();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(fresh)));

        Path existing = Files.createDirectory(dir.resolve("old-project"), PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwxr-xr-x")));
        new HistoryStore(existing.resolve("history.db")).close();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(existing)),
                "an existing project is tightened when it is opened");
    }

    /** SR-11: a leaked CA key must not be able to mint further CAs; leaf certificates for hosts still work. */
    @Test
    void aNewLocalCaCanOnlySignLeafCertificates(@TempDir Path dir) throws Exception {
        com.harpoon.core.CertAuthority ca = com.harpoon.core.CertAuthority.loadOrCreate(dir.resolve("ca"));
        Path pem = dir.resolve("ca.pem");
        ca.exportPem(pem);
        java.security.cert.X509Certificate cert;
        try (var in = Files.newInputStream(pem)) {
            cert = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(in);
        }
        assertEquals(0, cert.getBasicConstraints(), "CA with path length 0");
        assertTrue(ca.serverContext("example.test") != null, "leaf certificates are still issued");
    }
}
