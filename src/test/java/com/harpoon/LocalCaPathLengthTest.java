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

/** A new local CA can sign leaf certificates only (pathLen 0). */
class LocalCaPathLengthTest {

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
