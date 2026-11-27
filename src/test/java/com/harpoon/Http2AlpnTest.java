package com.harpoon;

import com.harpoon.core.CertAuthority;
import io.netty.handler.ssl.ApplicationProtocolNames;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertTrue;

class Http2AlpnTest {
    @Test
    void generatedMitmCertificateContextAdvertisesHttp2AndHttp11(@TempDir Path dir) throws Exception {
        CertAuthority authority = CertAuthority.loadOrCreate(dir);
        var protocols = authority.serverContext("example.test").applicationProtocolNegotiator().protocols();
        assertTrue(protocols.contains(ApplicationProtocolNames.HTTP_2));
        assertTrue(protocols.contains(ApplicationProtocolNames.HTTP_1_1));
    }
}
