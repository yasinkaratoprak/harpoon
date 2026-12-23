package com.harpoon;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.file.Path;

import static com.harpoon.ProxyFixture.latin1;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Clients that do not wait for the answer to CONNECT: the tunnel's first bytes come in the same packet as the request. */
class TunnelFirstBytesTest {
    private static final byte[] NO_AUTH = {5, 1, 0};
    private static final byte[] PASSWORD = {5, 1, 2, 1, 1, 'u', 1, 'p'};

    @TempDir
    Path dir;
    private ProxyFixture f;

    @BeforeEach
    void setUp() throws Exception {
        f = new ProxyFixture(dir, ProxyFixture.answer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    }

    @AfterEach
    void tearDown() throws Exception {
        f.close();
    }

    enum Client {
        HTTP_CONNECT,
        /** The SOCKS5 method selection is awaited, only the connect request and the tunnel go together. */
        SOCKS,
        /** Everything at once. */
        SOCKS_AT_ONCE,
        SOCKS_PASSWORD_AT_ONCE
    }

    /** Opens the tunnel with {@code first} in the same write, reads the proxy's replies and leaves the tunnel's own bytes. */
    private Socket open(Client client, byte[] first) throws Exception {
        int port = f.originPort();
        if (client == Client.HTTP_CONNECT) {
            Socket s = f.client();
            s.getOutputStream().write(join(latin1("CONNECT 127.0.0.1:" + port + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"), first));
            String head = StreamingBodiesTest.readHead(s.getInputStream());
            assertTrue(head.startsWith("HTTP/1.1 200"), head);
            return s;
        }
        boolean password = client == Client.SOCKS_PASSWORD_AT_ONCE;
        Socket s = new Socket("127.0.0.1", password ? f.engine.startSocks(0, "u", "p") : f.engine.startSocks(0, null, null));
        s.setSoTimeout(10_000);
        InputStream in = s.getInputStream();
        byte[] greeting = password ? PASSWORD : NO_AUTH;
        byte[] connect = join(new byte[] {5, 1, 0, 1, 127, 0, 0, 1, (byte) (port >> 8), (byte) port}, first);
        if (client == Client.SOCKS) {
            s.getOutputStream().write(greeting);
            assertArrayEquals(new byte[] {5, 0}, in.readNBytes(2));
            s.getOutputStream().write(connect);
        } else {
            s.getOutputStream().write(join(greeting, connect));
            assertArrayEquals(password ? new byte[] {5, 2, 1, 0} : new byte[] {5, 0}, in.readNBytes(password ? 4 : 2));
        }
        assertArrayEquals(new byte[] {5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, in.readNBytes(10));
        return s;
    }

    private static byte[] join(byte[] a, byte[] b) {
        ByteArrayOutputStream both = new ByteArrayOutputStream();
        both.writeBytes(a);
        both.writeBytes(b);
        return both.toByteArray();
    }

    @ParameterizedTest
    @EnumSource(Client.class)
    void aRequestSentWithTheConnectIsAnswered(Client client) throws Exception {
        try (Socket s = open(client, latin1("GET /first HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))) {
            assertEquals("ok", StreamingKeepAliveTest.read(s.getInputStream()).text());
            assertEquals("/first", f.awaitEntry().path());
            s.getOutputStream().write(latin1("GET /second HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(s.getInputStream()).text(), "the tunnel is still read");
        }
    }

    @ParameterizedTest
    @EnumSource(Client.class)
    void aClientHelloSentWithTheConnectIsAnswered(Client client) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, null, null);
        SSLEngine tls = context.createSSLEngine("localhost", 443);
        tls.setUseClientMode(true);
        ByteBuffer hello = ByteBuffer.allocate(tls.getSession().getPacketBufferSize());
        tls.wrap(ByteBuffer.allocate(0), hello);
        byte[] first = new byte[hello.flip().remaining()];
        hello.get(first);
        try (Socket s = open(client, first)) {
            byte[] record = s.getInputStream().readNBytes(6);
            assertEquals(0x16, record[0], "a TLS handshake record");
            assertEquals(2, record[5], "the ServerHello");
        }
    }

    /** The rest of a ClientHello comes later: both parts belong together. */
    @Test
    void aRequestSplitAfterTheConnectIsAnswered() throws Exception {
        try (Socket s = open(Client.HTTP_CONNECT, latin1("GET /spl"))) {
            s.getOutputStream().write(latin1("it HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assertEquals("ok", StreamingKeepAliveTest.read(s.getInputStream()).text());
            assertEquals("/split", f.awaitEntry().path());
        }
    }
}
