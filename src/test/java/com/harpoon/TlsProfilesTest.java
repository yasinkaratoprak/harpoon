package com.harpoon;

import com.harpoon.core.*;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.ssl.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class TlsProfilesTest {
    @TempDir Path dir;
    @Test void mtlsProtocolAndObservedChain() throws Exception {
        try (Fixture f = new Fixture(true)) {
            Path p12 = p12(f.client, "secret");
            TlsProfileStore store = new TlsProfileStore(dir, dir.resolve("global")); store.password("localhost", "secret");
            TlsProfile profile = new TlsProfile("localhost", "TLSv1.2", List.of("http/1.1"), "localhost", p12.toString(), false);
            store.save(List.of(profile));
            assertFalse(Files.readString(dir.resolve(TlsProfileStore.FILE_NAME)).contains("secret"));
            assertEquals(List.of(profile), store.load());
            Upstream upstream = new Upstream(f.group, 3);
            var missing = assertThrows(ExecutionException.class, () -> upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS));
            assertTrue(missing.getCause().getMessage().startsWith("TLS profile default (validation off): client certificate required or rejected"),
                    missing.getCause().getMessage());
            assertNotNull(missing.getCause().getCause(), "the original TLS failure is kept as the cause");
            upstream.tlsContexts().configure(store.load(), store);
            String response = new String(upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS));
            assertTrue(response.contains("TLSv1.2"), response);
            assertTrue(upstream.tlsContexts().certificate("localhost", f.port()).contains("SHA-256:"));
        }
    }
    @Test void validationIsOptInAndRejectsSelfSignedTarget() throws Exception {
        try (Fixture f = new Fixture(false)) {
            Upstream upstream = new Upstream(f.group, 3);
            assertTrue(new String(upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS)).contains("200"));
            upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "TLSv1.3", null, "", "", true)), null);
            var failure = assertThrows(ExecutionException.class, () -> upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS));
            assertTrue(failure.getCause().getMessage().startsWith("TLS profile localhost: target certificate validation rejected"), failure.toString());
        }
    }
    @Test void exactProfileWinsAndWebsocketCannotOfferH2Only() throws Exception {
        TlsContexts contexts = new TlsContexts();
        contexts.configure(List.of(new TlsProfile("*.test", "TLSv1.2", null, "", "", false),
                new TlsProfile("api.test", "TLSv1.3", List.of("h2"), "override.test", "", false)), null);
        assertEquals("api.test", contexts.profileName("API.TEST"));
        assertEquals("*.test", contexts.profileName("sub.api.test"));
        assertTrue(contexts.profileName("test").startsWith("default"));
        assertThrows(IllegalArgumentException.class, () -> contexts.handler(io.netty.buffer.UnpooledByteBufAllocator.DEFAULT, "api.test", 443, true));
        var handler = contexts.handler(io.netty.buffer.UnpooledByteBufAllocator.DEFAULT, "api.test", 443, false);
        assertArrayEquals(new String[]{"TLSv1.3"}, handler.engine().getEnabledProtocols());
        assertEquals("override.test", ((javax.net.ssl.SNIHostName) handler.engine().getSSLParameters().getServerNames().getFirst()).getAsciiName());
        handler.engine().closeOutbound();
    }
    @Test void badPasswordDoesNotReplaceWorkingContextsOrExposeSecrets() throws Exception {
        TlsContexts contexts = new TlsContexts();
        var absent = new TlsProfile("localhost", "Any", null, "", dir.resolve("absent.p12").toString(), false);
        var missing = assertThrows(IllegalArgumentException.class, () -> contexts.configure(List.of(absent), null));
        assertTrue(missing.getMessage().startsWith("TLS profile localhost:"));
        // A real keystore with the wrong password, while contexts that work with the right one are in place.
        try (Fixture f = new Fixture(true)) {
            String wrong = "wr0ng-Pa55-" + UUID.randomUUID();
            TlsProfile profile = new TlsProfile("localhost", "TLSv1.2", List.of("http/1.1"), "", p12(f.client, "secret").toString(), false);
            Upstream upstream = new Upstream(f.group, 3);
            upstream.tlsContexts().configure(List.of(profile), pattern -> "secret");
            assertTrue(new String(upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS)).contains("200"));
            long version = upstream.tlsContexts().revision();
            var failure = assertThrows(IllegalArgumentException.class, () -> upstream.tlsContexts().configure(List.of(profile), pattern -> wrong));
            assertTrue(failure.getMessage().startsWith("TLS profile localhost:"), failure.getMessage());
            java.io.StringWriter trace = new java.io.StringWriter(); failure.printStackTrace(new java.io.PrintWriter(trace));
            assertFalse(trace.toString().contains(wrong), "the wrong password appears nowhere in the exception chain");
            assertEquals(version, upstream.tlsContexts().revision());
            assertTrue(new String(upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS)).contains("200"),
                    "the working client certificate is still used");
        }
    }
    @Test void aFailedSaveLeavesTheStoredPasswordAsItWas() throws Exception {
        TestCert.SelfSigned client = TestCert.selfSigned("client");
        TlsProfileStore store = new TlsProfileStore(dir, dir.resolve("global"));
        TlsProfile profile = new TlsProfile("localhost", "Any", null, "", p12(client, "secret").toString(), false);
        assertNotNull(store.save(List.of(profile), "localhost", "secret"));
        assertEquals("secret", store.password("localhost"));
        byte[] saved = Files.readAllBytes(dir.resolve(TlsProfileStore.FILE_NAME));
        TlsProfile edited = new TlsProfile("localhost", "TLSv1.2", null, "", profile.clientCertificate(), false);
        var failure = assertThrows(IllegalArgumentException.class, () -> store.save(List.of(edited), "localhost", "typo-pass"));
        assertFalse(failure.getMessage().contains("typo-pass"));
        assertEquals("secret", store.password("localhost"), "the working password is not overwritten");
        assertArrayEquals(saved, Files.readAllBytes(dir.resolve(TlsProfileStore.FILE_NAME)), "nor the profiles");
        // A new profile whose first password is wrong leaves no secret behind.
        TlsProfile other = new TlsProfile("other.test", "Any", null, "", profile.clientCertificate(), false);
        assertThrows(IllegalArgumentException.class, () -> store.save(List.of(profile, other), "other.test", "typo-pass"));
        assertEquals("", store.password("other.test"));
        // Blank keeps the stored password.
        assertNotNull(store.save(List.of(edited), "localhost", ""));
        assertEquals("secret", store.password("localhost"));
    }
    @Test void aBrokenProfileFailsClosedAtStartupWithoutStoppingTheProject() throws Exception {
        try (Fixture f = new Fixture(false)) {
            Path project = Files.createDirectories(dir.resolve("project"));
            new TlsProfileStore(project, dir.resolve("global")).save(List.of(
                    new TlsProfile("*.test", "Any", null, "", "", false),
                    new TlsProfile("api.test", "Any", null, "", dir.resolve("moved.p12").toString(), true)));
            try (Engine engine = new Engine(dir.resolve("global"), project, e -> { })) {
                TlsContexts contexts = engine.upstream.tlsContexts();
                assertEquals(2, contexts.profiles().size(), "the broken profile stays listed so it can be edited or removed");
                String reason = contexts.unavailable("api.test");
                assertTrue(reason.startsWith("TLS profile api.test is unavailable: "), reason);
                assertEquals("api.test", contexts.profileName("api.test"), "the wildcard does not take over");
                assertThrows(IllegalArgumentException.class, () -> contexts.handler(io.netty.buffer.UnpooledByteBufAllocator.DEFAULT, "api.test", 443, false));
                var refused = assertThrows(ExecutionException.class, () -> engine.upstream.send("api.test", f.port(), true, request()).get(8, TimeUnit.SECONDS));
                assertEquals(reason, refused.getCause().getMessage());
                var streamed = assertThrows(ExecutionException.class, () -> engine.upstream.stream("api.test", f.port(), true, request(),
                        new BodyStore(dir).capture(), o -> { io.netty.util.ReferenceCountUtil.release(o); return CompletableFuture.completedFuture(null); }).get(8, TimeUnit.SECONDS));
                assertEquals(reason, streamed.getCause().getMessage());
                var raw = engine.rawH1.send(new RawH1Sender.Target("api.test", f.port(), true), request(), RawH1Sender.Options.defaults()).result().get(8, TimeUnit.SECONDS);
                assertEquals(reason, raw.error());
                var h2 = engine.h2Expert.send(new Http2ExpertSender.Request("api.test", f.port(), true, false,
                        Http2ExpertSender.fromHttp1("GET / HTTP/1.1\nHost: api.test\n\n", true), null, true), 5_000).get(8, TimeUnit.SECONDS);
                assertEquals(reason, h2.error());
                assertEquals(0, f.connections.get(), "nothing connected for the broken profile");
                assertNull(contexts.refusal("sub.test", null));
                assertTrue(new String(engine.upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS)).contains("200"),
                        "hosts without the broken profile still work");
            }
        }
    }
    @Test void anUnreadableProfilesFileStartsWithoutProfilesAndIsKept() throws Exception {
        for (String content : List.of("[{\"hostPattern\": \"a.test\",", "[{\"hostPattern\":\"a.test\",\"bogus\":1}]", "[null]")) {
            Path project = Files.createTempDirectory(dir, "project");
            Path file = project.resolve(TlsProfileStore.FILE_NAME);
            Files.writeString(file, content);
            TlsProfileStore store = new TlsProfileStore(project, dir.resolve("global"));
            assertEquals(List.of(), store.loadLeniently(), content);
            assertTrue(store.problem().startsWith(TlsProfileStore.FILE_NAME + " could not be read"), store.problem());
            assertEquals(content, Files.readString(file), "the file is left as it was");
        }
        Path project = Files.createDirectories(dir.resolve("corrupt"));
        Path file = project.resolve(TlsProfileStore.FILE_NAME);
        Files.writeString(file, "{not json");
        try (Engine engine = new Engine(dir.resolve("global"), project, e -> { })) {
            assertEquals(List.of(), engine.upstream.tlsContexts().profiles());
            assertNotNull(engine.tlsProfiles.problem());
            assertEquals("{not json", Files.readString(file));
            engine.tlsProfiles.save(List.of(new TlsProfile("b.test", "Any", null, "", "", false)));
            assertEquals("{not json", Files.readString(project.resolve(TlsProfileStore.INVALID_COPY)), "kept before the first overwrite");
            assertEquals("b.test", engine.tlsProfiles.load().getFirst().hostPattern());
            assertNull(engine.tlsProfiles.problem());
        }
    }
    @Test void onlyGenuineTlsFailuresAreReportedAsTlsProfileErrors() throws Exception {
        try (Fixture f = new Fixture(false)) {
            Upstream upstream = new Upstream(f.group, 3);
            int closed; try (var s = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { closed = s.getLocalPort(); }
            var refused = assertThrows(ExecutionException.class, () -> upstream.send("127.0.0.1", closed, true, request()).get(8, TimeUnit.SECONDS));
            assertFalse(refused.getCause() instanceof TlsContexts.IOExceptionForTls, refused.getCause().toString());
            assertTrue(refused.getCause() instanceof java.net.ConnectException, refused.getCause().toString());
            var malformed = assertThrows(ExecutionException.class, () -> upstream.send("localhost", f.port(), true,
                    "BROKEN\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1)).get(8, TimeUnit.SECONDS));
            assertTrue(malformed.getCause().getMessage().startsWith("Invalid request line"), malformed.getCause().getMessage());
            // A real handshake failure still names the profile and why, with the original kept as the cause.
            upstream.tlsContexts().configure(List.of(new TlsProfile("localhost", "Any", null, "", "", true)), null);
            var tls = assertThrows(ExecutionException.class, () -> upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS));
            assertTrue(tls.getCause().getMessage().startsWith("TLS profile localhost: target certificate validation rejected"), tls.getCause().getMessage());
            assertTrue(TlsContexts.isTlsFailure(tls.getCause().getCause()));
            // Unclassified reasons carry the original TLS message too.
            String unclassified = upstream.tlsContexts().failure("x.test", new javax.net.ssl.SSLHandshakeException("Received fatal alert: handshake_failure")).getMessage();
            assertTrue(unclassified.contains("SSLHandshakeException (Received fatal alert: handshake_failure)"), unclassified);
        }
    }
    @Test void cancellingAnHttpsSendAlsoCancelsItsRetry() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        try (var server = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            AtomicInteger accepted = new AtomicInteger();
            CountDownLatch hello = new CountDownLatch(1);
            List<java.net.Socket> sockets = new CopyOnWriteArrayList<>();
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        java.net.Socket s = server.accept(); accepted.incrementAndGet(); sockets.add(s);
                        Thread.ofVirtual().start(() -> { try { if (s.getInputStream().read() >= 0) hello.countDown(); } catch (java.io.IOException ignored) { } });
                    } catch (java.io.IOException closed) { return; }
                }
            });
            Upstream upstream = new Upstream(group, 30);
            CompletableFuture<byte[]> send = upstream.send("127.0.0.1", server.getLocalPort(), true, request());
            assertTrue(hello.await(8, TimeUnit.SECONDS), "the ClientHello arrived");
            assertTrue(send.cancel(true));
            // The server drops the connection mid-handshake: before the fix the (idempotent) GET was retried on a new one.
            for (java.net.Socket s : sockets) s.close();
            Thread.sleep(700);
            assertEquals(1, accepted.get(), "a cancelled send is not retried");
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }
    @Test void webSocketsWithAnUnusableProfileFailBeforeConnecting() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        try {
            Upstream upstream = new Upstream(group);
            List<String> problems = upstream.tlsContexts().configureLeniently(List.of(new TlsProfile("h2only.test", "Any", List.of("h2"), "", "", false),
                    new TlsProfile("broken.test", "Any", null, "", dir.resolve("gone.p12").toString(), false)), null);
            assertEquals(1, problems.size());
            byte[] handshake = "GET /ws HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            for (String host : List.of("h2only.test", "broken.test")) {
                try (WebSocketClient ws = new WebSocketClient(group, upstream, frame -> { })) {
                    var error = assertThrows(ExecutionException.class, () -> ws.connect(new WsSession("s", host, 443, true, handshake, List.of())).get(5, TimeUnit.SECONDS));
                    assertEquals(upstream.tlsContexts().refusal(host, "http/1.1"), error.getCause().getMessage());
                    assertTrue(error.getCause().getMessage().startsWith("TLS profile " + host), error.getCause().getMessage());
                }
                // The browser tunnel answers the upgrade with the reason instead of a silently closed connection.
                AtomicReferenceCtx holder = new AtomicReferenceCtx();
                EmbeddedChannel browser = new EmbeddedChannel(new HttpResponseEncoder(), holder);
                byte[] upgrade = ("GET /ws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
                assertEquals(0L, WebSocketTunnel.bridge(holder.ctx, upgrade, host, 443, true, frame -> { }, null, null, null, null, upstream));
                StringBuilder sent = new StringBuilder();
                for (io.netty.buffer.ByteBuf out; (out = browser.readOutbound()) != null; out.release()) sent.append(out.toString(StandardCharsets.UTF_8));
                String text = sent.toString();
                assertTrue(text.startsWith("HTTP/1.1 502"), text);
                assertTrue(text.contains(upstream.tlsContexts().refusal(host, "http/1.1")), text);
                browser.finishAndReleaseAll();
            }
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }
    @Test void hostPatternsCarryNoPortAndIgnoreOneRootDot() {
        var port = assertThrows(IllegalArgumentException.class, () -> new TlsProfile("api.x.com:8443", "Any", null, "", "", true));
        assertTrue(port.getMessage().contains("no port"), port.getMessage());
        assertThrows(IllegalArgumentException.class, () -> new TlsProfile("api.x.com..", "Any", null, "", "", true));
        TlsProfile dotted = new TlsProfile("API.X.COM.", "Any", null, "", "", true);
        assertEquals("api.x.com", dotted.hostPattern());
        assertTrue(dotted.matches("api.x.com") && dotted.matches("api.x.com."));
        TlsProfile wildcard = new TlsProfile("*.x.com.", "Any", null, "", "", false);
        assertEquals("*.x.com", wildcard.hostPattern());
        assertTrue(wildcard.matches("a.x.com.") && wildcard.matches("a.x.com"));
        assertFalse(wildcard.matches("x.com."));
    }
    @Test void withoutAProfileOrWithAnyTheProtocolsAreTheJdkDefaults() throws Exception {
        var alloc = io.netty.buffer.UnpooledByteBufAllocator.DEFAULT;
        String[] defaults = SslContextBuilder.forClient().sslProvider(SslProvider.JDK).build().newEngine(alloc).getEnabledProtocols();
        TlsContexts contexts = new TlsContexts();
        contexts.configure(List.of(new TlsProfile("any.test", "Any", null, "", "", false), new TlsProfile("pinned.test", "TLSv1.2", null, "", "", false)), null);
        for (var handler : List.of(contexts.handler(alloc, "none.test", 443, false), contexts.handler(alloc, "none.test", 443, true),
                contexts.handler(alloc, "any.test", 443, false), contexts.handlerOffering(alloc, "none.test", 443, "http/1.1"))) {
            assertArrayEquals(defaults, handler.engine().getEnabledProtocols());
            handler.engine().closeOutbound();
        }
        assertArrayEquals(new String[]{"TLSv1.2"}, contexts.handler(alloc, "pinned.test", 443, false).engine().getEnabledProtocols());
    }
    @Test void certificateTextCannotDrawFakeLines() throws Exception {
        try (Fixture f = new Fixture(false, certificate("evil\nSHA-256: fake\u202Eexe.txt"))) {
            Upstream upstream = new Upstream(f.group, 3);
            upstream.send("localhost", f.port(), true, request()).get(8, TimeUnit.SECONDS);
            String text = upstream.tlsContexts().certificate("localhost", f.port());
            assertEquals(1, text.lines().filter(l -> l.startsWith("SHA-256:")).count(), text);
            assertFalse(text.contains("\u202E"), text);
            assertTrue(text.contains("\\u202E"), text);
        }
    }
    @Test void revisionsAreUniqueAcrossInstances() throws Exception {
        TlsContexts a = new TlsContexts(), b = new TlsContexts();
        assertNotEquals(a.revision(), b.revision());
        long before = b.revision();
        b.configure(List.of(), null);
        assertNotEquals(before, b.revision());
        assertNotEquals(a.revision(), b.revision());
    }
    @Test void secretsAreOwnerOnly() throws Exception {
        Assumptions.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        TlsProfileStore store = new TlsProfileStore(dir.resolve("project"), dir.resolve("global"));
        store.password("localhost", "secret");
        Path root = dir.resolve("global").resolve("tls-secrets");
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(root)));
        try (var children = Files.list(root)) {
            Path project = children.findFirst().orElseThrow();
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(project)));
            try (var files = Files.list(project)) {
                Path secret = files.findFirst().orElseThrow();
                Files.setPosixFilePermissions(secret, PosixFilePermissions.fromString("rw-r--r--"));
                assertEquals("secret", store.password("localhost"));
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(secret)), "re-tightened on read");
            }
        }
    }
    private static byte[] request() { return "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1); }
    private Path p12(TestCert.SelfSigned client, String password) throws Exception {
        Path p12 = Files.createTempFile(dir, "client", ".p12");
        KeyStore keys = KeyStore.getInstance("PKCS12"); keys.load(null, null);
        keys.setKeyEntry("client", client.privateKey(), password.toCharArray(), new java.security.cert.Certificate[]{client.certificate()});
        try (var out = Files.newOutputStream(p12)) { keys.store(out, password.toCharArray()); }
        return p12;
    }
    /** A self-signed "localhost" certificate whose subject CN is exactly {@code commonName} (control characters included). */
    private static TestCert.SelfSigned certificate(String commonName) throws Exception {
        var gen = java.security.KeyPairGenerator.getInstance("RSA"); gen.initialize(2048); var pair = gen.generateKeyPair();
        var name = new org.bouncycastle.asn1.x500.X500NameBuilder(org.bouncycastle.asn1.x500.style.BCStyle.INSTANCE)
                .addRDN(org.bouncycastle.asn1.x500.style.BCStyle.CN, commonName).build();
        long now = System.currentTimeMillis();
        var builder = new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(name, java.math.BigInteger.valueOf(now),
                new Date(now - 86_400_000L), new Date(now + 86_400_000L), name, pair.getPublic());
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false, new org.bouncycastle.asn1.x509.GeneralNames(
                new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.dNSName, "localhost")));
        var cert = new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(
                builder.build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withRSA").build(pair.getPrivate())));
        return new TestCert.SelfSigned(cert, pair.getPrivate());
    }
    /** Remembers its context so a test can hand it to code that writes to the "browser" side. */
    private static final class AtomicReferenceCtx extends ChannelInboundHandlerAdapter {
        ChannelHandlerContext ctx;
        @Override public void handlerAdded(ChannelHandlerContext ctx) { this.ctx = ctx; }
    }
    private static final class Fixture implements AutoCloseable {
        final EventLoopGroup group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());
        final TestCert.SelfSigned server, client = TestCert.selfSigned("client");
        final Channel channel;
        final AtomicInteger connections = new AtomicInteger();
        Fixture(boolean mtls) throws Exception { this(mtls, TestCert.selfSigned("localhost")); }
        Fixture(boolean mtls, TestCert.SelfSigned server) throws Exception {
            this.server = server;
            SslContextBuilder builder = SslContextBuilder.forServer(server.privateKey(), server.certificate());
            if (mtls) builder.trustManager(client.certificate()).clientAuth(ClientAuth.REQUIRE);
            SslContext ssl = builder.build();
            channel = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class).childHandler(new ChannelInitializer<SocketChannel>() {
                @Override protected void initChannel(SocketChannel ch) {
                    connections.incrementAndGet();
                    SslHandler handler = ssl.newHandler(ch.alloc());
                    ch.pipeline().addLast(handler, new HttpServerCodec(), new HttpObjectAggregator(4096), new SimpleChannelInboundHandler<FullHttpRequest>() {
                        @Override protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
                            byte[] body = handler.engine().getSession().getProtocol().getBytes();
                            var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.wrappedBuffer(body));
                            HttpUtil.setContentLength(response, body.length); ctx.writeAndFlush(response);
                        }
                        @Override public void exceptionCaught(ChannelHandlerContext ctx, Throwable ex) { ctx.close(); }
                    });
                }
            }).bind("127.0.0.1", 0).sync().channel();
        }
        int port() { return ((java.net.InetSocketAddress) channel.localAddress()).getPort(); }
        public void close() { channel.close().syncUninterruptibly(); group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly(); }
    }
}
