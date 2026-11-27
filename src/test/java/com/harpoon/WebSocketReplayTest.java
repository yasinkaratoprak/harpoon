package com.harpoon;

import com.harpoon.core.*;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.websocketx.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;

class WebSocketReplayTest {
    @TempDir Path dir;
    @Test void textBinaryControlCloseReconnectAndHeaders() throws Exception {
        try (Echo echo = new Echo()) {
            var upstream = new Upstream(echo.group);
            BlockingQueue<WsFrame> frames = new LinkedBlockingQueue<>();
            try (WebSocketClient client = new WebSocketClient(echo.group,upstream,frames::add)) {
                WsSession session = session(echo.port());
                client.connect(session).get(5,TimeUnit.SECONDS);
                assertTrue(client.connected());
                assertEquals("https://example.test",echo.origin.get());assertEquals("session=test",echo.cookie.get());
                byte[] binary = new byte[]{0,(byte)255,13,10,(byte)128,1};
                client.sequence(List.of(new WsSession.Message("TEXT","hello".getBytes(),50),new WsSession.Message("BINARY",binary,50),new WsSession.Message("PING",new byte[]{1,2},50))).get(5,TimeUnit.SECONDS);
                assertArrayEquals("hello".getBytes(),take(frames,"S2C","TEXT").payload());
                assertArrayEquals(binary,take(frames,"S2C","BINARY").payload());
                assertArrayEquals(new byte[]{1,2},take(frames,"S2C","PONG").payload());
                client.sequence(List.of(new WsSession.Message("CLOSE",new byte[]{3,(byte)233,'b','y','e'},50))).get(5,TimeUnit.SECONDS);
                WsFrame close=take(frames,"S2C","CLOSE");assertArrayEquals(new byte[]{3,(byte)233,'b','y','e'},close.payload());
                client.disconnect();Thread.sleep(260);client.connect(session).get(5,TimeUnit.SECONDS);
                client.sequence(List.of(new WsSession.Message("TEXT","again".getBytes(),50))).get(5,TimeUnit.SECONDS);
                assertArrayEquals("again".getBytes(),take(frames,"S2C","TEXT").payload());
                assertEquals(2,echo.connections.get());
            }
        }
    }
    @Test void savedSequenceReloadsAndCredentialsNeedExplicitOptIn() throws Exception {
        WsSession template = new WsSession("saved","localhost",80,false,
                "GET /echo HTTP/1.1\r\nHost: localhost\r\nCookie: session=private\r\nAuthorization: Bearer private-token\r\nX-Api-Key: secret-key\r\nOrigin: https://example.test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                List.of(new WsSession.Message("BINARY",new byte[]{0,(byte)255},100),new WsSession.Message("TEXT","password=private".getBytes(),200)));
        WsSessionStore store = new WsSessionStore(dir);store.save(template,false);
        String json=Files.readString(dir.resolve(WsSessionStore.FILE_NAME));assertFalse(json.contains("private"),json);assertFalse(json.contains("secret-key"),json);
        var loaded=store.load().getFirst();assertArrayEquals(new byte[]{0,(byte)255},loaded.messages().getFirst().payload());assertEquals(100,loaded.messages().getFirst().delayMillis());
        store.save(template,true);assertArrayEquals(template.handshake(),new WsSessionStore(dir).load().getFirst().handshake());
        assertArrayEquals(template.messages().get(1).payload(),store.load().getFirst().messages().get(1).payload());
        store.remove("saved");assertTrue(store.load().isEmpty());
    }
    @Test void scopeChangesBlockFramesAndSequencesAreCancellable() throws Exception {
        AuditLog audit=AuditLog.open(dir.resolve("audit.db"));
        try(Echo echo=new Echo()) {
            Scope scope = Scope.loadOrCreate(dir.resolve("scope.txt"));ScopeGuard guard=ScopeGuard.inMemory(scope,audit);guard.setMode(ScopeGuard.Mode.BLOCK);
            Upstream upstream=new Upstream(echo.group);upstream.setScopeGuard(guard);
            try(WebSocketClient client=new WebSocketClient(echo.group,upstream,f->{})) {
                assertThrows(ExecutionException.class,()->client.connect(session(echo.port())).get(2,TimeUnit.SECONDS));assertEquals(0,echo.connections.get());
                scope.add("localhost");client.connect(session(echo.port())).get(5,TimeUnit.SECONDS);
                var sequence=client.sequence(List.of(new WsSession.Message("TEXT","later".getBytes(),60000)));client.cancelSequence();assertTrue(sequence.isCancelled());
                scope.remove("localhost");assertThrows(ExecutionException.class,()->client.send(new WsSession.Message("TEXT",new byte[]{1},0)).get());
            }
        } finally { audit.close(); }
    }
    @Test void invalidControlPayloadsAndUtf8AreRejected() {
        assertThrows(IllegalArgumentException.class,()->new WsSession.Message("PING",new byte[126],0));
        assertThrows(IllegalArgumentException.class,()->new WsSession.Message("CLOSE",new byte[]{1},0));
        assertThrows(IllegalArgumentException.class,()->new WsSession.Message("CLOSE",new byte[]{3,(byte)237},0));
        assertThrows(IllegalArgumentException.class,()->new WsSession.Message("TEXT",new byte[]{(byte)255},0));
        byte[] bytes={0,1};var message=new WsSession.Message("BINARY",bytes,0);bytes[0]=9;assertEquals(0,message.payload()[0]);
    }
    private static WsSession session(int port) {return new WsSession("echo","localhost",port,false,"GET /echo HTTP/1.1\r\nHost: localhost\r\nOrigin: https://example.test\r\nCookie: session=test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),List.of());}
    private static WsFrame take(BlockingQueue<WsFrame> frames,String direction,String opcode) throws Exception {
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(5);while(System.nanoTime()<end){var value=frames.poll(1,TimeUnit.SECONDS);if(value!=null&&value.direction().equals(direction)&&value.opcode().equals(opcode))return value;}throw new AssertionError("Missing "+direction+" "+opcode);
    }
    private static class Echo implements AutoCloseable {
        final EventLoopGroup group=new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());final Channel server;
        final AtomicInteger connections=new AtomicInteger();final AtomicReference<String> origin=new AtomicReference<>(),cookie=new AtomicReference<>();
        Echo() throws Exception {
            server=new ServerBootstrap().group(group).channel(NioServerSocketChannel.class).childHandler(new ChannelInitializer<SocketChannel>() {
                protected void initChannel(SocketChannel channel) {
                    connections.incrementAndGet();channel.pipeline().addLast(new HttpServerCodec(),new HttpObjectAggregator(65536),new SimpleChannelInboundHandler<Object>() {
                        @Override protected void channelRead0(ChannelHandlerContext ctx,Object object) {
                            if(object instanceof FullHttpRequest request) {
                                origin.set(request.headers().get("Origin"));cookie.set(request.headers().get("Cookie"));
                                var handshaker=new WebSocketServerHandshakerFactory("ws://localhost/echo",null,false).newHandshaker(request);handshaker.handshake(ctx.channel(),request);
                            } else if(object instanceof PingWebSocketFrame frame)ctx.writeAndFlush(new PongWebSocketFrame(frame.content().retainedDuplicate()));
                            else if(object instanceof CloseWebSocketFrame frame)ctx.writeAndFlush(frame.retainedDuplicate()).addListener(ChannelFutureListener.CLOSE);
                            else if(object instanceof WebSocketFrame frame)ctx.writeAndFlush(frame.retainedDuplicate());
                        }
                    });
                }
            }).bind("127.0.0.1",0).sync().channel();
        }
        int port(){return ((InetSocketAddress)server.localAddress()).getPort();}
        public void close(){server.close().syncUninterruptibly();group.shutdownGracefully(0,1,TimeUnit.SECONDS).syncUninterruptibly();}
    }
}
