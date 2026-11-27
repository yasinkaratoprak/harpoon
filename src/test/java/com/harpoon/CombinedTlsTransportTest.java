package com.harpoon;

import com.harpoon.core.*;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.codec.http.websocketx.*;
import io.netty.handler.ssl.*;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks that all three features share the same per-host client identity and validation policy. */
class CombinedTlsTransportTest {
    @TempDir Path dir;
    @Test void clientIdentityAndValidationApplyToStreamingAndReplay() throws Exception {
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(2, NioIoHandler.newFactory());
        TestCert.SelfSigned serverCert = TestCert.selfSigned("localhost"), clientCert = TestCert.selfSigned("client");
        Channel server = null;
        try {
            var ssl = SslContextBuilder.forServer(serverCert.privateKey(), serverCert.certificate())
                    .trustManager(clientCert.certificate()).clientAuth(ClientAuth.REQUIRE).build();
            server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class).childHandler(new ChannelInitializer<SocketChannel>() {
                @Override protected void initChannel(SocketChannel ch) {
                    ch.pipeline().addLast(ssl.newHandler(ch.alloc()),new HttpServerCodec(),new HttpObjectAggregator(65536),new SimpleChannelInboundHandler<Object>() {
                        @Override protected void channelRead0(ChannelHandlerContext ctx,Object object) {
                            if(object instanceof FullHttpRequest request) {
                                if("websocket".equalsIgnoreCase(request.headers().get("Upgrade"))) {
                                    new WebSocketServerHandshakerFactory("wss://localhost/echo",null,false).newHandshaker(request).handshake(ctx.channel(),request);
                                } else {
                                    var response=new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,HttpResponseStatus.OK,Unpooled.wrappedBuffer("mutual".getBytes()));
                                    HttpUtil.setContentLength(response,6);ctx.writeAndFlush(response);
                                }
                            } else if(object instanceof WebSocketFrame frame)ctx.writeAndFlush(frame.retainedDuplicate());
                        }
                        @Override public void exceptionCaught(ChannelHandlerContext ctx,Throwable ex){ctx.close();}
                    });
                }
            }).bind("127.0.0.1",0).sync().channel();
            int port=((InetSocketAddress)server.localAddress()).getPort();
            Path file=dir.resolve("identity.p12");KeyStore keys=KeyStore.getInstance("PKCS12");keys.load(null,null);
            keys.setKeyEntry("client",clientCert.privateKey(),"secret".toCharArray(),new java.security.cert.Certificate[]{clientCert.certificate()});
            try(var out=Files.newOutputStream(file)){keys.store(out,"secret".toCharArray());}
            TlsProfileStore profiles=new TlsProfileStore(dir,dir.resolve("global"));profiles.password("localhost","secret");
            Upstream upstream=new Upstream(group);upstream.tlsContexts().configure(List.of(new TlsProfile("localhost","TLSv1.2",List.of("http/1.1"),"",file.toString(),false)),profiles);
            byte[] request="GET /plain HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes();
            BodyStore bodies=new BodyStore(dir);ByteArrayOutputStream body=new ByteArrayOutputStream();
            upstream.stream("localhost",port,true,request,bodies.capture(),object->{
                try{if(object instanceof HttpContent content){byte[] bytes=new byte[content.content().readableBytes()];content.content().getBytes(content.content().readerIndex(),bytes);body.writeBytes(bytes);}}
                finally{ReferenceCountUtil.release(object);}return CompletableFuture.completedFuture(null);
            }).get(5,TimeUnit.SECONDS);
            assertEquals("mutual",body.toString());
            BlockingQueue<WsFrame> frames=new LinkedBlockingQueue<>();
            WsSession session=new WsSession("secure","localhost",port,true,"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(),List.of());
            try(WebSocketClient ws=new WebSocketClient(group,upstream,f->{if(f.direction().equals("S2C"))frames.add(f);})) {
                ws.connect(session).get(5,TimeUnit.SECONDS);ws.send(new WsSession.Message("BINARY",new byte[]{0,(byte)255},0)).get(5,TimeUnit.SECONDS);
                var received=frames.poll(5,TimeUnit.SECONDS);assertNotNull(received);assertArrayEquals(new byte[]{0,(byte)255},received.payload());
            }
            upstream.tlsContexts().configure(List.of(new TlsProfile("localhost","TLSv1.2",List.of("http/1.1"),"",file.toString(),true)),profiles);
            var streamError=assertThrows(ExecutionException.class,()->upstream.stream("localhost",port,true,request,bodies.capture(),object->{ReferenceCountUtil.release(object);return CompletableFuture.completedFuture(null);}).get(5,TimeUnit.SECONDS));
            assertTrue(streamError.getCause().getMessage().contains("TLS profile localhost"));
            try(WebSocketClient ws=new WebSocketClient(group,upstream,f->{})){var error=assertThrows(ExecutionException.class,()->ws.connect(session).get(5,TimeUnit.SECONDS));assertTrue(error.getCause().getMessage().contains("TLS profile localhost"));}
        } finally {
            if(server!=null)server.close().syncUninterruptibly();group.shutdownGracefully(0,1,TimeUnit.SECONDS).syncUninterruptibly();
        }
    }
}
