package com.harpoon.core;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.codec.socksx.v5.DefaultSocks5CommandResponse;
import io.netty.handler.codec.socksx.v5.DefaultSocks5InitialResponse;
import io.netty.handler.codec.socksx.v5.DefaultSocks5PasswordAuthResponse;
import io.netty.handler.codec.socksx.v5.Socks5AddressType;
import io.netty.handler.codec.socksx.v5.Socks5AuthMethod;
import io.netty.handler.codec.socksx.v5.Socks5CommandRequest;
import io.netty.handler.codec.socksx.v5.Socks5CommandRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5CommandStatus;
import io.netty.handler.codec.socksx.v5.Socks5CommandType;
import io.netty.handler.codec.socksx.v5.Socks5InitialRequest;
import io.netty.handler.codec.socksx.v5.Socks5InitialRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5Message;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthRequest;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthStatus;
import io.netty.handler.codec.socksx.v5.Socks5ServerEncoder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.function.Consumer;

/**
 * Server side of SOCKS5 (RFC 1928, RFC 1929 username/password) with Netty's codecs (netty-codec-socks, already on
 * the classpath through netty-handler-proxy). Only CONNECT is accepted. Like HTTP CONNECT, Harpoon answers success
 * itself and intercepts the tunnel: the first byte tells TLS (0x16, a handshake record) from plain HTTP, and either
 * way every request is handled by the proxy's normal request path (scope guard, rules, intercept, History).
 */
final class Socks5Listener {
    private Socks5Listener() { }

    /** What to do with an accepted CONNECT: install the interception for {@code host:port}. */
    interface Tunnel {
        void accept(ChannelPipeline pipeline, String host, int port);
    }

    static void install(ChannelPipeline p, String username, String password, Tunnel tunnel) {
        p.addLast("socks-encoder", Socks5ServerEncoder.DEFAULT);
        p.addLast("socks-decoder", new Socks5InitialRequestDecoder());
        p.addLast("socks-handler", new Handshake(username, password, tunnel));
    }

    private static final class Handshake extends SimpleChannelInboundHandler<Socks5Message> {
        private final byte[] user, pass;
        private final Tunnel tunnel;

        Handshake(String username, String password, Tunnel tunnel) {
            this.user = username == null ? null : username.getBytes(StandardCharsets.UTF_8);
            this.pass = password == null ? null : password.getBytes(StandardCharsets.UTF_8);
            this.tunnel = tunnel;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, Socks5Message msg) {
            if (msg.decoderResult().isFailure()) {
                ctx.close();
                return;
            }
            var p = ctx.pipeline();
            if (msg instanceof Socks5InitialRequest init) {
                Socks5AuthMethod wanted = user == null ? Socks5AuthMethod.NO_AUTH : Socks5AuthMethod.PASSWORD;
                if (!init.authMethods().contains(wanted)) {
                    ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.UNACCEPTED)).addListener(ChannelFutureListener.CLOSE);
                    return;
                }
                p.replace("socks-decoder", "socks-decoder", user == null ? new Socks5CommandRequestDecoder() : new Socks5PasswordAuthRequestDecoder());
                ctx.writeAndFlush(new DefaultSocks5InitialResponse(wanted));
            } else if (msg instanceof Socks5PasswordAuthRequest auth) {
                boolean ok = user != null
                        && MessageDigest.isEqual(user, auth.username().getBytes(StandardCharsets.UTF_8))
                        & MessageDigest.isEqual(pass, auth.password().getBytes(StandardCharsets.UTF_8));
                if (!ok) {
                    ctx.writeAndFlush(new DefaultSocks5PasswordAuthResponse(Socks5PasswordAuthStatus.FAILURE)).addListener(ChannelFutureListener.CLOSE);
                    return;
                }
                p.replace("socks-decoder", "socks-decoder", new Socks5CommandRequestDecoder());
                ctx.writeAndFlush(new DefaultSocks5PasswordAuthResponse(Socks5PasswordAuthStatus.SUCCESS));
            } else if (msg instanceof Socks5CommandRequest cmd) {
                if (cmd.type() != Socks5CommandType.CONNECT) {
                    ctx.writeAndFlush(new DefaultSocks5CommandResponse(Socks5CommandStatus.COMMAND_UNSUPPORTED, Socks5AddressType.IPv4))
                            .addListener(ChannelFutureListener.CLOSE);
                    return;
                }
                String host = cmd.dstAddr();
                int port = cmd.dstPort();
                if (host == null || host.isEmpty() || port <= 0) {
                    ctx.writeAndFlush(new DefaultSocks5CommandResponse(Socks5CommandStatus.ADDRESS_UNSUPPORTED, Socks5AddressType.IPv4))
                            .addListener(ChannelFutureListener.CLOSE);
                    return;
                }
                ctx.writeAndFlush(new DefaultSocks5CommandResponse(Socks5CommandStatus.SUCCESS, Socks5AddressType.IPv4, "0.0.0.0", 0))
                        .addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
                // Now, not when the reply is out: a client may send the tunnel's first bytes together with its request, and
                // the decoder passes them on as soon as this returns. The tunnel has to be there by then.
                try {
                    tunnel.accept(p, host, port);
                    p.remove("socks-encoder");
                    p.remove(this);
                    p.remove("socks-decoder");
                } catch (RuntimeException e) {
                    ctx.close();
                }
            } else {
                ctx.close();
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            ctx.close();
        }
    }

    /** Waits for the first byte of the tunnel: a TLS handshake record (0x16) or anything else (plain HTTP). */
    static final class Sniff extends ByteToMessageDecoder {
        /** A client that opens a tunnel and then sends nothing must not hold its connection forever. */
        private static final long FIRST_BYTE_SECONDS = 30;

        private final Consumer<Boolean> tls, plain;
        private java.util.concurrent.Future<?> timeout;

        Sniff(Consumer<Boolean> tls, Consumer<Boolean> plain) {
            this.tls = tls;
            this.plain = plain;
        }

        @Override
        public void handlerAdded(ChannelHandlerContext ctx) {
            timeout = ctx.executor().schedule(() -> {
                ctx.close();
            }, FIRST_BYTE_SECONDS, java.util.concurrent.TimeUnit.SECONDS);
        }

        @Override
        protected void handlerRemoved0(ChannelHandlerContext ctx) {
            timeout.cancel(false);
        }

        @Override
        protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
            if (!in.isReadable()) return;
            if (in.getByte(in.readerIndex()) == 0x16) tls.accept(true); else plain.accept(true);
            // removing the decoder passes the buffered bytes on to the handlers just added
            ctx.pipeline().remove(this);
        }
    }
}
