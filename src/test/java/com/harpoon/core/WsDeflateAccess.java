package com.harpoon.core;

import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.websocketx.WebSocketFrame;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketServerExtension;

/** Test access to the package-private {@link WsDeflate}. */
public final class WsDeflateAccess {
    private WsDeflateAccess() { }
    public static WebSocketServerExtension serverExtension(String offer) { return WsDeflate.negotiateServer(offer, 8 * 1024 * 1024); }
    public static void install(ChannelPipeline p, ChannelHandler encoder, ChannelHandler decoder) { WsDeflate.install(p, encoder, decoder); }
    public static boolean undecoded(EmbeddedChannel ch, WebSocketFrame f) { return WsDeflate.undecoded(ch.pipeline().lastContext(), f); }
    public static boolean offered(String header) { return WsDeflate.offered(header); }
}
