package com.harpoon.core;

import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.compression.ZlibCodecFactory;
import io.netty.handler.codec.http.websocketx.BinaryWebSocketFrame;
import io.netty.handler.codec.http.websocketx.ContinuationWebSocketFrame;
import io.netty.handler.codec.http.websocketx.TextWebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketFrameDecoder;
import io.netty.handler.codec.http.websocketx.WebSocketFrameEncoder;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketClientExtension;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketExtension;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketExtensionData;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketExtensionUtil;
import io.netty.handler.codec.http.websocketx.extensions.WebSocketServerExtension;
import io.netty.handler.codec.http.websocketx.extensions.compression.PerMessageDeflateClientExtensionHandshaker;
import io.netty.handler.codec.http.websocketx.extensions.compression.PerMessageDeflateServerExtensionHandshaker;

import java.util.List;
import java.util.Map;

/**
 * permessage-deflate (RFC 7692) for the proxied WebSocket, terminated separately on each leg: Harpoon negotiates
 * with the browser and with the target on its own, inflates what it receives and deflates what it sends. Inside
 * Harpoon every frame is therefore plain text or bytes, so History, intercept edits, Rewrite Rules, session
 * rules and extensions never see compressed data, and an edited frame is compressed again with the sending leg's
 * own context. A frame that cannot be inflated is passed on exactly as received and flagged; it is never edited.
 */
final class WsDeflate {
    static final String NAME = "permessage-deflate";

    private WsDeflate() { }

    /** Whether a Sec-WebSocket-Extensions value offers permessage-deflate. */
    static boolean offered(String header) {
        if (header == null || header.isBlank()) return false;
        try {
            return WebSocketExtensionUtil.extractExtensions(header).stream().anyMatch(d -> NAME.equals(d.name()));
        } catch (RuntimeException e) {
            return false;
        }
    }

    static String header(WebSocketExtensionData data) {
        StringBuilder out = new StringBuilder(data.name());
        for (Map.Entry<String, String> p : data.parameters().entrySet()) {
            out.append("; ").append(p.getKey());
            if (p.getValue() != null) out.append('=').append(p.getValue());
        }
        return out.toString();
    }

    /** Harpoon as the server for the browser: the first acceptable permessage-deflate offer, or {@code null}. */
    static WebSocketServerExtension negotiateServer(String offers, int maxAllocation) {
        if (!offered(offers)) return null;
        PerMessageDeflateServerExtensionHandshaker handshaker = new PerMessageDeflateServerExtensionHandshaker(maxAllocation);
        for (WebSocketExtensionData d : WebSocketExtensionUtil.extractExtensions(offers)) {
            if (!NAME.equals(d.name())) continue;
            WebSocketServerExtension ext = handshaker.handshakeExtension(d);
            if (ext != null) return ext;
        }
        return null;
    }

    /**
     * Harpoon's offer to the target: Netty's defaults, except that the target may answer with
     * {@code client_no_context_takeover}, which RFC 7692 (7.1.1.2) allows without an offer.
     */
    static PerMessageDeflateClientExtensionHandshaker clientOffer(int maxAllocation) {
        return new PerMessageDeflateClientExtensionHandshaker(6, ZlibCodecFactory.isSupportingWindowSizeAndMemLevel(),
                PerMessageDeflateServerExtensionHandshaker.MAX_WINDOW_SIZE, true, false, maxAllocation);
    }

    /**
     * Harpoon as the client for the target: the target's answer to our offer. {@code null} when it accepted no
     * extension; an extension we did not offer, or unacceptable parameters, fail the handshake.
     */
    static WebSocketClientExtension acceptClient(PerMessageDeflateClientExtensionHandshaker offer, String answer) {
        if (answer == null || answer.isBlank()) return null;
        List<WebSocketExtensionData> accepted = WebSocketExtensionUtil.extractExtensions(answer);
        WebSocketClientExtension result = null;
        for (WebSocketExtensionData d : accepted) {
            WebSocketClientExtension ext = NAME.equals(d.name()) && result == null ? offer.handshakeExtension(d) : null;
            if (ext == null) throw new IllegalStateException("Target accepted an extension Harpoon did not offer: " + d.name());
            result = ext;
        }
        return result;
    }

    /** Puts the extension codecs between the WebSocket frame codec and the relay. */
    static void install(ChannelPipeline p, ChannelHandler encoder, ChannelHandler decoder) {
        String last = null;
        for (String name : p.names()) {
            ChannelHandler h = p.get(name);
            if (h instanceof WebSocketFrameDecoder || h instanceof WebSocketFrameEncoder) last = name;
        }
        if (last == null) throw new IllegalStateException("WebSocket codec not in the pipeline");
        p.addAfter(last, "ws-deflate-encoder", encoder);
        p.addAfter(last, "ws-deflate-guard", new InflateGuard(decoder));
    }

    /** A data frame that is still compressed: it could not be inflated and must not be edited. */
    static boolean undecoded(ChannelHandlerContext ctx, WebSocketFrame frame) {
        if (!(frame instanceof TextWebSocketFrame || frame instanceof BinaryWebSocketFrame || frame instanceof ContinuationWebSocketFrame)) return false;
        if ((frame.rsv() & WebSocketExtension.RSV1) != 0) return true;
        InflateGuard guard = ctx.pipeline().get(InflateGuard.class);
        return guard != null && guard.broken;
    }

    /**
     * Runs the real inflater on a private embedded pipeline. When inflating fails the original frame goes on
     * untouched (RSV1 still set); the shared deflate context is gone after that, so later frames pass as received.
     */
    static final class InflateGuard extends ChannelInboundHandlerAdapter {
        private final EmbeddedChannel inflater;
        volatile boolean broken;

        InflateGuard(ChannelHandler decoder) {
            this.inflater = new EmbeddedChannel(decoder);
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (broken || !(msg instanceof WebSocketFrame frame)
                    || !(frame instanceof TextWebSocketFrame || frame instanceof BinaryWebSocketFrame || frame instanceof ContinuationWebSocketFrame)) {
                ctx.fireChannelRead(msg);
                return;
            }
            WebSocketFrame original = frame.retainedDuplicate();
            try {
                inflater.writeInbound(frame);
                original.release();
                for (Object out; (out = inflater.readInbound()) != null; ) ctx.fireChannelRead(out);
            } catch (RuntimeException e) {
                broken = true;
                inflater.releaseInbound();
                ctx.fireChannelRead(original);
            }
        }

        @Override
        public void handlerRemoved(ChannelHandlerContext ctx) {
            try {
                inflater.finishAndReleaseAll();
            } catch (RuntimeException e) {
                // a broken deflate stream complains again while closing; the connection is going away anyway
            }
        }
    }
}
