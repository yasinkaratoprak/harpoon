package com.harpoon.core;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;

import java.nio.charset.StandardCharsets;

/**
 * Proxy auto-config for browser bootstrap, served by the HTTP proxy itself at
 * {@code http://127.0.0.1:<proxy port>}{@value #PATH} while the endpoint is switched on (off by default). The
 * script sends every URL through Harpoon's HTTP proxy, with no DIRECT fallback, so a stopped Harpoon is noticed.
 */
public final class PacEndpoint {
    public static final String PATH = "/proxy.pac";
    public static final String CONTENT_TYPE = "application/x-ns-proxy-autoconfig";

    private PacEndpoint() { }

    public static String script(String proxyHost, int proxyPort) {
        if (!proxyHost.matches("[A-Za-z0-9.:\\[\\]-]+") || proxyPort < 1 || proxyPort > 65535)
            throw new IllegalArgumentException("Invalid proxy address");
        return "// Harpoon proxy auto-config: every request goes through Harpoon's HTTP proxy.\n"
                + "function FindProxyForURL(url, host) {\n"
                + "  return \"PROXY " + proxyHost + ":" + proxyPort + "\";\n"
                + "}\n";
    }

    /** {@code address} as it goes in a PAC line or URL: IPv6 in brackets, without a zone id. */
    public static String hostLiteral(java.net.InetAddress address) {
        String a = address.getHostAddress();
        int zone = a.indexOf('%');
        if (zone >= 0) {
            a = a.substring(0, zone);
        }
        return a.contains(":") ? "[" + a + "]" : a;
    }

    public static String url(String proxyHost, int proxyPort) {
        return "http://" + proxyHost + ":" + proxyPort + PATH;
    }

    static void respond(ChannelHandlerContext ctx, String script, boolean head) {
        byte[] body = script.getBytes(StandardCharsets.UTF_8);
        FullHttpResponse res = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                head ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(body));
        res.headers().set(HttpHeaderNames.CONTENT_TYPE, CONTENT_TYPE)
                .set(HttpHeaderNames.CONTENT_LENGTH, body.length)
                .set(HttpHeaderNames.CACHE_CONTROL, "no-store")
                .set(HttpHeaderNames.CONNECTION, "close");
        ctx.writeAndFlush(res).addListener(ChannelFutureListener.CLOSE);
    }
}
