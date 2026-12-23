package com.harpoon.core;

import io.netty.channel.socket.SocketChannel;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.ssl.*;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.net.URI;

/** Shared URI, managed-header and TLS policy for browser tunnels and replay connections. */
final class WebSocketHandshake {
    private WebSocketHandshake() { }
    static SslHandler tls(Upstream upstream, SocketChannel ch, String host, int port) throws Exception {
        return upstream == null ? SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE)
                .build().newHandler(ch.alloc(), host, port) : upstream.webSocketTls(ch, host, port);
    }
    /** All values of a list header as one ({@code HttpHeaders.get} sees the first line only), or {@code null}. */
    static String joined(io.netty.handler.codec.http.HttpHeaders headers, CharSequence name) {
        var values = headers.getAll(name);
        return values.isEmpty() ? null : String.join(", ", values);
    }

    static boolean isHandshakeManagedHeader(String name) {
        return HttpHeaderNames.UPGRADE.contentEqualsIgnoreCase(name)
                || HttpHeaderNames.CONNECTION.contentEqualsIgnoreCase(name)
                || "Proxy-Connection".equalsIgnoreCase(name)
                || HttpHeaderNames.SEC_WEBSOCKET_KEY.contentEqualsIgnoreCase(name)
                || HttpHeaderNames.SEC_WEBSOCKET_VERSION.contentEqualsIgnoreCase(name)
                || HttpHeaderNames.SEC_WEBSOCKET_PROTOCOL.contentEqualsIgnoreCase(name)
                || HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS.contentEqualsIgnoreCase(name);
    }

    static URI buildTargetUri(boolean tls, String host, int port, String path) {
        String hostLiteral = host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host;
        String base = (tls ? "wss://" : "ws://") + hostLiteral + ":" + port;
        try {
            return URI.create(base + path);
        } catch (IllegalArgumentException e) {
            StringBuilder safe = new StringBuilder(path.length() + 16);
            for (int i = 0; i < path.length(); i++) {
                char c = path.charAt(i);
                switch (c) {
                    case '{' -> safe.append("%7B");
                    case '}' -> safe.append("%7D");
                    case '|' -> safe.append("%7C");
                    case '^' -> safe.append("%5E");
                    case '`' -> safe.append("%60");
                    case '[' -> safe.append("%5B");
                    case ']' -> safe.append("%5D");
                    case '<' -> safe.append("%3C");
                    case '>' -> safe.append("%3E");
                    case '"' -> safe.append("%22");
                    case '\\' -> safe.append("%5C");
                    case ' ' -> safe.append("%20");
                    default -> safe.append(c);
                }
            }
            return URI.create(base + safe);
        }
    }

}
