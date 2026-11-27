package com.harpoon;

import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
import io.netty.handler.proxy.HttpProxyHandler;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.handler.proxy.Socks5ProxyHandler;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * {@link Upstream#buildProxyHandler} hangi yapılandırma için pipeline'a hangi Netty handler'ının
 * ekleneceğini seçer; gerçek bir upstream proxy çalıştırmaya gerek yok.
 */
class UpstreamProxyHandlerTest {

    @Test
    void noneProducesNoHandler() {
        assertNull(Upstream.buildProxyHandler(UpstreamProxyConfig.none()));
    }

    @Test
    void nullConfigProducesNoHandler() {
        assertNull(Upstream.buildProxyHandler(null));
    }

    @Test
    void httpModeAddsHttpProxyHandlerWithoutAuth() {
        ProxyHandler handler = Upstream.buildProxyHandler(UpstreamProxyConfig.http("proxy.local", 8080, "", ""));
        HttpProxyHandler http = assertInstanceOf(HttpProxyHandler.class, handler);
        InetSocketAddress address = http.proxyAddress();
        assertEquals("proxy.local", address.getHostString());
        assertEquals(8080, address.getPort());
        assertNull(http.username());
    }

    @Test
    void httpModeAddsHttpProxyHandlerWithBasicAuth() {
        ProxyHandler handler = Upstream.buildProxyHandler(
                UpstreamProxyConfig.http("proxy.local", 8080, "alice", "s3cret"));
        HttpProxyHandler http = assertInstanceOf(HttpProxyHandler.class, handler);
        assertEquals("alice", http.username());
        assertEquals("s3cret", http.password());
    }

    @Test
    void socks5ModeAddsSocks5ProxyHandlerWithoutAuth() {
        ProxyHandler handler = Upstream.buildProxyHandler(UpstreamProxyConfig.socks5("127.0.0.1", 9050, "", ""));
        Socks5ProxyHandler socks = assertInstanceOf(Socks5ProxyHandler.class, handler);
        InetSocketAddress address = socks.proxyAddress();
        assertEquals("127.0.0.1", address.getHostString());
        assertEquals(9050, address.getPort());
    }

    @Test
    void socks5ModeAddsSocks5ProxyHandlerWithAuth() {
        ProxyHandler handler = Upstream.buildProxyHandler(
                UpstreamProxyConfig.socks5("127.0.0.1", 9050, "bob", "hunter2"));
        Socks5ProxyHandler socks = assertInstanceOf(Socks5ProxyHandler.class, handler);
        assertEquals("bob", socks.username());
        assertEquals("hunter2", socks.password());
    }

    @Test
    void settingProxyConfigOnUpstreamIsReflectedByItsGetter() throws Exception {
        var group = new io.netty.channel.MultiThreadIoEventLoopGroup(io.netty.channel.nio.NioIoHandler.newFactory());
        try {
            Upstream upstream = new Upstream(group);
            assertEquals(UpstreamProxyConfig.Mode.NONE, upstream.proxyConfig().mode());

            UpstreamProxyConfig config = UpstreamProxyConfig.socks5("127.0.0.1", 9050, "", "");
            upstream.setProxyConfig(config);
            assertEquals(config, upstream.proxyConfig());

            upstream.setProxyConfig(null);
            assertEquals(UpstreamProxyConfig.Mode.NONE, upstream.proxyConfig().mode());
        } finally {
            group.shutdownGracefully();
        }
    }
}
