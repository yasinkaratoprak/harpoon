package com.harpoon.graphql;

import com.harpoon.core.RequestSender;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.TlsContexts;
import com.harpoon.core.Upstream;
import com.harpoon.core.UpstreamProxyConfig;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Isolated transport lifetime lets Cancel close sockets without disturbing proxy/requester traffic. */
public final class GraphQlTransport implements RequestSender, AutoCloseable {
    private final MultiThreadIoEventLoopGroup group=new MultiThreadIoEventLoopGroup(1,NioIoHandler.newFactory());
    private final Upstream upstream;
    private final AtomicBoolean closed=new AtomicBoolean();
    public GraphQlTransport(UpstreamProxyConfig config) throws Exception {
        this(config,null);
    }
    /** @param guard the project's scope guard (its own Upstream must not bypass it); null = unchecked */
    public GraphQlTransport(UpstreamProxyConfig config, ScopeGuard guard) throws Exception {
        this(config,guard,null);
    }
    /** @param tls the project's TLS profiles (client certificates, validation; its own Upstream must not bypass them); null = defaults */
    public GraphQlTransport(UpstreamProxyConfig config, ScopeGuard guard, TlsContexts tls) throws Exception {
        try { upstream=new Upstream(group); upstream.setProxyConfig(config); upstream.setScopeGuard(guard); if (tls!=null) upstream.setTlsContexts(tls); }
        catch (Exception e) { group.shutdownGracefully(0,1,TimeUnit.SECONDS); throw e; }
    }
    @Override public CompletableFuture<byte[]> send(String host,int port,boolean tls,byte[] request) {
        if (closed.get()) return CompletableFuture.failedFuture(new IllegalStateException("GraphQL transport closed"));
        return upstream.send(host,port,tls,request);
    }
    @Override public void close() {
        if (closed.compareAndSet(false,true)) {
            group.shutdownGracefully(0,1,TimeUnit.SECONDS);
        }
    }
}
