package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.ChannelPromise;
import io.netty.handler.traffic.ChannelTrafficShapingHandler;
import io.netty.resolver.NoopAddressResolverGroup;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Per-project DNS overrides ({@value #HOSTS_FILE}) and network shaping ({@value #SHAPING_FILE}) for every connection
 * Harpoon opens itself.
 *
 * <p>An override only changes the IP the socket connects to. The request bytes (Host header), the TLS server name
 * (SNI) and the optional certificate name check still use the original host name, because they are built from the
 * name, never from the socket address; the scope guard checks the name too. With an upstream proxy the override is
 * never consulted: the proxy receives the unresolved name and keeps its own DNS behaviour (no local lookup leaks).
 */
public final class NetworkControls {
    public static final String HOSTS_FILE = "hosts.txt";
    public static final String SHAPING_FILE = "network-shaping.txt";
    public static final int MAX_OVERRIDES = 1000;
    private static final Pattern HOST_NAME = Pattern.compile("[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*");

    /** One hosts-file line: {@code hostname address}. */
    public record HostOverride(String host, String address) {
        public HostOverride {
            host = normalize(host);
            if (host.length() > 253 || !HOST_NAME.matcher(host).matches() || isLiteral(host))
                throw new IllegalArgumentException("Invalid host name: " + host);
            address = address == null ? "" : address.strip();
            if (address.startsWith("[") && address.endsWith("]")) address = address.substring(1, address.length() - 1);
            if (!isLiteral(address)) throw new IllegalArgumentException("Not an IPv4 or IPv6 address: " + address);
        }
    }

    private final Path dir;
    private volatile Map<String, InetAddress> resolved = Map.of();
    private volatile List<HostOverride> overrides = List.of();
    private volatile NetworkShapingProfile shaping = NetworkShapingProfile.OFF;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    /** In memory only ({@code null} directory): tests and stand-alone tools. */
    public NetworkControls(Path projectDir) {
        this.dir = projectDir;
    }

    public static NetworkControls load(Path projectDir) {
        NetworkControls c = new NetworkControls(projectDir);
        Path hosts = projectDir.resolve(HOSTS_FILE);
        if (Files.isRegularFile(hosts)) {
            try {
                c.apply(parse(Files.readString(hosts, StandardCharsets.UTF_8)).overrides());
            } catch (IOException | RuntimeException ignored) {
                // Unreadable file: no overrides, so traffic goes where DNS says (the safe direction).
            }
        }
        c.shaping = NetworkShapingProfile.load(projectDir.resolve(SHAPING_FILE));
        return c;
    }

    // ---- DNS overrides ----

    public record Parsed(List<HostOverride> overrides, List<String> errors) { }

    /**
     * Hosts-file text: {@code hostname address} per line, {@code #} comments. The classic order
     * {@code address hostname [aliases…]} is accepted too. Invalid lines are reported, never guessed.
     */
    public static Parsed parse(String text) {
        Map<String, HostOverride> out = new LinkedHashMap<>();
        List<String> errors = new ArrayList<>();
        int n = 0;
        for (String raw : text.split("\\R")) {
            n++;
            String line = raw.contains("#") ? raw.substring(0, raw.indexOf('#')) : raw;
            String[] t = line.strip().split("\\s+");
            if (t.length == 1 && t[0].isEmpty()) continue;
            try {
                if (t.length < 2) throw new IllegalArgumentException("expected \"hostname address\"");
                if (isLiteral(strip(t[0]))) {
                    for (int i = 1; i < t.length; i++) { HostOverride o = new HostOverride(t[i], t[0]); out.put(o.host(), o); }
                } else {
                    if (t.length != 2) throw new IllegalArgumentException("expected \"hostname address\"");
                    HostOverride o = new HostOverride(t[0], t[1]);
                    out.put(o.host(), o);
                }
            } catch (IllegalArgumentException e) {
                errors.add("Line " + n + ": " + e.getMessage());
            }
        }
        if (out.size() > MAX_OVERRIDES) {
            errors.add("Only the first " + MAX_OVERRIDES + " overrides are used");
            return new Parsed(List.copyOf(out.values()).subList(0, MAX_OVERRIDES), List.copyOf(errors));
        }
        return new Parsed(List.copyOf(out.values()), List.copyOf(errors));
    }

    public List<HostOverride> overrides() {
        return overrides;
    }

    /** Replaces the overrides (in memory) and notifies listeners; use {@link #save} to persist. */
    public void apply(List<HostOverride> list) {
        Map<String, InetAddress> map = new LinkedHashMap<>();
        Map<String, HostOverride> unique = new LinkedHashMap<>();
        for (HostOverride o : list) {
            unique.put(o.host(), o);
            try {
                // No DNS lookup: the address is a literal, the name is only attached for messages and getHostName().
                map.put(o.host(), InetAddress.getByAddress(o.host(), InetAddress.ofLiteral(o.address()).getAddress()));
            } catch (java.net.UnknownHostException e) {
                throw new IllegalArgumentException(e.getMessage());
            }
        }
        resolved = Collections.unmodifiableMap(map);
        overrides = List.copyOf(unique.values());
        changed();
    }

    /** The override address for {@code host}, or {@code null}. */
    public InetAddress overrideFor(String host) {
        return host == null ? null : resolved.get(normalize(host));
    }

    /**
     * Connects {@code bootstrap} to {@code host:port}. Through an upstream proxy the unresolved name goes to the
     * proxy and the override is skipped; directly, an overridden name connects to its address without DNS.
     */
    public ChannelFuture connect(Bootstrap bootstrap, String host, int port, boolean viaProxy) {
        if (viaProxy) {
            return bootstrap.resolver(NoopAddressResolverGroup.INSTANCE).connect(InetSocketAddress.createUnresolved(host, port));
        }
        InetAddress address = overrideFor(host);
        return address == null ? bootstrap.connect(host, port) : bootstrap.connect(new InetSocketAddress(address, port));
    }

    // ---- shaping ----

    public NetworkShapingProfile shaping() {
        return shaping;
    }

    public void setShaping(NetworkShapingProfile profile) {
        shaping = profile == null ? NetworkShapingProfile.OFF : profile;
        changed();
    }

    /**
     * Adds the shaping handlers at the head of {@code pipeline} (next to the socket, so TLS and proxy bytes count).
     * Call from {@code initChannel}; nothing is added while shaping is off. Neither handler blocks the event loop:
     * the byte cap pauses reads and queues writes, the latency is a scheduled task.
     */
    public void shape(ChannelPipeline pipeline) {
        NetworkShapingProfile s = shaping;
        if (!s.active()) return;
        if (s.delays()) pipeline.addFirst("harpoon-latency", new LatencyHandler(s.latencyMs(), s.jitterMs()));
        if (s.limitsBandwidth()) {
            pipeline.addFirst("harpoon-shaping", new ChannelTrafficShapingHandler(s.writeBytesPerSecond(), s.readBytesPerSecond(), 100));
        }
    }

    // ---- persistence and status ----

    public boolean active() {
        return !overrides.isEmpty() || shaping.active();
    }

    /** For the status bar: empty when nothing is active. */
    public String summary() {
        List<String> parts = new ArrayList<>();
        if (!overrides.isEmpty()) parts.add("DNS overrides: " + overrides.size());
        if (shaping.active()) parts.add("Shaping: " + shaping.summary());
        return String.join(" · ", parts);
    }

    public void onChange(Runnable listener) {
        listeners.add(listener);
    }

    private void changed() {
        listeners.forEach(Runnable::run);
    }

    /** Writes both project files (run off the FX thread). */
    public void save() throws IOException {
        if (dir == null) return;
        StringBuilder text = new StringBuilder("# Harpoon DNS overrides: hostname address (IPv4 or IPv6), one per line.\n"
                + "# Only the connection target changes; Host, SNI and certificate checks keep the name.\n");
        for (HostOverride o : overrides) text.append(o.host()).append(' ').append(o.address()).append('\n');
        PrivateFiles.replace(dir.resolve(HOSTS_FILE), text.toString().getBytes(StandardCharsets.UTF_8));
        shaping.save(dir.resolve(SHAPING_FILE));
    }

    static String normalize(String host) {
        String h = host == null ? "" : host.strip().toLowerCase(Locale.ROOT);
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }

    private static String strip(String s) {
        return s.startsWith("[") && s.endsWith("]") ? s.substring(1, s.length() - 1) : s;
    }

    static boolean isLiteral(String s) {
        if (s == null || s.isEmpty()) return false;
        try {
            InetAddress.ofLiteral(s);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Delays every write by the latency (plus jitter) on the channel's own event loop. Writes, flushes and closes go
     * through one FIFO queue drained by one scheduled task, so jitter can never reorder bytes and a flush or close
     * never overtakes the writes queued before it. Times come from the executor's own ticker.
     */
    static final class LatencyHandler extends ChannelDuplexHandler {
        private enum Kind { WRITE, FLUSH, CLOSE }
        private record Pending(Kind kind, Object msg, ChannelPromise promise, long due) { }

        private final int latencyMs, jitterMs;
        private final java.util.ArrayDeque<Pending> queue = new java.util.ArrayDeque<>();
        private long releaseAt = Long.MIN_VALUE;
        private boolean scheduled;

        LatencyHandler(int latencyMs, int jitterMs) {
            this.latencyMs = latencyMs;
            this.jitterMs = jitterMs;
        }

        private static long now(ChannelHandlerContext ctx) {
            return ctx.executor().ticker().nanoTime();
        }

        @Override
        public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) {
            long now = now(ctx);
            long ms = latencyMs + (jitterMs > 0 ? ThreadLocalRandom.current().nextInt(jitterMs + 1) : 0);
            long due = now + TimeUnit.MILLISECONDS.toNanos(ms);
            releaseAt = releaseAt == Long.MIN_VALUE ? due : Math.max(releaseAt, due);
            enqueue(ctx, new Pending(Kind.WRITE, msg, promise, releaseAt));
        }

        @Override
        public void flush(ChannelHandlerContext ctx) {
            enqueue(ctx, new Pending(Kind.FLUSH, null, null, behindWrites(ctx)));
        }

        @Override
        public void close(ChannelHandlerContext ctx, ChannelPromise promise) {
            enqueue(ctx, new Pending(Kind.CLOSE, null, promise, behindWrites(ctx)));
        }

        private long behindWrites(ChannelHandlerContext ctx) {
            long now = now(ctx);
            return releaseAt == Long.MIN_VALUE ? now : Math.max(releaseAt, now);
        }

        private void enqueue(ChannelHandlerContext ctx, Pending p) {
            queue.add(p);
            if (!scheduled) schedule(ctx);
        }

        private void schedule(ChannelHandlerContext ctx) {
            Pending head = queue.peek();
            if (head == null) return;
            scheduled = true;
            ctx.executor().schedule(() -> drain(ctx), Math.max(0, head.due() - now(ctx)), TimeUnit.NANOSECONDS);
        }

        private void drain(ChannelHandlerContext ctx) {
            scheduled = false;
            if (ctx.isRemoved()) return;
            long now = now(ctx);
            while (!queue.isEmpty() && queue.peek().due() <= now) {
                Pending p = queue.poll();
                switch (p.kind()) {
                    case WRITE -> ctx.write(p.msg(), p.promise());
                    case FLUSH -> ctx.flush();
                    case CLOSE -> ctx.close(p.promise());
                }
            }
            // A finished write may have queued the next one above and started the timer already.
            if (!queue.isEmpty() && !scheduled) schedule(ctx);
        }

        @Override
        public void handlerRemoved(ChannelHandlerContext ctx) {
            for (Pending p; (p = queue.poll()) != null; ) {
                if (p.msg() != null) io.netty.util.ReferenceCountUtil.release(p.msg());
                if (p.promise() != null) p.promise().tryFailure(new java.nio.channels.ClosedChannelException());
            }
        }
    }
}
