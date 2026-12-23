package com.harpoon.core;

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.channel.DefaultEventLoop;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.concurrent.ScheduledFuture;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Latency shaping keeps one timer per channel, also when a finished write starts the next one. */
class LatencyHandlerTimerTest {

    private static final int WRITES = 60;

    @Test
    void chainedWritesDoNotPileUpTimers() throws Exception {
        AtomicInteger timers = new AtomicInteger();
        DefaultEventLoop executor = new DefaultEventLoop() {
            @Override
            public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
                timers.incrementAndGet();
                return super.schedule(command, delay, unit);
            }
        };
        EmbeddedChannel ch = new EmbeddedChannel();
        try {
            // Stands in for a socket that takes everything at once: a flush completes the write before it returns.
            ch.pipeline().addLast(executor, "socket", new ChannelOutboundHandlerAdapter() {
                private ChannelPromise written;

                @Override
                public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) {
                    ReferenceCountUtil.release(msg);
                    written = promise;
                }

                @Override
                public void flush(ChannelHandlerContext ctx) {
                    ChannelPromise p = written;
                    written = null;
                    if (p != null) {
                        p.setSuccess();
                    }
                }
            });
            ch.pipeline().addLast(executor, "latency", new NetworkControls.LatencyHandler(1, 0));
            ch.pipeline().addLast(executor, "writer", new ChannelOutboundHandlerAdapter());
            CompletableFuture<Void> done = new CompletableFuture<>();
            executor.execute(() -> next(ch.pipeline().context("writer"), 1, done));
            done.get(30, TimeUnit.SECONDS);
            assertTrue(timers.get() <= 2 * WRITES, "timers for " + WRITES + " writes: " + timers.get());
        } finally {
            ch.close();
            executor.shutdownGracefully(0, 5, TimeUnit.SECONDS).await(10, TimeUnit.SECONDS);
        }
    }

    private static void next(ChannelHandlerContext ctx, int n, CompletableFuture<Void> done) {
        ctx.writeAndFlush(Unpooled.wrappedBuffer(new byte[] {1})).addListener((ChannelFutureListener) f -> {
            if (n == WRITES) {
                done.complete(null);
            } else {
                next(ctx, n + 1, done);
            }
        });
    }
}
