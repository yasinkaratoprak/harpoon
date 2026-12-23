package com.harpoon.core;

import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundBuffer;
import io.netty.channel.ChannelPromise;

import java.net.SocketTimeoutException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Ends a connection whose server stays silent. Unlike Netty's {@code ReadTimeoutHandler} it only counts time in which
 * Harpoon really waits for the server: not while the request is still going out (a slow upload), and not while no
 * read is outstanding because the client takes the response slowly.
 */
final class AnswerTimeout extends ChannelDuplexHandler {
    private final int seconds;
    private final long timeoutNanos;
    private long lastProgress;
    private boolean reading;
    private long outbound;
    private Future<?> timer;

    AnswerTimeout(int seconds) {
        this.seconds = seconds;
        this.timeoutNanos = TimeUnit.SECONDS.toNanos(seconds);
    }

    @Override
    public void handlerAdded(ChannelHandlerContext ctx) {
        if (ctx.channel().isActive()) {
            start(ctx);
        }
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) throws Exception {
        start(ctx);
        super.channelActive(ctx);
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) throws Exception {
        stop();
        super.channelInactive(ctx);
    }

    @Override
    public void handlerRemoved(ChannelHandlerContext ctx) {
        stop();
    }

    @Override
    public void read(ChannelHandlerContext ctx) throws Exception {
        if (!reading) {
            reading = true;
            lastProgress = System.nanoTime();
        }
        super.read(ctx);
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        reading = ctx.channel().config().isAutoRead();
        lastProgress = System.nanoTime();
        super.channelRead(ctx, msg);
    }

    @Override
    public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
        super.write(ctx, msg, promise.unvoid().addListener(sent -> lastProgress = System.nanoTime()));
    }

    private void start(ChannelHandlerContext ctx) {
        if (timer == null) {
            reading = reading || ctx.channel().config().isAutoRead();
            lastProgress = System.nanoTime();
            schedule(ctx, timeoutNanos);
        }
    }

    private void stop() {
        if (timer != null) {
            timer.cancel(false);
        }
    }

    private void schedule(ChannelHandlerContext ctx, long delayNanos) {
        timer = ctx.executor().schedule(() -> check(ctx), delayNanos, TimeUnit.NANOSECONDS);
    }

    private void check(ChannelHandlerContext ctx) {
        if (ctx.isRemoved() || !ctx.channel().isActive()) {
            return;
        }
        if (sentMore(ctx)) {
            lastProgress = System.nanoTime();
        }
        long left = lastProgress + timeoutNanos - System.nanoTime();
        if (reading && left <= 0) {
            ctx.fireExceptionCaught(new SocketTimeoutException("no data from the server for " + seconds + " s"));
            ctx.close();
        } else {
            schedule(ctx, reading ? left : timeoutNanos);
        }
    }

    /** Whether the socket took more of a pending write since the last check (one write can be the whole upload). */
    private boolean sentMore(ChannelHandlerContext ctx) {
        ChannelOutboundBuffer buffer = ctx.channel().unsafe().outboundBuffer();
        long now = buffer == null ? 0 : buffer.totalPendingWriteBytes() - buffer.currentProgress();
        boolean changed = now != outbound;
        outbound = now;
        return changed;
    }
}
