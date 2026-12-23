package com.harpoon.core;

import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TunnelSniffTest {

    @Test
    void aTunnelThatNeverSendsAnythingIsClosed() {
        EmbeddedChannel ch = new EmbeddedChannel();
        ch.freezeTime();
        ch.pipeline().addLast(new Socks5Listener.Sniff(tls -> { }, plain -> { }));
        ch.advanceTimeBy(5, TimeUnit.SECONDS);
        ch.runScheduledPendingTasks();
        assertTrue(ch.isOpen());
        ch.advanceTimeBy(60, TimeUnit.SECONDS);
        ch.runScheduledPendingTasks();
        assertFalse(ch.isOpen());
    }

    @Test
    void aTunnelInUseIsNotClosedByTheSniffer() {
        AtomicInteger plainSeen = new AtomicInteger();
        EmbeddedChannel ch = new EmbeddedChannel();
        ch.freezeTime();
        ch.pipeline().addLast(new Socks5Listener.Sniff(tls -> { }, plain -> plainSeen.incrementAndGet()));
        ch.writeInbound(Unpooled.copiedBuffer(new byte[] {'G'}));
        ch.advanceTimeBy(10, TimeUnit.MINUTES);
        ch.runScheduledPendingTasks();
        assertEquals(1, plainSeen.get());
        assertTrue(ch.isOpen());
        ch.finishAndReleaseAll();
    }
}
