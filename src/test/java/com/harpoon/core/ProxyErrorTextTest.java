package com.harpoon.core;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProxyErrorTextTest {

    @Test
    void commonFailuresAreExplainedInWords() {
        String cancelled = ProxyServer.rootMessage(new CompletionException(new CancellationException()));
        assertTrue(cancelled.contains("cancelled in Harpoon"), cancelled);
        assertFalse(cancelled.contains("null"), cancelled);
        assertTrue(ProxyServer.rootMessage(new io.netty.channel.ConnectTimeoutException("connection timed out: a.test/192.0.2.1:80"))
                .contains("cannot be reached"));
        assertTrue(ProxyServer.rootMessage(new UnknownHostException("a.test")).contains("cannot be resolved (a.test)"));
        assertTrue(ProxyServer.rootMessage(new ConnectException("Connection refused")).contains("refused"));
        assertEquals("IOException: Malformed upstream response", ProxyServer.rootMessage(new IOException("Malformed upstream response")));
    }
}
