package com.harpoon.core;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The CA's per-host context cache drops the least recently used host, and each root gets its own name. */
class CertAuthorityLeafCacheTest {

    private static SslContext context() throws Exception {
        return SslContextBuilder.forClient().build();
    }

    @Test
    void aFullCacheDropsOnlyTheLeastRecentlyUsedHost() throws Exception {
        CertAuthority.LeafCache cache = new CertAuthority.LeafCache(2);
        SslContext a = cache.putIfAbsent("a.test", context());
        cache.putIfAbsent("b.test", context());
        assertSame(a, cache.get("a.test"));          // a is now the most recently used
        cache.putIfAbsent("c.test", context());
        assertEquals(2, cache.size());
        assertNull(cache.get("b.test"), "b was the least recently used");
        assertNotNull(cache.get("a.test"));
        assertNotNull(cache.get("c.test"));
    }

    @Test
    void theFirstContextStoredForAHostWins() throws Exception {
        CertAuthority.LeafCache cache = new CertAuthority.LeafCache(4);
        SslContext first = cache.putIfAbsent("a.test", context());
        assertSame(first, cache.putIfAbsent("a.test", context()));
    }

    @Test
    void rootNamesCarryTheDayAndARandomTag() {
        Instant day = Instant.parse("2026-12-14T10:00:00Z");
        String one = CertAuthority.rootCommonName(day);
        assertTrue(one.matches("Harpoon CA 2026-12-14 [0-9a-f]{4}"), one);
        String other = CertAuthority.rootCommonName(day);
        String third = CertAuthority.rootCommonName(day);
        assertTrue(!one.equals(other) || !one.equals(third), "the tag is random");
        assertNotEquals("Harpoon CA", one);
    }
}
