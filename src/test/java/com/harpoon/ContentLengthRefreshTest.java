package com.harpoon;

import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerTemplate;
import com.harpoon.core.RawHttp;
import com.harpoon.core.Scope;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** RawHttp.refreshStaleContentLength: fixes a stale Content-Length only when the body alone changed. Live proxy cases are in ProxyBehaviorTest. */
class ContentLengthRefreshTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void refreshUpdatesStaleContentLengthWhenOnlyTheBodyChanged() {
        byte[] original = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        byte[] modified = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello world");
        String out = new String(RawHttp.refreshStaleContentLength(original, modified), StandardCharsets.ISO_8859_1);
        assertTrue(out.contains("Content-Length: 11\r\n"), out);
        assertTrue(out.endsWith("\r\n\r\nhello world"), out);
    }

    @Test
    void refreshRespectsAContentLengthTheRulesChangedThemselves() {
        byte[] original = bytes("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
        byte[] modified = bytes("POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\nhello world");
        assertArrayEquals(modified, RawHttp.refreshStaleContentLength(original, modified));
    }

    @Test
    void refreshDoesNotTouchMessagesThatWereAlreadyInconsistentOrBodyless() {
        // kullanıcının bilerek yanlış yazdığı Content-Length
        byte[] crafted = bytes("POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\nhello");
        byte[] craftedMod = bytes("POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\nhello world");
        assertArrayEquals(craftedMod, RawHttp.refreshStaleContentLength(crafted, craftedMod));
        // HEAD yanıtı: gövde yok, orijinal Content-Length korunmalı (yalnızca başlık değişti)
        byte[] head = bytes("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n");
        byte[] headMod = bytes("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nX-A: b\r\n\r\n");
        assertArrayEquals(headMod, RawHttp.refreshStaleContentLength(head, headMod));
        // chunked mesaj
        byte[] chunked = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
        byte[] chunkedMod = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n");
        assertArrayEquals(chunkedMod, RawHttp.refreshStaleContentLength(chunked, chunkedMod));
        // kurallar hiçbir şey değiştirmediyse aynı dizi döner
        byte[] same = bytes("GET / HTTP/1.1\r\n\r\n");
        assertSame(same, RawHttp.refreshStaleContentLength(same, same));
    }
}
