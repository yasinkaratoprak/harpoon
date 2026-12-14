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

/** Clearing History gives the space back: the database file shrinks. */
class HistoryClearTest {

    @Test
    void historyClearShrinksDatabaseFile(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("history.db");
        HistoryStore store = new HistoryStore(db);
        byte[] big = new byte[200_000];
        CountDownLatch latch = new CountDownLatch(20);
        for (int i = 0; i < 20; i++) {
            store.add(new Entry(0, System.currentTimeMillis(), false, "h", 80, "GET", "/" + i, 200,
                    big, big, 1), e -> latch.countDown());
        }
        assertTrue(latch.await(10, TimeUnit.SECONDS));
        long before = Files.size(db);
        store.clear();
        store.loadAll(); // yazma kuyruğunun boşalmasını bekler
        long after = Files.size(db);
        assertTrue(after < before / 2, "db file should shrink after clear: " + before + " -> " + after);
        store.close();
    }
}
