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

/** Issue export escapes JSON and CSV correctly. */
class IssueExportEscapingTest {

    @Test
    void issueExportEscapesJsonAndCsv() {
        List<Issue> issues = List.of(new Issue(Severity.HIGH, "Title \"q\"", "line1\nline2", "h", "=cmd"));
        String json = IssueExport.toJson(issues);
        assertTrue(json.contains("\\\"q\\\""), json);
        assertTrue(json.contains("line1\\nline2"), json);
        String csv = IssueExport.toCsv(issues);
        assertTrue(csv.startsWith("Severity,Title,Host,Path,Detail,CvssVector,CvssScore,CweId,CweEdition,OwaspId,OwaspEdition\r\n"), csv);
        assertTrue(csv.contains("\"'=cmd\""), "formula cells must be neutralised: " + csv);
        assertEquals("[]\n", IssueExport.toJson(List.of()));
    }
}
