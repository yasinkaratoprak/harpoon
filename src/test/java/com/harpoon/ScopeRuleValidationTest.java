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

/** Scope rules are validated before they are accepted. */
class ScopeRuleValidationTest {

    @Test
    void scopeRuleValidation() {
        assertTrue(Scope.isValidRule("example.com"));
        assertTrue(Scope.isValidRule("*.example.com"));
        assertTrue(Scope.isValidRule(".example.com"));
        assertTrue(Scope.isValidRule("10.0.0.0/24"));
        assertTrue(Scope.isValidRule("10.0.0.5"));
        assertFalse(Scope.isValidRule(""));
        assertFalse(Scope.isValidRule("exa mple.com"));
        assertFalse(Scope.isValidRule("10.0.0.0/33"));
        assertFalse(Scope.isValidRule("999.0.0.0/8"));
        assertFalse(Scope.isValidRule("a..b"));
    }
}
