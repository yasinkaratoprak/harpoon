package com.harpoon;

import com.harpoon.core.CapturePolicy;
import com.harpoon.core.Scope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CapturePolicyTest {

    private static Scope scopeOf(String... rules) {
        Scope scope = new Scope();
        for (String rule : rules) {
            scope.add(rule);
        }
        return scope;
    }

    @Test
    void defaultsToRecordingEverythingSoExistingBehaviourIsUnchanged() {
        CapturePolicy policy = new CapturePolicy();
        assertEquals(CapturePolicy.Mode.ALL, policy.mode());
        assertTrue(policy.shouldRecord("anything.example", scopeOf()));
        assertTrue(policy.shouldRecord("in.scope.example", scopeOf("in.scope.example")));
    }

    @Test
    void inScopeOnlyRecordsOnlyHostsThatMatchTheScope() {
        CapturePolicy policy = new CapturePolicy();
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        Scope scope = scopeOf("example.com", "10.0.0.0/24");
        assertTrue(policy.shouldRecord("example.com", scope));
        assertTrue(policy.shouldRecord("api.example.com", scope));
        assertTrue(policy.shouldRecord("10.0.0.7", scope));
        assertFalse(policy.shouldRecord("other.org", scope));
        assertFalse(policy.shouldRecord("10.0.1.7", scope));
        assertFalse(policy.shouldRecord(null, scope));
    }

    @Test
    void inScopeOnlyWithAnEmptyScopeRecordsNothing() {
        CapturePolicy policy = new CapturePolicy();
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        assertFalse(policy.shouldRecord("example.com", scopeOf()));
        assertFalse(policy.shouldRecord("example.com", null));
    }

    @Test
    void recordAllIgnoresTheScopeEntirely() {
        CapturePolicy policy = new CapturePolicy();
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        policy.setMode(CapturePolicy.Mode.ALL);
        assertTrue(policy.shouldRecord("out.of.scope", scopeOf("example.com")));
    }

    @Test
    void modePersistsInTheProjectFileAndReloads(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("project").resolve("capture.txt");
        CapturePolicy policy = CapturePolicy.loadOrCreate(file);
        assertEquals(CapturePolicy.Mode.ALL, policy.mode());
        assertFalse(Files.exists(file), "nothing is written until the mode changes");

        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        assertEquals("mode=IN_SCOPE_ONLY", Files.readString(file, StandardCharsets.UTF_8).strip());
        assertEquals(CapturePolicy.Mode.IN_SCOPE_ONLY, CapturePolicy.loadOrCreate(file).mode());

        policy.setMode(CapturePolicy.Mode.ALL);
        assertEquals(CapturePolicy.Mode.ALL, CapturePolicy.loadOrCreate(file).mode());
    }

    @Test
    void missingUnreadableOrUnknownValuesFallBackToRecordAll(@TempDir Path dir) throws Exception {
        assertEquals(CapturePolicy.Mode.ALL, CapturePolicy.loadOrCreate(null).mode());
        assertEquals(CapturePolicy.Mode.ALL, CapturePolicy.loadOrCreate(dir.resolve("yok.txt")).mode());

        Path garbage = dir.resolve("garbage.txt");
        Files.writeString(garbage, "mode=SOMETHING_NEW\n", StandardCharsets.UTF_8);
        assertEquals(CapturePolicy.Mode.ALL, CapturePolicy.loadOrCreate(garbage).mode());

        Path noKey = dir.resolve("nokey.txt");
        Files.writeString(noKey, "IN_SCOPE_ONLY\n", StandardCharsets.UTF_8);
        assertEquals(CapturePolicy.Mode.ALL, CapturePolicy.loadOrCreate(noKey).mode());
    }

    @Test
    void hooksFireOnlyWhenTheModeActuallyChanges() {
        CapturePolicy policy = new CapturePolicy();
        AtomicInteger calls = new AtomicInteger();
        policy.onChange(calls::incrementAndGet);
        policy.onChange(null);

        policy.setMode(CapturePolicy.Mode.ALL);
        assertEquals(0, calls.get(), "setting the current mode is not a change");
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        policy.setMode(CapturePolicy.Mode.IN_SCOPE_ONLY);
        assertEquals(1, calls.get());
        policy.setMode(null);
        assertEquals(CapturePolicy.Mode.ALL, policy.mode(), "null means the safe default");
        assertEquals(2, calls.get());
    }
}
