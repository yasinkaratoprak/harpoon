package com.harpoon.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BrowserEvidenceLifecycleTest {
    @Test
    void disablingOnePendingTabDoesNotCancelAnotherAndNewEnableGetsNewToken() {
        var generations = new BrowserEvidencePane.TabGenerations();
        var first = generations.token("first");
        var second = generations.token("second");
        generations.invalidate("first");
        assertFalse(generations.current(first), "the pending first installation must be closed when it completes");
        assertTrue(generations.current(second), "another tab's pending installation remains enabled");
        assertTrue(generations.current(generations.token("first")), "a later enable gets a fresh token");
    }

    @Test
    void detachInvalidatesThatSessionAndDisconnectInvalidatesAllPendingSessions() {
        var generations = new BrowserEvidencePane.TabGenerations();
        var detached = generations.token("detached");
        var other = generations.token("other");
        generations.invalidate("detached");
        assertFalse(generations.current(detached));
        assertTrue(generations.current(other));
        var afterDetach = generations.token("detached");
        generations.reset();
        assertFalse(generations.current(afterDetach));
        assertFalse(generations.current(other));
        assertTrue(generations.current(generations.token("other")));
    }
}
