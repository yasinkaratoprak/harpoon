package com.harpoon;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** The version comes from the build, so exports and archives never carry a stale literal. */
class HarpoonVersionTest {

    @Test
    void theBuildFillsInTheVersion() {
        String v = HarpoonVersion.get();
        assertTrue(v.matches("\\d+\\.\\d+\\.\\d+.*"), v);
    }
}
