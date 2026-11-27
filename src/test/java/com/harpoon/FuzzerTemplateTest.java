package com.harpoon;

import com.harpoon.core.FuzzerTemplate;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FuzzerTemplateTest {

    @Test
    void parsesTwoPositions() {
        FuzzerTemplate t = FuzzerTemplate.parse("GET /x?a=§1§&b=§two§ HTTP/1.1");
        assertEquals(2, t.positionCount);
        assertEquals("1", t.baseValue(0));
        assertEquals("two", t.baseValue(1));
        assertEquals("GET /x?a=9&b=NEW HTTP/1.1", t.build(List.of("9", "NEW")));
    }

    @Test
    void oddMarkerCountRejected() {
        assertThrows(IllegalArgumentException.class, () -> FuzzerTemplate.parse("GET /x?a=§1 HTTP/1.1"));
    }

    @Test
    void noMarkersMeansZeroPositions() {
        FuzzerTemplate t = FuzzerTemplate.parse("GET / HTTP/1.1");
        assertEquals(0, t.positionCount);
    }
}
