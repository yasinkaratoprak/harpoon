package com.harpoon;

import com.harpoon.core.TextDiff;
import com.harpoon.core.TextDiff.Kind;
import com.harpoon.core.TextDiff.Line;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TextDiffTest {

    @Test
    void identicalTextIsAllSame() {
        List<Line> d = TextDiff.diff("a\nb\nc", "a\nb\nc");
        assertTrue(d.stream().allMatch(l -> l.kind() == Kind.SAME));
        assertEquals(3, d.size());
    }

    @Test
    void addedLineDetected() {
        List<Line> d = TextDiff.diff("a\nc", "a\nb\nc");
        assertEquals(1, d.stream().filter(l -> l.kind() == Kind.ADDED).count());
        assertTrue(d.stream().anyMatch(l -> l.kind() == Kind.ADDED && l.text().equals("b")));
    }

    @Test
    void removedLineDetected() {
        List<Line> d = TextDiff.diff("a\nb\nc", "a\nc");
        assertEquals(1, d.stream().filter(l -> l.kind() == Kind.REMOVED).count());
        assertTrue(d.stream().anyMatch(l -> l.kind() == Kind.REMOVED && l.text().equals("b")));
    }

    @Test
    void changedLineIsRemovePlusAdd() {
        List<Line> d = TextDiff.diff("x", "y");
        assertEquals(1, d.stream().filter(l -> l.kind() == Kind.REMOVED).count());
        assertEquals(1, d.stream().filter(l -> l.kind() == Kind.ADDED).count());
    }

    @Test
    void reconstructsBothSides() {
        List<Line> d = TextDiff.diff("a\nb\nc", "a\nx\nc");
        String left = d.stream().filter(l -> l.kind() != Kind.ADDED).map(Line::text)
                .reduce((p, q) -> p + "\n" + q).orElse("");
        String right = d.stream().filter(l -> l.kind() != Kind.REMOVED).map(Line::text)
                .reduce((p, q) -> p + "\n" + q).orElse("");
        assertEquals("a\nb\nc", left);
        assertEquals("a\nx\nc", right);
    }

    @Test
    void largeTextOver2000LinesWithFarApartEditsHasNoAccuracyCliff() {
        StringBuilder sbA = new StringBuilder();
        StringBuilder sbB = new StringBuilder();
        int total = 3500;
        for (int i = 0; i < total; i++) {
            if (i > 0) {
                sbA.append('\n');
                sbB.append('\n');
            }
            sbA.append(i == 20 ? "old-early" : (i == total - 1 ? "old-last" : "line-" + i));
            sbB.append(i == 20 ? "new-early" : (i == total - 1 ? "new-last" : "line-" + i));
        }
        List<Line> d = TextDiff.diff(sbA.toString(), sbB.toString());
        assertEquals(total - 2, d.stream().filter(l -> l.kind() == Kind.SAME).count());
        assertEquals(2, d.stream().filter(l -> l.kind() == Kind.REMOVED).count());
        assertEquals(2, d.stream().filter(l -> l.kind() == Kind.ADDED).count());
    }

    @Test
    void handlesCrlfAndNullSafely() {
        List<Line> d = TextDiff.diff("a\r\nb\r\nc", "a\nb\nc");
        assertTrue(d.stream().allMatch(l -> l.kind() == Kind.SAME));
        assertEquals(1, TextDiff.diff(null, null).size());
    }
}
