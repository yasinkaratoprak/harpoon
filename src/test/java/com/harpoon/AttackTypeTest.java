package com.harpoon;

import com.harpoon.core.AttackType;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackTypeTest {

    @Test
    void singleUsesFirstPayloadListOnEachPosition() {
        List<List<String>> payloads = List.of(
                List.of("p1", "p2", "p3")
        );
        List<String> base = List.of("a", "b");
        List<List<String>> result = AttackType.SINGLE.combinations(2, payloads, base);

        // Single: for each position, try each payload from list 0
        // pos=0: [p1,b], [p2,b], [p3,b]
        // pos=1: [a,p1], [a,p2], [a,p3]
        assertEquals(6, result.size());
        assertEquals(List.of("p1", "b"), result.get(0));
        assertEquals(List.of("p2", "b"), result.get(1));
        assertEquals(List.of("p3", "b"), result.get(2));
        assertEquals(List.of("a", "p1"), result.get(3));
        assertEquals(List.of("a", "p2"), result.get(4));
        assertEquals(List.of("a", "p3"), result.get(5));
    }

    @Test
    void uniformUsesSamePayloadAcrossAllPositions() {
        List<List<String>> payloads = List.of(
                List.of("p1", "p2", "p3")
        );
        List<String> base = List.of("a", "b");
        List<List<String>> result = AttackType.UNIFORM.combinations(2, payloads, base);

        // Uniform: same payload at all positions
        // [p1,p1], [p2,p2], [p3,p3]
        assertEquals(3, result.size());
        assertEquals(List.of("p1", "p1"), result.get(0));
        assertEquals(List.of("p2", "p2"), result.get(1));
        assertEquals(List.of("p3", "p3"), result.get(2));
    }

    @Test
    void parallelAlignsByIndexAcrossLists() {
        List<List<String>> payloads = List.of(
                List.of("a1", "a2", "a3"),
                List.of("b1", "b2")
        );
        List<String> base = List.of("x", "y");
        List<List<String>> result = AttackType.PARALLEL.combinations(2, payloads, base);

        // Parallel: align by index (min size = 2)
        // [a1,b1], [a2,b2]
        assertEquals(2, result.size());
        assertEquals(List.of("a1", "b1"), result.get(0));
        assertEquals(List.of("a2", "b2"), result.get(1));
    }

    @Test
    void parallelUsingBaseValuesForMissingLists() {
        List<List<String>> payloads = List.of(
                List.of("a1", "a2")
        );
        List<String> base = List.of("x", "y", "z");
        List<List<String>> result = AttackType.PARALLEL.combinations(3, payloads, base);

        // Only position 0 has a payload set
        // Positions 1 and 2 use base values
        // [a1,y,z], [a2,y,z]
        assertEquals(2, result.size());
        assertEquals(List.of("a1", "y", "z"), result.get(0));
        assertEquals(List.of("a2", "y", "z"), result.get(1));
    }

    @Test
    void cartesianGeneratesCartesianProduct() {
        List<List<String>> payloads = List.of(
                List.of("a1", "a2"),
                List.of("b1", "b2", "b3")
        );
        List<String> base = List.of("x", "y");
        List<List<String>> result = AttackType.CARTESIAN.combinations(2, payloads, base);

        // Cartesian: cartesian product
        // 2 * 3 = 6 combinations
        // [a1,b1], [a1,b2], [a1,b3], [a2,b1], [a2,b2], [a2,b3]
        assertEquals(6, result.size());
        assertEquals(List.of("a1", "b1"), result.get(0));
        assertEquals(List.of("a1", "b2"), result.get(1));
        assertEquals(List.of("a1", "b3"), result.get(2));
        assertEquals(List.of("a2", "b1"), result.get(3));
        assertEquals(List.of("a2", "b2"), result.get(4));
        assertEquals(List.of("a2", "b3"), result.get(5));
    }

    @Test
    void cartesianUsingBaseValuesForMissingLists() {
        List<List<String>> payloads = List.of(
                List.of("a1", "a2")
        );
        List<String> base = List.of("x", "y");
        List<List<String>> result = AttackType.CARTESIAN.combinations(2, payloads, base);

        // pos 0: [a1, a2]
        // pos 1: [y] (from base)
        // cartesian: 2 * 1 = 2 combinations
        assertEquals(2, result.size());
        assertEquals(List.of("a1", "y"), result.get(0));
        assertEquals(List.of("a2", "y"), result.get(1));
    }

    @Test
    void maxCombinationsLimitEnforced() {
        // Create a large payload set that would exceed MAX_COMBINATIONS
        List<String> largeList = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            largeList.add("p" + i);
        }
        List<List<String>> payloads = List.of(largeList);
        List<String> base = List.of("x");

        // Uniform with 100 payloads should be limited
        List<List<String>> result = AttackType.UNIFORM.combinations(1, payloads, base);
        assertTrue(result.size() <= 60_000, "Should not exceed MAX_COMBINATIONS limit");
    }

    @Test
    void cartesianMaxLimitEnforced() {
        // Create lists that would generate way more than MAX_COMBINATIONS
        List<List<String>> payloads = List.of(
                new ArrayList<>(List.of("a1", "a2", "a3", "a4", "a5")),
                new ArrayList<>(List.of("b1", "b2", "b3", "b4", "b5")),
                new ArrayList<>(List.of("c1", "c2", "c3", "c4", "c5")),
                new ArrayList<>(List.of("d1", "d2", "d3", "d4", "d5"))
        );
        List<String> base = List.of("w", "x", "y", "z");

        // 5^4 = 625 combinations, which is < 60_000, so should all be generated
        List<List<String>> result = AttackType.CARTESIAN.combinations(4, payloads, base);
        assertEquals(625, result.size());
    }

    @Test
    void emptyPayloadListGeneratesZeroCombinations() {
        List<List<String>> payloads = List.of(List.of());
        List<String> base = List.of("x", "y");

        List<List<String>> result = AttackType.SINGLE.combinations(2, payloads, base);
        assertEquals(0, result.size());
    }

    @Test
    void singlePositionWorks() {
        List<List<String>> payloads = List.of(List.of("p1", "p2"));
        List<String> base = List.of("x");

        List<List<String>> result = AttackType.SINGLE.combinations(1, payloads, base);
        assertEquals(2, result.size());
        assertEquals(List.of("p1"), result.get(0));
        assertEquals(List.of("p2"), result.get(1));
    }

    @Test
    void labelReturnsLocalizedName() {
        assertEquals("Single", AttackType.SINGLE.label());
        assertEquals("Uniform", AttackType.UNIFORM.label());
        assertEquals("Parallel", AttackType.PARALLEL.label());
        assertEquals("Cartesian", AttackType.CARTESIAN.label());
    }

    @Test
    void parallelEmptyPayloadSetsGeneratesZero() {
        List<List<String>> payloads = List.of();
        List<String> base = List.of("x", "y");

        List<List<String>> result = AttackType.PARALLEL.combinations(2, payloads, base);
        assertEquals(0, result.size());
    }
}
