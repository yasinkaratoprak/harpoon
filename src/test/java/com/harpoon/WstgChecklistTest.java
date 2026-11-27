package com.harpoon;

import com.harpoon.core.ChecklistItem;
import com.harpoon.core.ChecklistStatus;
import com.harpoon.core.Json;
import com.harpoon.core.WstgChecklist;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WstgChecklistTest {

    @Test
    void resourceFileIntegrityHasUniqueIdsAndValidMetadata() throws Exception {
        try (InputStream is = getClass().getResourceAsStream("/wstg-4.2.json")) {
            assertNotNull(is, "wstg-4.2.json must exist in classpath");
            @SuppressWarnings("unchecked")
            Map<String, Object> map = Json.parse(is, Map.class);
            assertEquals("4.2", map.get("version"));
            assertNotNull(map.get("retrievalDate"));
            @SuppressWarnings("unchecked")
            List<Map<String, String>> testCases = (List<Map<String, String>>) map.get("testCases");
            assertNotNull(testCases);
            assertEquals(97, testCases.size(), "WSTG v4.2 should contain exactly 97 test cases");

            Set<String> seenIds = new HashSet<>();
            for (Map<String, String> tc : testCases) {
                String id = tc.get("id");
                String title = tc.get("title");
                String category = tc.get("category");

                assertNotNull(id, "ID cannot be null");
                assertTrue(id.startsWith("WSTG-"), "ID must start with WSTG-: " + id);
                assertTrue(seenIds.add(id), "Duplicate WSTG ID found: " + id);
                assertNotNull(title, "Title cannot be null for " + id);
                assertFalse(title.isBlank(), "Title cannot be blank for " + id);
                assertNotNull(category, "Category cannot be null for " + id);
                assertFalse(category.isBlank(), "Category cannot be blank for " + id);
            }
        }
    }

    @Test
    void progressCalculationHandlesVariousStatesAndZeroApplicable() {
        ChecklistItem item1 = new ChecklistItem("WSTG-INFO-01", "T1", "Cat1");
        ChecklistItem item2 = new ChecklistItem("WSTG-INFO-02", "T2", "Cat1");
        ChecklistItem item3 = new ChecklistItem("WSTG-INFO-03", "T3", "Cat2");
        ChecklistItem item4 = new ChecklistItem("WSTG-INFO-04", "T4", "Cat2");

        WstgChecklist cl = new WstgChecklist(List.of(item1, item2, item3, item4));

        // Initial: all not started
        WstgChecklist.Progress p0 = cl.progress();
        assertEquals(4, p0.total());
        assertEquals(4, p0.applicable());
        assertEquals(0, p0.done());
        assertEquals(0, p0.inProgress());
        assertEquals(4, p0.notStarted());
        assertEquals(0, p0.na());
        assertEquals(0.0, p0.ratio(), 0.001);
        assertEquals(0.0, p0.percentage(), 0.001);

        // 1 Done, 1 In progress, 1 N/A, 1 Not started
        item1.setStatus(ChecklistStatus.DONE);
        item2.setStatus(ChecklistStatus.IN_PROGRESS);
        item3.setStatus(ChecklistStatus.NA);
        item4.setStatus(ChecklistStatus.NOT_STARTED);

        WstgChecklist.Progress p1 = cl.progress();
        assertEquals(4, p1.total());
        assertEquals(3, p1.applicable()); // 4 - 1 NA = 3
        assertEquals(1, p1.done());
        assertEquals(1, p1.inProgress());
        assertEquals(1, p1.notStarted());
        assertEquals(1, p1.na());
        assertEquals(1.0 / 3.0, p1.ratio(), 0.001);
        assertEquals(33.333, p1.percentage(), 0.01);
        assertEquals("1 / 3 (33.3%)", p1.display());

        // Category progress
        WstgChecklist.Progress pCat1 = cl.progressForCategory("Cat1");
        assertEquals(2, pCat1.total());
        assertEquals(2, pCat1.applicable());
        assertEquals(1, pCat1.done());
        assertEquals(1, pCat1.inProgress());

        WstgChecklist.Progress pCat2 = cl.progressForCategory("Cat2");
        assertEquals(2, pCat2.total());
        assertEquals(1, pCat2.applicable());
        assertEquals(0, pCat2.done());
        assertEquals(1, pCat2.na());
        assertEquals(0.0, pCat2.percentage(), 0.001);

        // Edge case: all N/A -> 0 applicable, ratio should be 0.0 without divide-by-zero
        item1.setStatus(ChecklistStatus.NA);
        item2.setStatus(ChecklistStatus.NA);
        item4.setStatus(ChecklistStatus.NA);
        WstgChecklist.Progress pAllNa = cl.progress();
        assertEquals(0, pAllNa.applicable());
        assertEquals(0.0, pAllNa.ratio(), 0.001);
        assertEquals(0.0, pAllNa.percentage(), 0.001);
    }

    @Test
    void persistenceRoundTripPreservesStatusNotesAndLinkedIds(@TempDir Path tmp) throws Exception {
        Path file = tmp.resolve("checklist.json");

        WstgChecklist cl1 = WstgChecklist.loadOrCreate(file);
        assertEquals(97, cl1.items().size());

        ChecklistItem info1 = cl1.findById("WSTG-INFO-01").orElseThrow();
        info1.setStatus(ChecklistStatus.DONE);
        info1.setNote("Found exposed directory listing on /backup");
        info1.addLinkedHistoryId(42L);
        info1.addLinkedHistoryId(108L);

        ChecklistItem info2 = cl1.findById("WSTG-INFO-02").orElseThrow();
        info2.setStatus(ChecklistStatus.IN_PROGRESS);
        info2.setNote("Banner grabbed");
        info2.addLinkedHistoryId(7L);

        ChecklistItem info3 = cl1.findById("WSTG-INFO-03").orElseThrow();
        info3.setStatus(ChecklistStatus.NA);

        cl1.save(file);
        assertTrue(Files.exists(file));

        // Reload from file
        WstgChecklist cl2 = WstgChecklist.loadOrCreate(file);
        assertEquals(97, cl2.items().size());

        ChecklistItem loaded1 = cl2.findById("WSTG-INFO-01").orElseThrow();
        assertEquals(ChecklistStatus.DONE, loaded1.getStatus());
        assertEquals("Found exposed directory listing on /backup", loaded1.getNote());
        assertEquals(List.of(42L, 108L), loaded1.getLinkedHistoryIds());
        assertEquals("#42, #108", loaded1.linkedHistoryIdsDisplay());

        ChecklistItem loaded2 = cl2.findById("WSTG-INFO-02").orElseThrow();
        assertEquals(ChecklistStatus.IN_PROGRESS, loaded2.getStatus());
        assertEquals("Banner grabbed", loaded2.getNote());
        assertEquals(List.of(7L), loaded2.getLinkedHistoryIds());

        ChecklistItem loaded3 = cl2.findById("WSTG-INFO-03").orElseThrow();
        assertEquals(ChecklistStatus.NA, loaded3.getStatus());
    }

    @Test
    void markdownExportGeneratesExpectedStructureAndSummary(@TempDir Path tmp) throws Exception {
        ChecklistItem item1 = new ChecklistItem("WSTG-INFO-01", "Conduct Search Engine Recon", "Information Gathering");
        item1.setStatus(ChecklistStatus.DONE);
        item1.setNote("Verified public dorks");
        item1.addLinkedHistoryId(10L);

        ChecklistItem item2 = new ChecklistItem("WSTG-CONF-01", "Test Network Config", "Configuration");
        item2.setStatus(ChecklistStatus.IN_PROGRESS);

        WstgChecklist cl = new WstgChecklist(List.of(item1, item2));
        String md = cl.toMarkdown();

        assertTrue(md.contains("# OWASP WSTG v4.2 Assessment Checklist"));
        assertTrue(md.contains("## Category Summary"));
        assertTrue(md.contains("| Information Gathering |"));
        assertTrue(md.contains("| Configuration |"));
        assertTrue(md.contains("### Information Gathering"));
        assertTrue(md.contains("- [x] **WSTG-INFO-01**: Conduct Search Engine Recon"));
        assertTrue(md.contains("**Status:** Done"));
        assertTrue(md.contains("**Notes:** Verified public dorks"));
        assertTrue(md.contains("**Linked History:** #10"));
        assertTrue(md.contains("### Configuration"));
        assertTrue(md.contains("- [/] **WSTG-CONF-01**: Test Network Config"));

        Path mdFile = tmp.resolve("export.md");
        cl.exportMarkdown(mdFile);
        assertTrue(Files.exists(mdFile));
        assertEquals(md, Files.readString(mdFile));
    }
}
