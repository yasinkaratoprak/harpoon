package com.harpoon.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.classify.ClassificationCatalog;
import com.harpoon.core.classify.Cvss;
import com.harpoon.core.classify.FindingClassification;
import org.junit.jupiter.api.Test;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SR-14: the issue JSON export goes through the shared {@link Json} writer and keeps its structure. */
class IssueExportTest {

    /** Quotes, backslash, control characters, non-ASCII text, an emoji (a surrogate pair) and two lone surrogates. */
    private static final String AWKWARD = "say \"hi\" \\ back\u0001\u0007\t\r\nend é ✓ İstanbul 😀 lone\uD800 low\uDC00!";

    private static List<String> keys(JsonNode object) {
        List<String> out = new ArrayList<>();
        object.fieldNames().forEachRemaining(out::add);
        return out;
    }

    @Test
    void awkwardTitlesAndDetailsRoundTripAndTheKeyOrderIsUnchanged() {
        var classification = new FindingClassification(Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                ClassificationCatalog.require(true, "5.0", "CWE-79"), ClassificationCatalog.require(false, "2021", "A03"));
        Issue rich = new Issue(Severity.HIGH, AWKWARD, "detail: " + AWKWARD, "h.example", "/p?q=\"x\"", classification);
        Issue plain = new Issue(Severity.INFO, "plain", "nothing odd", "h.example", "/");

        String json = IssueExport.toJson(List.of(rich, plain));
        assertDoesNotThrow(() -> StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(json)),
                "the export can be saved as UTF-8 without losing a character");
        JsonNode root = Json.parse(json);
        assertEquals(2, root.size());
        JsonNode first = root.get(0);
        assertEquals(List.of("severity", "title", "host", "path", "detail", "cvssVector", "cvssScore", "cweId",
                "cweEdition", "owaspId", "owaspEdition"), keys(first));
        assertEquals(AWKWARD, first.get("title").asText());
        assertEquals("detail: " + AWKWARD, first.get("detail").asText());
        assertEquals("/p?q=\"x\"", first.get("path").asText());
        assertEquals(Severity.HIGH.label(), first.get("severity").asText());
        assertEquals(9.8, first.get("cvssScore").asDouble());
        assertTrue(first.get("cvssScore").isNumber());
        assertEquals("CWE-79", first.get("cweId").asText());
        assertEquals("A03", first.get("owaspId").asText());
        assertEquals(List.of("severity", "title", "host", "path", "detail"), keys(root.get(1)),
                "an issue without a classification has no classification keys");

        assertTrue(json.contains("\\uD800") && json.contains("\\uDC00"), "lone surrogates are escaped: " + json);
        assertTrue(json.contains("😀") && json.contains("é ✓ İstanbul"), "other text stays readable");
        assertTrue(json.endsWith("\n]\n"), json);
        assertEquals("[]\n", IssueExport.toJson(List.of()));
    }

    @Test
    void theWorkbenchExportRoundTripsTheSameText() {
        Finding f = new Finding(4, "k", "rule", AWKWARD, Severity.MEDIUM, Finding.Confidence.FIRM, Finding.Status.OPEN,
                "description " + AWKWARD, "", List.of(new Finding.Instance("h", "/", "", "", 0)), List.of(), List.of(),
                List.of(), FindingClassification.EMPTY, 1, 2);
        String json = IssueExport.findingsToJson(List.of(f));
        assertDoesNotThrow(() -> StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(json)));
        JsonNode back = Json.parse(json).get(0);
        assertEquals(AWKWARD, back.get("title").asText());
        assertEquals("description " + AWKWARD, back.get("description").asText());
    }
}
