package com.harpoon;

import com.harpoon.core.FuzzerEngine;
import com.harpoon.core.FuzzerResultExport;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FuzzerResultExportTest {

    @Test
    void csvHasResultColumnsAndGuardsFormulaLikeValues() {
        var result = new FuzzerEngine.Result(7, List.of("=SUM(1+1)", "safe"), 200, 321, 42,
                null, null, null, true, "+extracted");

        String csv = FuzzerResultExport.toCsv(List.of(result));

        assertTrue(csv.startsWith("#,Payload,Status,Size,ms,Regex match,Regex extract\r\n"));
        assertTrue(csv.contains("\"'=SUM(1+1)  |  safe\""));
        assertTrue(csv.contains(",\"match\",\"'+extracted\""));
        assertTrue(csv.contains(",\"321\",\"42\","));
    }

    @Test
    void csvCellGuardsFormulasAfterLeadingWhitespaceOnly() {
        assertEquals("\"' =1+1\"", com.harpoon.core.IssueExport.csvCell(" =1+1"));
        assertEquals("\"'\t@x\"", com.harpoon.core.IssueExport.csvCell("\t@x"));
        assertEquals("\"'\n-1\"", com.harpoon.core.IssueExport.csvCell("\n-1"));
        assertEquals("\"'=1\"", com.harpoon.core.IssueExport.csvCell("=1"));
        assertEquals("\" ok\"", com.harpoon.core.IssueExport.csvCell(" ok"));
        assertEquals("\"   \"", com.harpoon.core.IssueExport.csvCell("   "));
        assertEquals("\"\"", com.harpoon.core.IssueExport.csvCell(""));
    }
}
