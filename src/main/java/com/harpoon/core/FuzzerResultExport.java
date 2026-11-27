package com.harpoon.core;

import java.util.List;

/** CSV export for the Fuzzer result table. */
public final class FuzzerResultExport {

    private FuzzerResultExport() {
    }

    public static String toCsv(List<FuzzerEngine.Result> results) {
        StringBuilder sb = new StringBuilder("#,Payload,Status,Size,ms,Regex match,Regex extract\r\n");
        for (FuzzerEngine.Result result : results) {
            sb.append(IssueExport.csvCell(Integer.toString(result.id()))).append(',')
                    .append(IssueExport.csvCell(String.join("  |  ", result.payloads()))).append(',')
                    .append(IssueExport.csvCell(result.status() == 0 ? "error" : Integer.toString(result.status())))
                    .append(',').append(IssueExport.csvCell(Integer.toString(result.length())))
                    .append(',').append(IssueExport.csvCell(Long.toString(result.durationMillis())))
                    .append(',').append(IssueExport.csvCell(result.grepMatch() == null ? "" :
                            result.grepMatch() ? "match" : "no match"))
                    .append(',').append(IssueExport.csvCell(result.grepExtract())).append("\r\n");
        }
        return sb.toString();
    }
}
