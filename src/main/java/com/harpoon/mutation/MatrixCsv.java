package com.harpoon.mutation;

import com.harpoon.core.DiagnosticsRedactor;
import com.harpoon.core.Json;
import java.util.*;

/** Exports comparison metadata, never request/response bodies. Credential headers and query values stay masked. */
public final class MatrixCsv {
    private MatrixCsv() { }
    public static String export(List<MutationMatrix.Result> results) {
        StringBuilder out = new StringBuilder("Mutation,Status,Headers,Body length,Body SHA-256,Duration ns,Diff from baseline,Diff from control,Control vs baseline,Error,Control status,Control body SHA-256,Control duration ns\r\n");
        for (var r : results) {
            var fp = r.exchange().fingerprint(); var control = r.control() == null ? null : r.control().fingerprint();
            List<String> cells = List.of(r.mutation(), fp == null ? "" : Integer.toString(fp.status()), fp == null ? "" : headers(fp),
                    fp == null ? "" : Integer.toString(fp.bodyLength()), fp == null ? "" : fp.bodySha256(),
                    fp == null ? "" : Long.toString(fp.durationNanos()), r.diffBaseline(), r.diffControl(), r.controlNoise(), r.exchange().error(),
                    control == null ? "" : Integer.toString(control.status()), control == null ? "" : control.bodySha256(),
                    control == null ? "" : Long.toString(control.durationNanos()));
            out.append(String.join(",", cells.stream().map(MatrixCsv::cell).toList())).append("\r\n");
        }
        return out.toString();
    }
    private static String headers(ResponseFingerprint f) {
        Map<String, Object> headers = new TreeMap<>();
        f.headers().forEach((name, values) -> headers.put(name, name.matches("(?i).*(auth|cookie|token|key|secret|password).*")
                ? List.of("[REDACTED]") : values.stream().map(MatrixCsv::mask).toList()));
        return Json.write(headers);
    }
    private static String mask(String s) {
        return DiagnosticsRedactor.redact(s).replaceAll("([?&][^\\s=&#?]+)=([^\\s&#]*)", "$1=[REDACTED]")
                .replaceAll("(?i)(https?://)[^\\s/@]+:[^\\s/@]+@", "$1[REDACTED]@");
    }
    private static String cell(String value) {
        String s = mask(value == null ? "" : value);
        String significant = s.stripLeading();
        if (!significant.isEmpty() && "=+-@".indexOf(significant.charAt(0)) >= 0 || s.startsWith("\t") || s.startsWith("\r")) s = "'" + s;
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }
}
