package com.harpoon;

import com.harpoon.core.AttackType;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.PayloadTransform;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class FuzzerAttackDefinitionTest {

    @TempDir
    Path project;

    @Test
    void saveAndLoadPreservesRequestPayloadSourcesRulesAndAttackSettings() throws Exception {
        byte[] request = "POST /search?q=§one§&page=§1§ HTTP/1.1\r\nHost: example.test\r\n\r\nbody"
                .getBytes(StandardCharsets.ISO_8859_1);
        var sources = List.of(
                new FuzzerAttackDefinition.PayloadSource("List", "=admin\nuser", "0", "9", "1", ""),
                new FuzzerAttackDefinition.PayloadSource("Number range", "", "1", "5", "2", ""),
                new FuzzerAttackDefinition.PayloadSource("File", "", "", "", "", "/tmp/words.txt"));
        var rules = List.of(
                new PayloadTransform(PayloadTransform.Type.ADD_PREFIX, "pre\n"),
                new PayloadTransform(PayloadTransform.Type.DECODE_OP, "BASE64_ENCODE"),
                new PayloadTransform(PayloadTransform.Type.LOWERCASE, ""));
        var original = new FuzzerAttackDefinition(request, StandardCharsets.ISO_8859_1, "example.test", 8443,
                true, AttackType.CARTESIAN, sources, rules, 12, true, "error|success", "Extract");

        Path file = FuzzerAttackDefinition.pathForName(project, "saved attack");
        original.save(file);
        FuzzerAttackDefinition loaded = FuzzerAttackDefinition.load(file);

        assertEquals(original, loaded);
        assertArrayEquals(request, loaded.requestBytes());
        assertEquals(List.of("saved attack"), FuzzerAttackDefinition.savedNames(project));
    }

    private static FuzzerAttackDefinition def(String text, java.nio.charset.Charset cs) {
        return new FuzzerAttackDefinition(text, cs, "h", 80, false, AttackType.SINGLE, List.of(), List.of(), 5,
                false, "", "Match");
    }

    @Test
    void textRoundTripsLosslesslyForAnyCharset() throws Exception {
        String text = "GET /?q=\u00a7one\u00a7&x=\u00a7two\u00a7 HTTP/1.1\r\nX: \u20ac\u4e2d\r\n\r\n";
        for (var cs : List.of(StandardCharsets.UTF_8, StandardCharsets.ISO_8859_1, StandardCharsets.US_ASCII,
                java.nio.charset.Charset.forName("Shift_JIS"))) {
            Path file = project.resolve(cs.name() + ".attack");
            def(text, cs).save(file);
            FuzzerAttackDefinition loaded = FuzzerAttackDefinition.load(file);
            assertEquals(text, loaded.requestText(), cs.name());
            assertEquals(cs, loaded.charset());
        }
    }

    @Test
    void legacyV1FileStillLoadsAndUnknownFormatIsRejected() throws Exception {
        String b64 = java.util.Base64.getEncoder().encodeToString(
                "GET /\u00a7a\u00a7 HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        Path v1 = project.resolve("old.attack");
        java.nio.file.Files.writeString(v1, "format=harpoon-fuzzer-attack-v1\nrequest.base64=" + b64
                + "\nrequest.charset=ISO-8859-1\nhost=\nport=80\n", StandardCharsets.US_ASCII);
        FuzzerAttackDefinition loaded = FuzzerAttackDefinition.load(v1);
        assertEquals("GET /\u00a7a\u00a7 HTTP/1.1\r\n\r\n", loaded.requestText());
        assertEquals(StandardCharsets.ISO_8859_1, loaded.charset());

        Path bad = project.resolve("bad.attack");
        java.nio.file.Files.writeString(bad, "format=harpoon-fuzzer-attack-v9\nrequest.base64=\n");
        org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException.class,
                () -> FuzzerAttackDefinition.load(bad));
    }

    @Test
    void existingNameMatchesIgnoringCaseAndSaveReplacesAtomically() throws Exception {
        assertEquals(java.util.Optional.empty(), FuzzerAttackDefinition.existingName(project, "a-UTF-8"));
        Path file = FuzzerAttackDefinition.pathForName(project, "a-UTF-8");
        def("one", StandardCharsets.UTF_8).save(file);
        assertEquals(java.util.Optional.of("a-UTF-8"), FuzzerAttackDefinition.existingName(project, " A-utf-8 "));
        assertEquals(java.util.Optional.empty(), FuzzerAttackDefinition.existingName(project, "other"));
        def("two", StandardCharsets.UTF_8).save(file);
        assertEquals("two", FuzzerAttackDefinition.load(file).requestText());
        assertEquals(List.of("a-UTF-8"), FuzzerAttackDefinition.savedNames(project));
        try (var files = java.nio.file.Files.list(file.getParent())) {
            assertEquals(1, files.count());
        }
    }
}
