package com.harpoon.core.classify;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

class CvssTest {
    static Stream<String> examples() {
        return Stream.of("first31.tsv","first40.tsv","reference40.tsv").flatMap(file -> {
            var in = CvssTest.class.getResourceAsStream(file);
            assertNotNull(in);
            return new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).lines().filter(s -> !s.startsWith("#") && !s.isBlank());
        });
    }
    @ParameterizedTest @MethodSource("examples")
    void publishedFirstWorkedExamples(String row) {
        String[] cells = row.split("\t");
        Cvss vector = Cvss.parse(cells[1]);
        assertEquals(Double.parseDouble(cells[0]),vector.score(),cells[1]);
        Cvss roundtrip = Cvss.parse(vector.vector());
        assertEquals(vector.metrics(),roundtrip.metrics());
        assertEquals(vector.score(),roundtrip.score());
    }
    @ParameterizedTest @ValueSource(strings={"", "CVSS:2.0/AV:N", "CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AV:L",
            "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Z"})
    void rejectsInvalidVectors(String vector) { assertThrows(IllegalArgumentException.class,() -> Cvss.parse(vector)); }
    @Test void zeroImpactAndExplicitDefaults() {
        assertEquals(0,Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").score());
        String base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N";
        assertEquals(0,Cvss.parse(base).score());
        assertEquals(base,Cvss.parse(base+"/E:X/CR:X").vector());
        assertThrows(IllegalArgumentException.class,() -> Cvss.parse(null));
    }
    @Test void temporalAndEnvironmental31() {
        String base="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        assertEquals(8.5,Cvss.parse(base+"/E:P/RL:O/RC:R").score());
        assertEquals(0,Cvss.parse(base+"/MC:N/MI:N/MA:N").score());
        assertEquals(9.8,Cvss.parse(base+"/MAV:X/MS:U").score());
    }
}
