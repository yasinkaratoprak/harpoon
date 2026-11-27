package com.harpoon.core.classify;

import com.harpoon.core.Issue;
import com.harpoon.core.IssueExport;
import com.harpoon.core.Severity;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class ClassificationTest {
    @Test void editionsAreIndependentAndSearchable() {
        assertEquals(20,ClassificationCatalog.owasp().size());
        assertTrue(ClassificationCatalog.cwe().size() > 900);
        var old = ClassificationCatalog.require(false,"2021","A02");
        var current = ClassificationCatalog.require(false,"2025","A02");
        assertEquals("Cryptographic Failures",old.name());
        assertEquals("Security Misconfiguration",current.name());
        assertNotEquals(old,current);
        assertTrue(ClassificationCatalog.search(ClassificationCatalog.cwe(),"CWE-79").stream().anyMatch(c -> c.id().equals("CWE-79")));
        assertEquals(1,ClassificationCatalog.search(ClassificationCatalog.owasp(),"a10:2025").size());
        assertThrows(IllegalArgumentException.class,() -> ClassificationCatalog.require(false,"2024","A02"));
        assertThrows(IllegalArgumentException.class,() -> ClassificationCatalog.require(true,"2021","CWE-79"));
    }
    @Test void annotationsRemainOptionalAndNeverChangeSeverity() {
        Issue original = new Issue(Severity.INFO,"title","detail","host","/");
        assertEquals(FindingClassification.EMPTY,original.classification());
        var cwe = ClassificationCatalog.cwe().stream().filter(c -> c.id().equals("CWE-79")).findFirst().orElseThrow();
        var value = new FindingClassification(Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                cwe,ClassificationCatalog.require(false,"2021","A02"));
        Issue annotated = original.withClassification(value);
        assertEquals(9.8,annotated.classification().cvss().score());
        assertEquals(Severity.INFO,annotated.severity());
        assertEquals(original,annotated.withoutClassification());
        String json=IssueExport.toJson(List.of(annotated));
        assertTrue(json.contains("\"cvssScore\": 9.8"));
        assertTrue(json.contains("\"cweId\": \"CWE-79\""));
        assertTrue(json.contains("\"cweEdition\": \""+cwe.edition()+"\""));
        assertTrue(json.contains("\"owaspEdition\": \"2021\""));
        String csv=IssueExport.toCsv(List.of(annotated));
        assertTrue(csv.contains("\"CWE-79\",\""+cwe.edition()+"\",\"A02\",\"2021\""));
        assertFalse(IssueExport.toJson(List.of(original)).contains("cvssScore"));
        assertThrows(IllegalArgumentException.class,() -> new FindingClassification(null,null,
                new ClassificationCatalog.Category("2024","A02","fake")));
    }
}
