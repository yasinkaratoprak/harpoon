package com.harpoon;

import com.harpoon.core.AttackType;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.LegacyNames;
import com.harpoon.core.PayloadTransform;
import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRules;
import com.harpoon.core.SessionRule;
import com.harpoon.core.Severity;
import com.harpoon.core.action.ActionScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Data written by builds that used the old tool and constant names must keep loading. */
class LegacyNamesTest {

    @TempDir
    Path project;

    @Test
    void anAttackFileSavedUnderTheOldNamesLoadsWithTheNewOnes() throws Exception {
        var current = new FuzzerAttackDefinition("GET /?q=§a§ HTTP/1.1\r\nHost: h\r\n\r\n",
                StandardCharsets.UTF_8, "h", 80, false, AttackType.CARTESIAN, List.of(),
                List.of(new PayloadTransform(PayloadTransform.Type.ADD_PREFIX, "x"),
                        new PayloadTransform(PayloadTransform.Type.UPPERCASE, "")),
                3, false, "", "Match");
        Path file = project.resolve("old.attack");
        current.save(file);
        String text = Files.readString(file, StandardCharsets.US_ASCII)
                .replace("harpoon-fuzzer-attack-v2", "harpoon-intruder-attack-v2")
                .replace("=CARTESIAN", "=CLUSTER_BOMB")
                .replace("=ADD_PREFIX", "=ON_EK_EKLE")
                .replace("=UPPERCASE", "=BUYUK_HARF");
        assertTrue(text.contains("harpoon-intruder-attack-v2") && text.contains("CLUSTER_BOMB")
                && text.contains("ON_EK_EKLE") && text.contains("BUYUK_HARF"), text);
        Files.writeString(file, text, StandardCharsets.US_ASCII);

        FuzzerAttackDefinition loaded = FuzzerAttackDefinition.load(file);

        assertEquals(current, loaded);
        assertEquals(AttackType.CARTESIAN, loaded.attackType());
    }

    @Test
    void everyOldAttackTypeMapsToItsNewName() {
        assertEquals("SINGLE", LegacyNames.attackType("SNIPER"));
        assertEquals("UNIFORM", LegacyNames.attackType("BATTERING_RAM"));
        assertEquals("PARALLEL", LegacyNames.attackType("PITCHFORK"));
        assertEquals("CARTESIAN", LegacyNames.attackType("CLUSTER_BOMB"));
        assertEquals("SINGLE", LegacyNames.attackType("SINGLE"));
        for (AttackType t : AttackType.values()) {
            assertEquals(t.name(), LegacyNames.attackType(t.name()));
        }
    }

    @Test
    void oldProjectFilesAreRenamedOnceAndNeverOverwriteNewOnes() throws Exception {
        Files.writeString(project.resolve("repeater.db"), "old-db");
        Files.writeString(project.resolve("repeater.db-wal"), "old-wal");
        Files.writeString(project.resolve("organizer.txt"), "old-notes");
        Files.writeString(project.resolve("notebook.txt"), "new-notes");

        LegacyNames.migrateProjectFiles(project);

        assertEquals("old-db", Files.readString(project.resolve("requester.db")));
        assertEquals("old-wal", Files.readString(project.resolve("requester.db-wal")));
        assertFalse(Files.exists(project.resolve("repeater.db")));
        assertEquals("new-notes", Files.readString(project.resolve("notebook.txt")), "an existing new file wins");
        assertTrue(Files.exists(project.resolve("organizer.txt")), "the old file is left alone, not deleted");

        LegacyNames.migrateProjectFiles(project);   // idempotent
        assertEquals("old-db", Files.readString(project.resolve("requester.db")));
        LegacyNames.migrateProjectFiles(null);      // temporary sessions have no folder
    }

    @Test
    void aRewriteRuleSavedWithTheOldTargetNameKeepsItsDirection() throws Exception {
        Path file = project.resolve("rewrite.txt");
        Files.writeString(file, "true\tYANIT\tfoo\tbar\ntrue\tISTEK\tbaz\tqux\n", StandardCharsets.UTF_8);

        List<RewriteRule> rules = RewriteRules.loadOrCreate(file).rules();

        assertEquals(2, rules.size());
        assertEquals(RewriteRule.Target.RESPONSE, rules.get(0).target());
        assertEquals(RewriteRule.Target.REQUEST, rules.get(1).target());
    }

    @Test
    void oldEnumConstantNamesTranslate() {
        assertEquals("HIGH", LegacyNames.enumConstant(Severity.class, "YUKSEK"));
        assertEquals("MEDIUM", LegacyNames.enumConstant(Severity.class, "ORTA"));
        assertEquals("LOW", LegacyNames.enumConstant(Severity.class, "DUSUK"));
        assertEquals("INFO", LegacyNames.enumConstant(Severity.class, "BILGI"));
        assertEquals("ALWAYS", LegacyNames.enumConstant(SessionRule.TriggerType.class, "HER_ZAMAN"));
        assertEquals("STATUS_CODE", LegacyNames.enumConstant(SessionRule.TriggerType.class, "DURUM_KODU"));
        assertEquals("RESPONSE_CONTENT", LegacyNames.enumConstant(SessionRule.TriggerType.class, "YANIT_ICERIK"));
        assertEquals("BODY_PARAMETER", LegacyNames.enumConstant(SessionRule.InjectTarget.class, "GOVDE_PARAMETRESI"));
        assertEquals("LOWERCASE", LegacyNames.enumConstant(PayloadTransform.Type.class, "KUCUK_HARF"));
        assertEquals("HIGH", LegacyNames.enumConstant(Severity.class, "HIGH"), "current names pass through");
        assertNull(LegacyNames.enumConstant(Severity.class, null));
    }

    @Test
    void oldActionNamesScopesTagKindsAndLayoutKeysStillResolve() {
        assertEquals("CREATE_REQUESTER_TAB", LegacyNames.actionType("create_repeater_tab"));
        assertEquals("RUN_FUZZER", LegacyNames.actionType(" RUN_INTRUDER "));
        assertEquals(ActionScope.REQUESTER_WRITE, ActionScope.byId("repeater:write"));
        assertEquals(ActionScope.REQUESTER_WRITE, ActionScope.byId("requester:write"));
        assertEquals("NOTEBOOK", LegacyNames.tagKind("ORGANIZER"));
        assertEquals("Requester", LegacyNames.tabKey("Repeater"));
        assertEquals("TokenAnalyzerTab", LegacyNames.tabKey("SequencerTab"));
        assertEquals("MatchReplaceTab", LegacyNames.legacyTabKey("RewriteRulesTab"));
        assertNull(LegacyNames.legacyTabKey("HistoryTab"));
    }
}
