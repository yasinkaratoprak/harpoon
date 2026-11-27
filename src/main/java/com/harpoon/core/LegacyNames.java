package com.harpoon.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * Names used by Harpoon 0.1.0 and earlier development builds for tools that have since been renamed
 * (Repeater → Requester, Intruder → Fuzzer, Sequencer → Token Analyzer, Comparer → Diff,
 * Organizer → Notebook, Match &amp; Replace → Rewrite Rules, and the attack types), and for enum constants
 * that used to have Turkish names (for example {@code Severity.YUKSEK} → {@link Severity#HIGH}).
 *
 * <p>Everything that reads a persisted name goes through here, so project folders, saved attack files,
 * CLI plans, action policies and window layouts written with the old names keep working. New data is
 * always written with the current names.
 */
public final class LegacyNames {
    private LegacyNames() {
    }

    /** Old attack-type constant → current {@link AttackType} constant. */
    private static final Map<String, String> ATTACK_TYPES = Map.of(
            "SNIPER", "SINGLE",
            "BATTERING_RAM", "UNIFORM",
            "PITCHFORK", "PARALLEL",
            "CLUSTER_BOMB", "CARTESIAN");

    /** Old action-type constant → current {@code ActionType} constant. */
    private static final Map<String, String> ACTION_TYPES = Map.of(
            "CREATE_REPEATER_TAB", "CREATE_REQUESTER_TAB",
            "RUN_INTRUDER", "RUN_FUZZER");

    /** Old action-scope id → current id. */
    private static final Map<String, String> ACTION_SCOPES = Map.of("repeater:write", "requester:write");

    /** Old tag-key kind → current {@code TagStore.Kind} constant. */
    private static final Map<String, String> TAG_KINDS = Map.of("ORGANIZER", "NOTEBOOK");

    /** Old saved-attack file format ids → the current id with the same layout. */
    private static final Map<String, String> ATTACK_FILE_FORMATS = Map.of(
            "harpoon-intruder-attack-v1", "harpoon-fuzzer-attack-v1",
            "harpoon-intruder-attack-v2", "harpoon-fuzzer-attack-v2");

    /** Old workspace-layout tab key → current key (plain tabs use their title, the rest their class name). */
    private static final Map<String, String> TAB_KEYS = Map.of(
            "Repeater", "Requester",
            "Intruder", "Fuzzer",
            "SequencerTab", "TokenAnalyzerTab",
            "ComparerTab", "DiffTab",
            "OrganizerTab", "NotebookTab",
            "MatchReplaceTab", "RewriteRulesTab");

    /**
     * Enum constants that were renamed from Turkish to English, keyed by the enum's simple name. They are
     * stored by name in findings.db, session.txt, rewrite.txt, saved attack files and user preferences.
     */
    private static final Map<String, Map<String, String>> ENUM_CONSTANTS = Map.of(
            "Severity", Map.of("YUKSEK", "HIGH", "ORTA", "MEDIUM", "DUSUK", "LOW", "BILGI", "INFO"),
            "TriggerType", Map.of("HER_ZAMAN", "ALWAYS", "DURUM_KODU", "STATUS_CODE", "YANIT_ICERIK", "RESPONSE_CONTENT"),
            "InjectTarget", Map.of("GOVDE_PARAMETRESI", "BODY_PARAMETER"),
            "Target", Map.of("ISTEK", "REQUEST", "YANIT", "RESPONSE"),
            "Type", Map.of("ON_EK_EKLE", "ADD_PREFIX", "SON_EK_EKLE", "ADD_SUFFIX",
                    "BUYUK_HARF", "UPPERCASE", "KUCUK_HARF", "LOWERCASE"),
            "Theme", Map.of("KOYU", "DARK", "ACIK", "LIGHT"));

    /** Old project file → current project file. */
    private static final Map<String, String> PROJECT_FILES = Map.of(
            "repeater.db", "requester.db",
            "organizer.txt", "notebook.txt");

    public static String attackType(String name) {
        return alias(ATTACK_TYPES, name);
    }

    public static String actionType(String name) {
        return name == null ? null : alias(ACTION_TYPES, name.trim().toUpperCase(java.util.Locale.ROOT));
    }

    public static String actionScope(String id) {
        return id == null ? null : alias(ACTION_SCOPES, id.trim().toLowerCase(java.util.Locale.ROOT));
    }

    public static String tagKind(String kind) {
        return alias(TAG_KINDS, kind);
    }

    public static String attackFileFormat(String format) {
        return alias(ATTACK_FILE_FORMATS, format);
    }

    /** The current name of a stored enum constant of {@code type} (an older Turkish name is translated). */
    public static String enumConstant(Class<?> type, String name) {
        if (type == null || name == null) {
            return name;
        }
        Map<String, String> aliases = ENUM_CONSTANTS.get(type.getSimpleName());
        return aliases == null ? name : aliases.getOrDefault(name, name);
    }

    public static String tabKey(String key) {
        return alias(TAB_KEYS, key);
    }

    /** The key an older build stored for a tab whose key is now {@code currentKey}, or {@code null}. */
    public static String legacyTabKey(String currentKey) {
        for (Map.Entry<String, String> e : TAB_KEYS.entrySet()) {
            if (e.getValue().equals(currentKey)) {
                return e.getKey();
            }
        }
        return null;
    }

    /**
     * Renames project files written by older builds (for example {@code repeater.db}) to their current
     * names, including SQLite {@code -wal}/{@code -shm} side files. A file is only moved when the new name
     * does not exist yet, so this is safe to call on every project open. Failures are left for the normal
     * open path to report: the store then simply starts empty under the new name.
     */
    public static void migrateProjectFiles(Path projectDir) {
        if (projectDir == null) {
            return;
        }
        for (Map.Entry<String, String> e : PROJECT_FILES.entrySet()) {
            for (String suffix : new String[]{"", "-wal", "-shm"}) {
                Path from = projectDir.resolve(e.getKey() + suffix);
                Path to = projectDir.resolve(e.getValue() + suffix);
                if (Files.exists(from) && !Files.exists(to)) {
                    try {
                        Files.move(from, to);
                    } catch (IOException ignored) {
                        // Best effort; see the method comment.
                    }
                }
            }
        }
    }

    private static String alias(Map<String, String> map, String name) {
        if (name == null) {
            return null;
        }
        return map.getOrDefault(name, name);
    }
}
