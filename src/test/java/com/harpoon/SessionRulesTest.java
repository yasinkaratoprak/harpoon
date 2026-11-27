package com.harpoon;

import com.harpoon.core.Macro;
import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRule.InjectTarget;
import com.harpoon.core.SessionRule.TriggerType;
import com.harpoon.core.SessionRules;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionRulesTest {

    @Test
    void emptySessionRulesHasNoRulesOrMacros() {
        SessionRules sr = new SessionRules();
        assertTrue(sr.rules().isEmpty());
        assertTrue(sr.macros().isEmpty());
    }

    @Test
    void addRuleAndRetrieveIt() {
        SessionRules sr = new SessionRules();
        SessionRule rule = new SessionRule(true, TriggerType.STATUS_CODE, "401", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(rule);
        assertEquals(1, sr.rules().size());
        assertTrue(sr.rules().contains(rule));
    }

    @Test
    void removeRuleWorks() {
        SessionRules sr = new SessionRules();
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(rule);
        assertEquals(1, sr.rules().size());
        sr.remove(rule);
        assertEquals(0, sr.rules().size());
    }

    @Test
    void addMacroAndRetrieveIt() {
        SessionRules sr = new SessionRules();
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n", "token=([a-z0-9]+)", "token")
        );
        Macro macro = new Macro("login", steps);
        sr.add(macro);
        assertEquals(1, sr.macros().size());
        assertTrue(sr.macros().contains(macro));
    }

    @Test
    void removeMacroWorks() {
        SessionRules sr = new SessionRules();
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n", "token=([a-z0-9]+)", "token")
        );
        Macro macro = new Macro("login", steps);
        sr.add(macro);
        assertEquals(1, sr.macros().size());
        sr.remove(macro);
        assertEquals(0, sr.macros().size());
    }

    @Test
    void findMacroByName() {
        SessionRules sr = new SessionRules();
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, "token")
        );
        Macro macro = new Macro("mymacro", steps);
        sr.add(macro);
        assertTrue(sr.findMacro("mymacro").isPresent());
        assertEquals("mymacro", sr.findMacro("mymacro").get().name());
        assertFalse(sr.findMacro("other").isPresent());
    }

    @Test
    void findMacroReturnsEmptyForNull() {
        SessionRules sr = new SessionRules();
        assertFalse(sr.findMacro(null).isPresent());
    }

    @Test
    void saveAndLoadRoundTripRules(@TempDir Path dir) {
        Path file = dir.resolve("rules.txt");
        SessionRules sr = new SessionRules();
        SessionRule r1 = new SessionRule(true, TriggerType.STATUS_CODE, "401", "api.example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        SessionRule r2 = new SessionRule(false, TriggerType.RESPONSE_CONTENT, "expired", "example.com",
                "refresh", "new_token", InjectTarget.COOKIE, "sessionid");
        sr.add(r1);
        sr.add(r2);
        sr.save(file);

        SessionRules loaded = SessionRules.loadOrCreate(file);
        assertEquals(2, loaded.rules().size());
        assertEquals(1, loaded.rules().stream().filter(SessionRule::isEnabled).count());
    }

    @Test
    void saveAndLoadRoundTripMacros(@TempDir Path dir) {
        Path file = dir.resolve("rules.txt");
        SessionRules sr = new SessionRules();
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET /login HTTP/1.1\r\n\r\n", "token=([a-z0-9]+)", "token"),
                new Macro.Step("POST /auth HTTP/1.1\r\n\r\ntoken={{token}}", null, null)
        );
        Macro macro = new Macro("login_flow", steps);
        sr.add(macro);
        sr.save(file);

        SessionRules loaded = SessionRules.loadOrCreate(file);
        assertEquals(1, loaded.macros().size());
        assertEquals("login_flow", loaded.macros().get(0).name());
        assertEquals(2, loaded.macros().get(0).steps().size());
    }

    @Test
    void loadOrCreateReturnsEmptyWhenFileMissing(@TempDir Path dir) {
        SessionRules loaded = SessionRules.loadOrCreate(dir.resolve("yok.txt"));
        assertTrue(loaded.rules().isEmpty());
        assertTrue(loaded.macros().isEmpty());
    }

    @Test
    void onChangeHookFiresOnAddRule() {
        SessionRules sr = new SessionRules();
        AtomicInteger calls = new AtomicInteger();
        sr.onChange(calls::incrementAndGet);
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(rule);
        assertEquals(1, calls.get());
    }

    @Test
    void onChangeHookFiresOnRemoveRule() {
        SessionRules sr = new SessionRules();
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(rule);
        AtomicInteger calls = new AtomicInteger();
        sr.onChange(calls::incrementAndGet);
        sr.remove(rule);
        assertEquals(1, calls.get());
    }

    @Test
    void onChangeHookFiresOnAddMacro() {
        SessionRules sr = new SessionRules();
        AtomicInteger calls = new AtomicInteger();
        sr.onChange(calls::incrementAndGet);
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, "token")
        );
        Macro macro = new Macro("test", steps);
        sr.add(macro);
        assertEquals(1, calls.get());
    }

    @Test
    void onChangeHookFiresOnRemoveMacro() {
        SessionRules sr = new SessionRules();
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, "token")
        );
        Macro macro = new Macro("test", steps);
        sr.add(macro);
        AtomicInteger calls = new AtomicInteger();
        sr.onChange(calls::incrementAndGet);
        sr.remove(macro);
        assertEquals(1, calls.get());
    }

    @Test
    void addNullRuleIgnored() {
        SessionRules sr = new SessionRules();
        sr.add((SessionRule) null);
        assertTrue(sr.rules().isEmpty());
    }

    @Test
    void addNullMacroIgnored() {
        SessionRules sr = new SessionRules();
        sr.add((Macro) null);
        assertTrue(sr.macros().isEmpty());
    }

    @Test
    void rulesAndMacrosReturnImmutableCopies() {
        SessionRules sr = new SessionRules();
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(rule);

        List<SessionRule> rules1 = sr.rules();
        List<SessionRule> rules2 = sr.rules();
        assertFalse(rules1 == rules2);
        assertEquals(rules1, rules2);
    }

    @Test
    void saveAndLoadPreservesEnabledFlag(@TempDir Path dir) {
        Path file = dir.resolve("rules.txt");
        SessionRules sr = new SessionRules();
        SessionRule enabled = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        SessionRule disabled = new SessionRule(false, TriggerType.ALWAYS, "", "other.com",
                "login", "token", InjectTarget.HEADER, "Authorization");
        sr.add(enabled);
        sr.add(disabled);
        sr.save(file);

        SessionRules loaded = SessionRules.loadOrCreate(file);
        assertEquals(1, loaded.rules().stream().filter(SessionRule::isEnabled).count());
        assertEquals(1, loaded.rules().stream().filter(r -> !r.isEnabled()).count());
    }

    @Test
    void saveAndLoadHandlesSpecialCharactersInStrings(@TempDir Path dir) {
        Path file = dir.resolve("rules.txt");
        SessionRules sr = new SessionRules();
        SessionRule rule = new SessionRule(true, TriggerType.RESPONSE_CONTENT, "line1\nline2\ttab",
                "api.example.com", "login", "token\nvalue", InjectTarget.HEADER, "X-Header");
        sr.add(rule);
        sr.save(file);

        SessionRules loaded = SessionRules.loadOrCreate(file);
        assertEquals(1, loaded.rules().size());
        SessionRule loaded_rule = loaded.rules().get(0);
        assertTrue(loaded_rule.triggerParam().contains("\n"));
        assertTrue(loaded_rule.extractedVariableName().contains("\n"));
    }
}
