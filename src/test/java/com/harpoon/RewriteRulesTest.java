package com.harpoon;

import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRule.Target;
import com.harpoon.core.RewriteRules;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RewriteRulesTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static final byte[] REQ = b("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl\r\n\r\n");

    @Test
    void requestRuleChangesRequestButNotResponse() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "User-Agent: .*", "User-Agent: Harpoon"));
        assertEquals("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Harpoon\r\n\r\n", s(rules.applyRequest(REQ)));
        assertSame(REQ, rules.applyResponse(REQ));
    }

    @Test
    void disabledRuleIsNotApplied() {
        RewriteRules rules = new RewriteRules();
        RewriteRule r = new RewriteRule(false, Target.REQUEST, "curl", "x");
        rules.add(r);
        assertSame(REQ, rules.applyRequest(REQ));
        r.setEnabled(true);
        assertEquals(s(REQ).replace("curl", "x"), s(rules.applyRequest(REQ)));
    }

    @Test
    void invalidRegexIsSkippedWithoutException() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "([unclosed", "x"));
        rules.add(new RewriteRule(true, Target.REQUEST, "example", "test"));
        byte[] out = assertDoesNotThrow(() -> rules.applyRequest(REQ));
        assertEquals(s(REQ).replace("example", "test"), s(out));
    }

    @Test
    void multipleRulesApplyInOrder() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.RESPONSE, "foo", "bar"));
        rules.add(new RewriteRule(true, Target.RESPONSE, "bar", "baz"));
        byte[] res = b("HTTP/1.1 200 OK\r\n\r\nfoo bar");
        assertEquals("HTTP/1.1 200 OK\r\n\r\nbaz baz", s(rules.applyResponse(res)));
    }

    @Test
    void noRulesReturnsSameArrayAndBinaryBytesSurvive() {
        RewriteRules rules = new RewriteRules();
        byte[] bin = {(byte) 0xff, 0x00, (byte) 0x80, 'a'};
        assertSame(bin, rules.applyRequest(bin));
        rules.add(new RewriteRule(true, Target.REQUEST, "a", "b"));
        assertArrayEquals(new byte[]{(byte) 0xff, 0x00, (byte) 0x80, 'b'}, rules.applyRequest(bin));
    }

    @Test
    void removeWorks() {
        RewriteRules rules = new RewriteRules();
        RewriteRule r = new RewriteRule(true, Target.REQUEST, "curl", "x");
        rules.add(r);
        assertEquals(1, rules.rules().size());
        rules.remove(r);
        assertEquals(0, rules.rules().size());
    }

    @Test
    void saveAndLoadRoundTripPreservesSpecialCharacters(@TempDir Path dir) {
        Path file = dir.resolve("rewrite.txt");
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "a\tb\nc\\d", "x\ty\\z"));
        rules.add(new RewriteRule(false, Target.RESPONSE, "foo", "bar"));
        rules.save(file);

        RewriteRules loaded = RewriteRules.loadOrCreate(file);
        assertEquals(2, loaded.rules().size());
        RewriteRule r1 = loaded.rules().get(0);
        assertTrue(r1.isEnabled());
        assertEquals(Target.REQUEST, r1.target());
        assertEquals("a\tb\nc\\d", r1.matchRegex());
        assertEquals("x\ty\\z", r1.replacement());
        RewriteRule r2 = loaded.rules().get(1);
        assertFalse(r2.isEnabled());
        assertEquals(Target.RESPONSE, r2.target());
    }

    @Test
    void loadOrCreateReturnsEmptyWhenFileMissing(@TempDir Path dir) {
        RewriteRules loaded = RewriteRules.loadOrCreate(dir.resolve("yok.txt"));
        assertTrue(loaded.rules().isEmpty());
    }

    /**
     * Regresyon: alternasyon içeren quantifier'lı (ör. {@code (a|aa)+$}) bir desen, nokta
     * içermeyen uzun bir girdide Java'nın backtracking motorunu yığın taşmasına (ReDoS)
     * sürükleyebiliyordu ve bu, {@code apply()}'ın kendi "geçersiz/tehlikeli regex sessizce
     * atlanır" sözleşmesini atlayıp uncaught {@link StackOverflowError} olarak dışarı sızıyordu
     * (bkz. git geçmişindeki HATALAR.md, Alan 7, Critical/High). Artık bu durumda girdi değişmeden dönmeli.
     */
    @Test
    void catastrophicBacktrackingRegexIsSkippedInsteadOfThrowing() {
        RewriteRule rule = new RewriteRule(true, Target.REQUEST, "(a|aa)+$", "X");
        String adversarial = "a".repeat(4000) + "!";
        assertEquals(adversarial, assertDoesNotThrow(() -> rule.apply(adversarial)));
    }

    @Test
    void catastrophicBacktrackingRegexDoesNotCrashTheWholePipeline() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, Target.REQUEST, "(a|aa)+$", "X"));
        // Tehlikeli kuraldan SONRA eklenen zararsız bir kural, yine de uygulanmalı — tek bir kötü
        // regex, pipeline'daki diğer kuralları engellememeli.
        rules.add(new RewriteRule(true, Target.REQUEST, "Host: example.com", "Host: rewritten.example"));
        byte[] adversarial = b("GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: "
                + "a".repeat(4000) + "!\r\n\r\n");
        byte[] result = assertDoesNotThrow(() -> rules.applyRequest(adversarial));
        assertTrue(s(result).contains("Host: rewritten.example"));
    }
}
