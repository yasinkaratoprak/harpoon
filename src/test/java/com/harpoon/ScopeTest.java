package com.harpoon;

import com.harpoon.core.Scope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScopeTest {

    @Test
    void emptyScopeContainsNothing() {
        Scope s = new Scope();
        assertTrue(s.isEmpty());
        assertFalse(s.contains("example.com"));
    }

    @Test
    void rootRuleMatchesRootAndSubdomains() {
        Scope s = new Scope();
        s.add("example.com");
        assertTrue(s.contains("example.com"));
        assertTrue(s.contains("api.example.com"));
        assertTrue(s.contains("a.b.example.com"));
        assertFalse(s.contains("notexample.com"));
        assertFalse(s.contains("example.com.evil.com"));
    }

    @Test
    void dotRuleMatchesOnlySubdomains() {
        Scope s = new Scope();
        s.add(".example.com");
        assertFalse(s.contains("example.com"));
        assertTrue(s.contains("api.example.com"));
    }

    @Test
    void caseInsensitiveAndTrimmed() {
        Scope s = new Scope();
        s.add("  Example.COM  ");
        assertTrue(s.contains("API.Example.com"));
    }

    @Test
    void addIsIdempotentAndRemoveWorks() {
        Scope s = new Scope();
        s.add("example.com");
        s.add("example.com");
        assertTrue(s.rules().size() == 1);
        s.remove("example.com");
        assertTrue(s.isEmpty());
    }

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) {
        Path file = dir.resolve("scope.txt");
        Scope s = new Scope();
        s.add("example.com");
        s.add(".internal.test");
        s.save(file);

        Scope loaded = Scope.loadOrCreate(file);
        assertEquals(2, loaded.rules().size());
        assertTrue(loaded.contains("api.example.com"));
        assertTrue(loaded.contains("x.internal.test"));
    }

    @Test
    void loadOrCreateReturnsEmptyScopeWhenFileMissing(@TempDir Path dir) {
        Scope loaded = Scope.loadOrCreate(dir.resolve("yok.txt"));
        assertTrue(loaded.isEmpty());
    }

    @Test
    void onChangeHookFiresOnAddAndRemove() {
        Scope s = new Scope();
        AtomicInteger calls = new AtomicInteger();
        s.onChange(calls::incrementAndGet);
        s.add("example.com");
        s.add("example.com"); // zaten var, tetiklememeli
        s.remove("example.com");
        assertEquals(2, calls.get());
    }

    @Test
    void wildcardSubdomainRuleMatchesSubdomainsOnly() {
        Scope s = new Scope();
        s.add("*.example.com");
        assertFalse(s.contains("example.com"));
        assertTrue(s.contains("api.example.com"));
        assertTrue(s.contains("sub.api.example.com"));
        s.remove("*.example.com");
        assertTrue(s.isEmpty());
    }

    @Test
    void ipv4CidrAndPartialNumericSuffixProtection() {
        Scope s = new Scope();
        s.add("10.0.0.0/24");
        s.add("0.0.1"); // partial numeric suffix must NOT match IPv4 addresses like 192.168.0.0.1 / 127.0.0.1

        assertTrue(s.contains("10.0.0.1"));
        assertTrue(s.contains("10.0.0.254"));
        assertFalse(s.contains("10.0.1.1"));
        assertFalse(s.contains("127.0.0.1"), "partial numeric suffix rule must not match an IPv4 literal");

        s.add("127.0.0.1");
        assertTrue(s.contains("127.0.0.1"));
    }

    @Test
    void transientRulesDoNotPersistUnlessExplicitlyAdded(@TempDir Path dir) {
        Path file = dir.resolve("scope.txt");
        Scope s = new Scope();
        AtomicInteger calls = new AtomicInteger();
        s.onChange(calls::incrementAndGet);

        s.addTransient("example.com");
        assertTrue(s.contains("api.example.com"));
        assertEquals(0, calls.get());

        s.save(file);
        Scope reloaded = Scope.loadOrCreate(file);
        assertTrue(reloaded.isEmpty(), "transient sample rule must not leak into scope.txt");

        // Explicit user add promotes transient rule to persistent
        s.add("example.com");
        assertEquals(1, calls.get());
        s.save(file);
        Scope promoted = Scope.loadOrCreate(file);
        assertTrue(promoted.contains("example.com"));
    }

    @Test
    void matchingDoesNotDependOnTheDefaultLocale() {
        java.util.Locale before = java.util.Locale.getDefault();
        java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
        try {
            // In a Turkish locale "ADMIN".toLowerCase() is "admın" (dotless i), which matched nothing.
            Scope s = new Scope();
            s.add("ADMIN.Example.com");
            assertTrue(s.contains("admin.example.com"), "an upper-case rule must match the lower-case host");
            assertTrue(s.contains("API.ADMIN.EXAMPLE.COM"));
            assertEquals(java.util.List.of("admin.example.com"), s.rules());
        } finally {
            java.util.Locale.setDefault(before);
        }
    }

    @Test
    void aTrailingRootDotIsTheSameHost() {
        Scope s = new Scope();
        s.add("example.com");
        assertTrue(s.contains("example.com."));
        assertTrue(s.contains("api.example.com."));
        assertFalse(s.contains("example.org."));
    }

    @Test
    void aBracketedIpv6RuleWithAPortIsNotAnotherAddress() {
        for (String bad : new String[] {"[2001:db8::1]:8080", "[::1]:443", "[10.0.0.1]5", "[[::1]]"}) {
            assertFalse(Scope.isValidRule(bad), bad);
            assertFalse(Scope.isAddressRule(bad), bad);
        }
        Scope s = new Scope();
        s.add("[2001:db8::1]:8080");
        s.add("[10.0.0.1]5");
        assertFalse(s.contains("2001:db8::1:8080"));
        assertFalse(s.contains("10.0.0.15"));
        s.add("[2001:db8::1]");
        s.add("[2001:db9::]/32");
        assertTrue(s.contains("2001:db8::1"));
        assertTrue(s.contains("2001:db9::7"));
    }

    @Test
    void aRuleThatCanNeverMatchBecauseOfItsRootDotIsReportedAsInvalid() {
        for (String bad : new String[] {"example.com.", "*.example.com.", "localhost.", "10.0.0.1."}) {
            assertFalse(Scope.isValidRule(bad), bad);
        }
        assertTrue(Scope.isValidRule("example.com"));
    }
}
