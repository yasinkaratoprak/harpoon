package com.harpoon;

import com.harpoon.core.SessionRule;
import com.harpoon.core.SessionRule.InjectTarget;
import com.harpoon.core.SessionRule.TriggerType;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionRuleTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String s(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    @Test
    void matchesHostExactMatch() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.matchesHost("example.com"));
        assertTrue(rule.matchesHost("EXAMPLE.COM"));
        assertFalse(rule.matchesHost("other.com"));
    }

    @Test
    void matchesHostBarePatternDoesNotFalsePositiveOnSuffix() {
        // "example.com" deseni "notexample.com" gibi host'lara yanlışlıkla uymamalı (çıplak
        // endsWith ile eskiden oluşan bir yanlış-pozitif).
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertFalse(rule.matchesHost("notexample.com"));
        assertFalse(rule.matchesHost("evil-example.com"));
    }

    @Test
    void matchesHostSuffixMatch() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", ".example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.matchesHost("api.example.com"));
        assertTrue(rule.matchesHost("v1.api.example.com"));
        assertFalse(rule.matchesHost("example.com"));
    }

    @Test
    void matchesHostEmptyPatternMatchesNothing() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertFalse(rule.matchesHost("example.com"));
        assertFalse(rule.matchesHost(""));
    }

    @Test
    void matchesHostNullHostMatchesNothing() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertFalse(rule.matchesHost(null));
    }

    @Test
    void triggersAlwaysIsAlwaysTrue() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        byte[] response = b("HTTP/1.1 401 Unauthorized\r\n\r\n");
        assertTrue(rule.triggers(response));
    }

    @Test
    void triggersStatusCodeMatches() {
        SessionRule rule = new SessionRule(true, TriggerType.STATUS_CODE, "401", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.triggers(b("HTTP/1.1 401 Unauthorized\r\n\r\n")));
        assertFalse(rule.triggers(b("HTTP/1.1 200 OK\r\n\r\n")));
    }

    @Test
    void triggersResponseContentMatches() {
        SessionRule rule = new SessionRule(true, TriggerType.RESPONSE_CONTENT, "session expired",
                "example.com", "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.triggers(b("HTTP/1.1 200 OK\r\n\r\nYour session expired")));
        assertFalse(rule.triggers(b("HTTP/1.1 200 OK\r\n\r\nSession valid")));
    }

    @Test
    void triggersNullResponseIsFalse() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertFalse(rule.triggers(null));
    }

    @Test
    void injectHeaderAddsNewHeader() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "X-Token");
        byte[] request = b("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        byte[] result = rule.inject(request, "abc123");
        String resultStr = s(result);
        assertTrue(resultStr.contains("X-Token: abc123"));
    }

    @Test
    void injectHeaderReplacesExistingHeader() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        byte[] request = b("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer old\r\n\r\n");
        byte[] result = rule.inject(request, "Bearer new");
        String resultStr = s(result);
        assertTrue(resultStr.contains("Authorization: Bearer new"));
        assertFalse(resultStr.contains("Bearer old"));
    }

    @Test
    void injectCookieAddsNewCookie() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.COOKIE, "sessionid");
        byte[] request = b("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        byte[] result = rule.inject(request, "xyz789");
        String resultStr = s(result);
        assertTrue(resultStr.contains("Cookie: sessionid=xyz789"));
    }

    @Test
    void injectCookieReplacesExistingCookie() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.COOKIE, "sessionid");
        byte[] request = b("GET / HTTP/1.1\r\nHost: example.com\r\nCookie: sessionid=old; other=value\r\n\r\n");
        byte[] result = rule.inject(request, "new");
        String resultStr = s(result);
        assertTrue(resultStr.contains("sessionid=new"));
        assertTrue(resultStr.contains("other=value"));
        assertFalse(resultStr.contains("sessionid=old"));
    }

    @Test
    void injectBodyParameterAddsNewParam() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.BODY_PARAMETER, "token");
        byte[] request = b("POST / HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&pass=secret");
        byte[] result = rule.inject(request, "mytoken");
        String resultStr = s(result);
        assertTrue(resultStr.contains("token="));
    }

    @Test
    void injectBodyParameterReplacesExistingParam() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.BODY_PARAMETER, "token");
        byte[] request = b("POST / HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&token=old&pass=secret");
        byte[] result = rule.inject(request, "new");
        String resultStr = s(result);
        assertTrue(resultStr.contains("token=new"));
        assertFalse(resultStr.contains("token=old"));
    }

    @Test
    void injectWithNullValueUsesEmptyString() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "X-Token");
        byte[] request = b("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        byte[] result = rule.inject(request, null);
        String resultStr = s(result);
        assertTrue(resultStr.contains("X-Token:"));
    }

    @Test
    void injectReturnsOriginalOnException() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "X-Token");
        byte[] request = null;
        byte[] result = rule.inject(request, "value");
        assertEquals(request, result);
    }

    @Test
    void setEnabledTogglesBehavior() {
        SessionRule rule = new SessionRule(true, TriggerType.ALWAYS, "", "example.com",
                "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.isEnabled());
        rule.setEnabled(false);
        assertFalse(rule.isEnabled());
        rule.setEnabled(true);
        assertTrue(rule.isEnabled());
    }

    @Test
    void gettersReturnConstructorValues() {
        SessionRule rule = new SessionRule(true, TriggerType.STATUS_CODE, "403", "api.example.com",
                "loginMacro", "csrf_token", InjectTarget.COOKIE, "X-CSRF");
        assertTrue(rule.isEnabled());
        assertEquals(TriggerType.STATUS_CODE, rule.triggerType());
        assertEquals("403", rule.triggerParam());
        assertEquals("api.example.com", rule.hostPattern());
        assertEquals("loginMacro", rule.macroName());
        assertEquals("csrf_token", rule.extractedVariableName());
        assertEquals(InjectTarget.COOKIE, rule.injectTarget());
        assertEquals("X-CSRF", rule.injectName());
    }

    @Test
    void triggerResponseContentIsCaseInsensitive() {
        SessionRule rule = new SessionRule(true, TriggerType.RESPONSE_CONTENT, "SESSION EXPIRED",
                "example.com", "macro1", "token", InjectTarget.HEADER, "Authorization");
        assertTrue(rule.triggers(b("HTTP/1.1 200 OK\r\n\r\nYour session expired")));
    }
}
