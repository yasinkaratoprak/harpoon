package com.harpoon;

import com.harpoon.core.UpstreamProxyConfig;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** UpstreamProxyConfig'in saf değer-nesnesi davranışını doğrular (canlı bir proxy gerekmez). */
class UpstreamProxyConfigTest {

    @Test
    void noneIsDisabledAndIsTheDefault() {
        UpstreamProxyConfig none = UpstreamProxyConfig.none();
        assertEquals(UpstreamProxyConfig.Mode.NONE, none.mode());
        assertFalse(none.isEnabled());
        assertFalse(none.hasCredentials());
    }

    @Test
    void httpModeIsEnabledAndCarriesHostAndPort() {
        UpstreamProxyConfig config = UpstreamProxyConfig.http("proxy.local", 8080, "", "");
        assertEquals(UpstreamProxyConfig.Mode.HTTP, config.mode());
        assertTrue(config.isEnabled());
        assertEquals("proxy.local", config.host());
        assertEquals(8080, config.port());
        assertFalse(config.hasCredentials());
    }

    @Test
    void socks5ModeIsEnabled() {
        UpstreamProxyConfig config = UpstreamProxyConfig.socks5("127.0.0.1", 9050, "", "");
        assertEquals(UpstreamProxyConfig.Mode.SOCKS5, config.mode());
        assertTrue(config.isEnabled());
    }

    @Test
    void credentialsRequireBothUsernameAndPassword() {
        assertTrue(UpstreamProxyConfig.http("h", 1, "user", "pass").hasCredentials());
        assertFalse(UpstreamProxyConfig.http("h", 1, "user", "").hasCredentials());
        assertFalse(UpstreamProxyConfig.http("h", 1, "", "pass").hasCredentials());
        assertFalse(UpstreamProxyConfig.http("h", 1, "", "").hasCredentials());
    }

    @Test
    void nullHostAndCredentialsAreNormalizedToEmptyStrings() {
        UpstreamProxyConfig config = UpstreamProxyConfig.http(null, 1, null, null);
        assertEquals("", config.host());
        assertEquals("", config.username());
        assertEquals("", config.password());
        assertFalse(config.hasCredentials());
    }
}
