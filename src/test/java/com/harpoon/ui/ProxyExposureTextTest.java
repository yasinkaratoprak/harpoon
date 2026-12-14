package com.harpoon.ui;

import com.harpoon.core.ProxyClientFilter;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** What the Settings tab says about where the proxy listens. */
class ProxyExposureTextTest {

    @Test
    void theStatusNamesLoopbackOrTheNetwork() {
        assertEquals("Proxy listening on 127.0.0.1:8080", SettingsTab.listeningText("127.0.0.1", 8080));
        assertEquals("Proxy listening on all network interfaces, port 8080", SettingsTab.listeningText("0.0.0.0", 8080));
    }

    @Test
    void theWarningGivesTheDeviceAddressesAndWhoMayConnect() {
        String text = SettingsTab.exposureWarning(8080, List.of("192.168.1.20", "10.0.0.5"),
                ProxyClientFilter.parse("192.168.1.0/24"));
        assertTrue(text.contains("192.168.1.20:8080, 10.0.0.5:8080"), text);
        assertTrue(text.contains("Only clients from 192.168.1.0/24"), text);
        assertTrue(text.contains(SettingsTab.LISTEN_LOCAL), text);
        assertTrue(SettingsTab.exposureWarning(8080, List.of(), ProxyClientFilter.PRIVATE_NETWORKS)
                .contains("this computer's network address"));
    }
}
