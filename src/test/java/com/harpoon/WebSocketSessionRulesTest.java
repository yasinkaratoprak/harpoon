package com.harpoon;

import com.harpoon.core.SessionRule;
import com.harpoon.core.WebSocketSessionRules;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WebSocketSessionRulesTest {
    @Test
    void contentTriggerMatchesWebSocketPayloadButStatusDoesNot() {
        SessionRule content = new SessionRule(true, SessionRule.TriggerType.RESPONSE_CONTENT, "expired",
                "example.com", "refresh", "token", SessionRule.InjectTarget.HEADER, "Authorization");
        SessionRule status = new SessionRule(true, SessionRule.TriggerType.STATUS_CODE, "401",
                "example.com", "refresh", "token", SessionRule.InjectTarget.HEADER, "Authorization");
        byte[] payload = "session expired".getBytes(StandardCharsets.UTF_8);
        assertTrue(content.triggersWebSocketPayload(payload));
        assertFalse(status.triggersWebSocketPayload(payload));
    }

    @Test
    void cachedVariablesReplaceClientFramePlaceholdersWithoutChangingOtherBytes() {
        byte[] payload = "AUTH {{token}}".getBytes(StandardCharsets.ISO_8859_1);
        assertArrayEquals("AUTH fresh-value".getBytes(StandardCharsets.ISO_8859_1),
                WebSocketSessionRules.replaceVariables(payload, Map.of("token", "fresh-value")));
        assertSame(payload, WebSocketSessionRules.replaceVariables(payload, Map.of("other", "x")));
    }
}
