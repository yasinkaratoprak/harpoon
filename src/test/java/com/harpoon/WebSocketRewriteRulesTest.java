package com.harpoon;

import com.harpoon.core.RewriteRule;
import com.harpoon.core.RewriteRules;
import com.harpoon.core.WebSocketTunnel;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

class WebSocketRewriteRulesTest {
    @Test
    void clientFramesUseRequestRules() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, RewriteRule.Target.REQUEST, "token=old", "token=new"));
        byte[] payload = "token=old".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals("token=new".getBytes(StandardCharsets.UTF_8),
                WebSocketTunnel.applyFrameRewrite(rules, "C2S", payload));
    }

    @Test
    void serverFramesUseResponseRules() {
        RewriteRules rules = new RewriteRules();
        rules.add(new RewriteRule(true, RewriteRule.Target.RESPONSE, "debug", "redacted"));
        byte[] payload = "debug".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals("redacted".getBytes(StandardCharsets.UTF_8),
                WebSocketTunnel.applyFrameRewrite(rules, "S2C", payload));
    }

    @Test
    void noRulesKeepsOriginalBinaryPayload() {
        byte[] payload = {(byte) 0xff, 0, (byte) 0x80};
        assertSame(payload, WebSocketTunnel.applyFrameRewrite(new RewriteRules(), "C2S", payload));
    }
}
