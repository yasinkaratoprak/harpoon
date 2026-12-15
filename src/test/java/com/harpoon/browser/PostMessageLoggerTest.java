package com.harpoon.browser;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Assumptions;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class PostMessageLoggerTest {
    @Test void messageFixtureIsBoundedAndInvalidJsonCannotBeReplayed() {
        String huge = "x".repeat(PostMessageLogger.MAX_PAYLOAD + 10);
        PostMessageLogger.Message m = PostMessageLogger.decode(Json.write(Map.of("direction", "received", "origin", "https://sender.example", "targetOrigin", "", "payload", huge, "stack", "trace", "replayable", true)));
        assertEquals(PostMessageLogger.MAX_PAYLOAD, m.payload().length());
        assertFalse(m.replayable());
        assertNull(PostMessageLogger.decode("{\"direction\":\"other\"}"));
        var valid = PostMessageLogger.decode(Json.write(Map.of("direction", "sent", "payload", "{\"hello\":\"world\"}", "replayable", true)));
        assertTrue(valid.replayable());
    }

    @Test void replayPassesHostileTextOnlyAsCdpArguments() {
        String hostile = "\" ); window.pwned=true; // </script> \u2028";
        Map<String, Object> params = PostMessageLogger.replayArguments("object", "https://example.test", hostile, "*");
        assertFalse(params.get("functionDeclaration").toString().contains(hostile));
        JsonNode wire = Json.parse(Json.write(params));
        assertEquals(hostile, wire.path("arguments").get(1).path("value").asText());
        assertEquals("*", wire.path("arguments").get(2).path("value").asText());
    }

    @Test void shimSerializesAndCapsActualMessages() throws Exception {
        try { new ProcessBuilder("node", "--version").start().waitFor(); }
        catch (java.io.IOException e) { Assumptions.abort("Node is unavailable for JavaScript fixture"); }
        String harness = "let output=[];globalThis.window=globalThis;window.top=window;globalThis.location={origin:'https://example.test'};"
                + "window.addEventListener=(k,f)=>globalThis.receiver=f;window.removeEventListener=()=>{};window.postMessage=()=>{};"
                + "globalThis.binding=s=>output.push(JSON.parse(s));" + PostMessageLogger.shim("binding", "https://example.test")
                + ";window.postMessage({x:'hello'},'*');receiver({origin:'https://other.test',data:'x'.repeat(9000)});"
                + "let a={};a.self=a;window.postMessage(a,'/');console.log(JSON.stringify(output));";
        // The script goes in on stdin: on Windows a long quoted -e argument is mangled by the command line parser.
        Process p = new ProcessBuilder("node", "-").redirectErrorStream(true).start();
        try (var in = p.getOutputStream()) { in.write(harness.getBytes(StandardCharsets.UTF_8)); }
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, p.waitFor(), output);
        JsonNode result = Json.parse(output);
        assertEquals("{\"x\":\"hello\"}", result.get(0).path("payload").asText());
        assertTrue(result.get(0).path("replayable").asBoolean());
        assertEquals(PostMessageLogger.MAX_PAYLOAD, result.get(1).path("payload").asText().length());
        assertFalse(result.get(1).path("replayable").asBoolean());
        assertEquals("[unserializable]", result.get(2).path("payload").asText());
    }
}
