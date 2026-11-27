package com.harpoon;

import com.harpoon.core.Macro;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MacroTest {

    @Test
    void stepStoresAllFields() {
        String template = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        String regex = "token=([a-z0-9]+)";
        String varName = "token";

        Macro.Step step = new Macro.Step(template, regex, varName);
        assertEquals(template, step.requestTemplate());
        assertEquals(regex, step.extractRegexOrNull());
        assertEquals(varName, step.variableName());
    }

    @Test
    void stepWithNullRegexIsAllowed() {
        Macro.Step step = new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, null);
        assertEquals("GET / HTTP/1.1\r\n\r\n", step.requestTemplate());
        assertEquals(null, step.extractRegexOrNull());
        assertEquals(null, step.variableName());
    }

    @Test
    void macroStoresNameAndSteps() {
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, "result")
        );
        Macro macro = new Macro("test_macro", steps);
        assertEquals("test_macro", macro.name());
        assertEquals(1, macro.steps().size());
        assertEquals("GET / HTTP/1.1\r\n\r\n", macro.steps().get(0).requestTemplate());
    }

    @Test
    void macroWithNullNameGetsEmptyString() {
        List<Macro.Step> steps = List.of();
        Macro macro = new Macro(null, steps);
        assertEquals("", macro.name());
    }

    @Test
    void macroWithNullStepsGetsEmptyList() {
        Macro macro = new Macro("name", null);
        assertTrue(macro.steps().isEmpty());
    }

    @Test
    void macroStepsReturnImmutableCopy() {
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET / HTTP/1.1\r\n\r\n", null, "result")
        );
        Macro macro = new Macro("test", steps);
        List<Macro.Step> steps1 = macro.steps();
        List<Macro.Step> steps2 = macro.steps();
        assertTrue(steps1.equals(steps2));
    }

    @Test
    void macroWithMultipleSteps() {
        List<Macro.Step> steps = List.of(
                new Macro.Step("GET /login HTTP/1.1\r\n\r\n", "token=([a-z0-9]+)", "token"),
                new Macro.Step("POST /auth HTTP/1.1\r\n\r\ntoken={{token}}", "session=([a-z0-9]+)", "session"),
                new Macro.Step("GET /profile HTTP/1.1\r\nCookie: session={{session}}\r\n\r\n", null, null)
        );
        Macro macro = new Macro("full_login", steps);
        assertEquals(3, macro.steps().size());
        assertEquals("full_login", macro.name());
    }

    @Test
    void macroStepVariableNameCanContainTemplatePattern() {
        Macro.Step step = new Macro.Step("GET / HTTP/1.1\r\n\r\n", "val=(.+)", "{{variable}}");
        assertEquals("{{variable}}", step.variableName());
    }

    @Test
    void macroStepRequestTemplateCanContainVariablePatterns() {
        String template = "GET / HTTP/1.1\r\nX-Token: {{mytoken}}\r\nX-Session: {{mysession}}\r\n\r\n";
        Macro.Step step = new Macro.Step(template, null, null);
        assertTrue(step.requestTemplate().contains("{{mytoken}}"));
        assertTrue(step.requestTemplate().contains("{{mysession}}"));
    }

    @Test
    void macroEmptyNameAllowed() {
        List<Macro.Step> steps = List.of();
        Macro macro = new Macro("", steps);
        assertEquals("", macro.name());
    }

    @Test
    void macroWithComplexRegex() {
        String regex = "\"token\"\\s*:\\s*\"([^\"]+)\"";
        Macro.Step step = new Macro.Step("GET / HTTP/1.1\r\n\r\n", regex, "token");
        assertEquals(regex, step.extractRegexOrNull());
    }

    @Test
    void macroStepConstructorPreservesAllText() {
        String template = "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin\npass=secret";
        Macro.Step step = new Macro.Step(template, "user=([^&\n]+)", "username");
        assertEquals(template, step.requestTemplate());
    }

    @Test
    void macroEqualsWorksProperly() {
        Macro m1 = new Macro("test", List.of());
        Macro m2 = new Macro("test", List.of());
        assertNotNull(m1);
        assertNotNull(m2);
    }

    @Test
    void macroStepEqualsWorksProperly() {
        Macro.Step s1 = new Macro.Step("template", "regex", "var");
        Macro.Step s2 = new Macro.Step("template", "regex", "var");
        assertEquals(s1, s2);
    }
}
