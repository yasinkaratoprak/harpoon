package com.harpoon;

import com.harpoon.core.HarpoonExtension;
import com.harpoon.core.ScriptCompiler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScriptCompilerTest {

    @Test
    void compileAndLoadSimpleExtension(@TempDir Path dir) throws Exception {
        Path javaFile = dir.resolve("SimpleExtension.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public class SimpleExtension implements HarpoonExtension {
                    @Override
                    public String name() {
                        return "Simple Extension";
                    }
                }
                """;
        java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8);

        HarpoonExtension ext = ScriptCompiler.compileAndLoad(javaFile);
        assertEquals("Simple Extension", ext.name());
    }

    @Test
    void compileAndLoadExtensionWithPackage(@TempDir Path dir) throws Exception {
        Path javaFile = dir.resolve("PackagedExtension.java");
        String source = """
                package com.test.ext;

                import com.harpoon.core.HarpoonExtension;

                public class PackagedExtension implements HarpoonExtension {
                    @Override
                    public String name() {
                        return "Packaged";
                    }
                }
                """;
        java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8);

        HarpoonExtension ext = ScriptCompiler.compileAndLoad(javaFile);
        assertEquals("Packaged", ext.name());
    }

    @Test
    void compileAndLoadExtensionWithOverriddenMethods(@TempDir Path dir) throws Exception {
        Path javaFile = dir.resolve("FullExtension.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;
                import java.nio.charset.StandardCharsets;

                public class FullExtension implements HarpoonExtension {
                    @Override
                    public byte[] onRequest(byte[] requestWire) {
                        String text = new String(requestWire, StandardCharsets.ISO_8859_1);
                        return ("MODIFIED: " + text).getBytes(StandardCharsets.ISO_8859_1);
                    }

                    @Override
                    public byte[] onResponse(byte[] responseWire) {
                        return responseWire;
                    }

                    @Override
                    public String name() {
                        return "Full Extension";
                    }
                }
                """;
        java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8);

        HarpoonExtension ext = ScriptCompiler.compileAndLoad(javaFile);
        assertEquals("Full Extension", ext.name());
        byte[] modified = ext.onRequest("test".getBytes(StandardCharsets.ISO_8859_1));
        assertTrue(new String(modified, StandardCharsets.ISO_8859_1).contains("MODIFIED"));
    }

    @Test
    void compileAndLoadFailsWithSyntaxError(@TempDir Path dir) {
        Path javaFile = dir.resolve("SyntaxError.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public class SyntaxError implements HarpoonExtension {
                    public String name() {
                        return "broken
                    }
                }
                """;
        assertDoesNotThrow(() -> java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> ScriptCompiler.compileAndLoad(javaFile));
        assertTrue(ex.getMessage().contains("compile"), "Should mention compilation failure");
    }

    @Test
    void compileAndLoadFailsWithNoExtensionClass(@TempDir Path dir) {
        Path javaFile = dir.resolve("NoExtension.java");
        String source = """
                public class NoExtension {
                    public String name() {
                        return "Not an extension";
                    }
                }
                """;
        assertDoesNotThrow(() -> java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> ScriptCompiler.compileAndLoad(javaFile));
        assertTrue(ex.getMessage().contains("No public class"), "Should mention missing extension class");
    }

    @Test
    void compileAndLoadFailsWithMultipleExtensionClasses(@TempDir Path dir) {
        Path javaFile = dir.resolve("MultipleExtensions.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public class Extension1 implements HarpoonExtension {
                }

                class Extension2 implements HarpoonExtension {
                }

                public class Extension3 implements HarpoonExtension {
                }
                """;
        assertDoesNotThrow(() -> java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> ScriptCompiler.compileAndLoad(javaFile));
        assertTrue(ex.getMessage().contains("multiple"), "Should mention multiple extension classes");
    }

    @Test
    void compileAndLoadFailsWhenMissingNoArgConstructor(@TempDir Path dir) {
        Path javaFile = dir.resolve("NoArgConstructor.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public class NoArgConstructor implements HarpoonExtension {
                    public NoArgConstructor(String arg) {
                        // Only non-default constructor
                    }
                }
                """;
        assertDoesNotThrow(() -> java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> ScriptCompiler.compileAndLoad(javaFile));
        assertTrue(ex.getMessage().contains("no-arg constructor"), "Should mention missing no-arg constructor");
    }

    @Test
    void compileAndLoadReturnsCorrectClassInstance(@TempDir Path dir) throws Exception {
        Path javaFile = dir.resolve("TestExt.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public class TestExt implements HarpoonExtension {
                    @Override
                    public String name() {
                        return "Test";
                    }
                }
                """;
        java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8);

        HarpoonExtension ext = ScriptCompiler.compileAndLoad(javaFile);
        assertTrue(ext instanceof HarpoonExtension, "Should be instance of HarpoonExtension");
    }

    @Test
    void templateSourceContainsValidJava() {
        String template = ScriptCompiler.templateSource();
        assertTrue(template.contains("class ExampleExtension"), "Template should have example class");
        assertTrue(template.contains("implements HarpoonExtension"), "Template should implement interface");
        assertTrue(template.contains("public byte[] onRequest"), "Template should have onRequest method");
        assertTrue(template.contains("public byte[] onResponse"), "Template should have onResponse method");
        assertTrue(template.contains("public String name"), "Template should have name method");
    }

    @Test
    void compileAndLoadWithFinalModifier(@TempDir Path dir) throws Exception {
        Path javaFile = dir.resolve("FinalExtension.java");
        String source = """
                import com.harpoon.core.HarpoonExtension;

                public final class FinalExtension implements HarpoonExtension {
                    @Override
                    public String name() {
                        return "Final";
                    }
                }
                """;
        java.nio.file.Files.writeString(javaFile, source, StandardCharsets.UTF_8);

        HarpoonExtension ext = ScriptCompiler.compileAndLoad(javaFile);
        assertEquals("Final", ext.name());
    }

    @Test
    void compileAndLoadFailsWhenFileDoesNotExist(@TempDir Path dir) {
        Path javaFile = dir.resolve("nonexistent.java");

        assertThrows(Exception.class, () -> ScriptCompiler.compileAndLoad(javaFile));
    }
}
