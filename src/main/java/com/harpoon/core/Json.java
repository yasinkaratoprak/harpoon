package com.harpoon.core;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/** Shared bounded JSON codec. Target/imported JSON never enables polymorphic deserialization. */
public final class Json {
    public static final int MAX_BYTES = 8 * 1024 * 1024;
    private static final ObjectMapper MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64)
                    .maxStringLength(1_000_000).maxNumberLength(1000).maxDocumentLength(MAX_BYTES).build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    /** Same limits, but duplicate keys are allowed: only for locating tokens in a request that is never bound. */
    private static final JsonFactory LENIENT_DUPLICATES = JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(64)
                    .maxStringLength(1_000_000).maxNumberLength(1000).maxDocumentLength(MAX_BYTES).build()).build();

    private Json() { }

    /**
     * Like {@link #streamingParser} but accepts duplicate object keys ({@code {"role":"user","role":"admin"}} is
     * something a tester wants to address, not a document to reject). Tokens only; nothing is bound to objects.
     */
    public static com.fasterxml.jackson.core.JsonParser tokenParserAllowingDuplicateKeys(byte[] input) throws IOException {
        if (input == null || input.length > MAX_BYTES) throw new IOException("JSON exceeds size limit");
        return LENIENT_DUPLICATES.createParser(input);
    }

    public static JsonNode parse(byte[] input) {
        if (input == null || input.length > MAX_BYTES) throw new IllegalArgumentException("JSON exceeds size limit");
        try {
            JsonNode node = MAPPER.readTree(input);
            if (node == null || node.isMissingNode()) throw new IllegalArgumentException("Empty JSON");
            return node;
        } catch (java.io.IOException e) {
            // Do not expose target data or credentials through parser exception messages.
            throw new IllegalArgumentException("Invalid JSON or JSON limit exceeded");
        }
    }

    public static JsonNode parse(String input) {
        if (input == null || input.length() > MAX_BYTES) throw new IllegalArgumentException("JSON exceeds size limit");
        return parse(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static String write(Object value) {
        try { return MAPPER.writeValueAsString(value); }
        catch (java.io.IOException e) { throw new IllegalArgumentException("Unable to encode JSON"); }
    }

    public static String writePretty(Object value) {
        try { return MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(value); }
        catch (java.io.IOException e) { throw new IllegalArgumentException("Unable to encode JSON"); }
    }

    /**
     * Like {@link #writePretty(Object)}, but stops after {@code maxChars} and appends a truncation note. Trees that
     * share subtrees (resolved OpenAPI schemas) can expand far beyond their memory size when written out.
     */
    public static String writePretty(Object value, int maxChars) {
        final class Full extends IOException {
            private static final long serialVersionUID = 1L;
            Full() { super("preview limit"); }
        }
        StringBuilder out = new StringBuilder();
        java.io.Writer bounded = new java.io.Writer() {
            @Override public void write(char[] buf, int off, int len) throws IOException {
                int room = maxChars - out.length();
                out.append(buf, off, Math.max(0, Math.min(len, room)));
                if (len > room) throw new Full();
            }
            @Override public void flush() { }
            @Override public void close() { }
        };
        try {
            MAPPER.writerWithDefaultPrettyPrinter().writeValue(bounded, value);
            return out.toString();
        } catch (IOException e) {
            for (Throwable t = e; t != null; t = t.getCause()) if (t instanceof Full) return out + "\n… (truncated)";
            throw new IllegalArgumentException("Unable to encode JSON");
        }
    }

    /**
     * A streaming parser over {@code input} with the same size, depth and duplicate-key limits as {@link #parse};
     * token locations are byte offsets into {@code input}. Callers close it.
     */
    public static com.fasterxml.jackson.core.JsonParser streamingParser(byte[] input) throws IOException {
        if (input == null || input.length > MAX_BYTES) throw new IOException("JSON exceeds size limit");
        return MAPPER.getFactory().createParser(input);
    }

    /**
     * Two-space indentation with {@code "key": value} spacing (what people write by hand), key order kept. A lone
     * (unpaired) surrogate is written as a {@code \}{@code uXXXX} escape: written as it is, the text could not be
     * encoded as UTF-8, so saving it would fail or turn the character into "?". Paired surrogates (emoji) stay as
     * they are, so nothing else changes.
     */
    public static String writeIndented(Object value) {
        try {
            com.fasterxml.jackson.core.util.DefaultPrettyPrinter printer =
                    new com.fasterxml.jackson.core.util.DefaultPrettyPrinter()
                            .withSeparators(com.fasterxml.jackson.core.util.Separators.createDefaultInstance()
                                    .withObjectFieldValueSpacing(com.fasterxml.jackson.core.util.Separators.Spacing.AFTER));
            com.fasterxml.jackson.core.util.DefaultIndenter indent =
                    new com.fasterxml.jackson.core.util.DefaultIndenter("  ", "\n");
            printer.indentObjectsWith(indent);
            printer.indentArraysWith(indent);
            return escapeLoneSurrogates(MAPPER.writer(printer).writeValueAsString(value));
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("Unable to encode JSON");
        }
    }

    /**
     * Jackson's text writer copies a lone surrogate unchanged. Everything outside JSON strings is ASCII, so such a
     * character is always inside a string, where its {@code \}{@code uXXXX} escape stands for exactly that character.
     */
    private static String escapeLoneSurrogates(String json) {
        int i = 0;
        int n = json.length();
        while (i < n && !Character.isSurrogate(json.charAt(i))) {
            i++;
        }
        if (i == n) {
            return json;   // the usual case: nothing to do
        }
        StringBuilder out = new StringBuilder(n + 16).append(json, 0, i);
        for (; i < n; i++) {
            char c = json.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(json.charAt(i + 1))) {
                out.append(c).append(json.charAt(++i));
            } else if (Character.isSurrogate(c)) {
                out.append(String.format("\\u%04X", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    /** Typed read into a bean (used for project files such as the WSTG checklist); checked errors like Jackson. */
    public static <T> T parse(byte[] bytes, Class<T> clazz) throws IOException {
        if (bytes == null || bytes.length > MAX_BYTES) throw new IOException("JSON exceeds size limit");
        return MAPPER.readValue(bytes, clazz);
    }

    public static <T> T parse(InputStream in, Class<T> clazz) throws IOException {
        return MAPPER.readValue(in, clazz);
    }

    public static <T> T parse(byte[] bytes, TypeReference<T> type) throws IOException {
        if (bytes == null || bytes.length > MAX_BYTES) throw new IOException("JSON exceeds size limit");
        return MAPPER.readValue(bytes, type);
    }

    /** Pretty-prints {@code value} into {@code file}, creating missing parent directories. */
    public static void writePretty(Path file, Object value) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        PrivateFiles.replace(file, MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(value));
    }
}
