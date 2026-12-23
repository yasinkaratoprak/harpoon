package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

/**
 * Writes a project's line-based files with LF line endings on every OS, so a project folder or archive made on
 * Windows reads the same on Linux and macOS (and the other way round). Readers accept CRLF as well.
 */
public final class TextLines {
    private TextLines() {
    }

    /**
     * Like {@code Files.write(file, lines, UTF_8)}, but each line ends with {@code \n}, never the OS separator, and
     * the old file is replaced in one step: a crash or a full disk leaves it intact instead of cut off.
     */
    public static void write(Path file, List<String> lines) throws IOException {
        StringBuilder out = new StringBuilder();
        for (String line : lines) {
            out.append(line).append('\n');
        }
        PrivateFiles.replace(file, out.toString().getBytes(StandardCharsets.UTF_8));
    }
}
