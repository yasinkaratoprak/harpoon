package com.harpoon;

import com.harpoon.core.PayloadGenerators;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PayloadGeneratorsTest {

    @Test
    void fromLinesSkipsBlankLinesAndStripsWhitespace() {
        List<String> values = PayloadGenerators.fromLines("  admin  \n\nroot\n   \nguest");
        assertEquals(List.of("admin", "root", "guest"), values);
    }

    @Test
    void numberRangeRejectsZeroStep() {
        assertThrows(IllegalArgumentException.class, () -> PayloadGenerators.numberRange(0, 10, 0));
    }

    @Test
    void numberRangeRejectsTooManyValues() {
        assertThrows(IllegalArgumentException.class, () -> PayloadGenerators.numberRange(0, 1_000_000, 1));
    }

    @Test
    void fromFileReadsOnePayloadPerLine(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("wordlist.txt");
        Files.writeString(file, "admin\nroot\n\nguest\n", StandardCharsets.UTF_8);

        List<String> values = PayloadGenerators.fromFile(file);
        assertEquals(List.of("admin", "root", "guest"), values);
    }

    @Test
    void fromFileStripsSurroundingWhitespacePerLine(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("wordlist.txt");
        Files.writeString(file, "  admin\t\n  root  \n", StandardCharsets.UTF_8);

        List<String> values = PayloadGenerators.fromFile(file);
        assertEquals(List.of("admin", "root"), values);
    }

    @Test
    void fromFileRejectsFileThatIsTooLarge(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("huge.txt");
        // Dosyayı gerçekten 50MB yapmadan boyut sınırını test etmek için dosyayı seekle büyütüyoruz
        // (sparse file); PayloadGenerators.fromFile boyutu okumadan önce Files.size ile kontrol eder.
        try (var raf = new java.io.RandomAccessFile(file.toFile(), "rw")) {
            raf.setLength(60L * 1024 * 1024);
        }

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PayloadGenerators.fromFile(file));
        assertEquals(true, e.getMessage().contains("too large"));
    }

    @Test
    void fromFileRejectsTooManyLines(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("manylines.txt");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 200_005; i++) {
            sb.append("line").append(i).append('\n');
        }
        Files.writeString(file, sb.toString(), StandardCharsets.UTF_8);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PayloadGenerators.fromFile(file));
        assertEquals(true, e.getMessage().contains("too many lines"));
    }

    @Test
    void fromFileThrowsIoExceptionForMissingFile(@TempDir Path dir) {
        Path missing = dir.resolve("does-not-exist.txt");
        assertThrows(IOException.class, () -> PayloadGenerators.fromFile(missing));
    }
}
