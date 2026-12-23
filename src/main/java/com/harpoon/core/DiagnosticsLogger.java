package com.harpoon.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Harpoon'un yerel teşhis loglarını yönetir: 5 dosya x 2 MiB dönen log dosyası (FileHandler),
 * POSIX izinleri (dizin 700, dosyalar 600) ve hassas bilgilerin maskelenmesi (redaction).
 */
public final class DiagnosticsLogger {

    public static final int MAX_FILE_SIZE = 2 * 1024 * 1024; // 2 MiB
    public static final int FILE_COUNT = 5;                  // 5 dosya
    public static final int MAX_TAIL_LINES = 2000;
    public static final long MAX_TAIL_BYTES = 4L * 1024 * 1024; // 4 MiB bounded tail scan cap

    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private static Path logDir;
    private static Path primaryLogFile;
    private static FileHandler fileHandler;
    private static final AtomicBoolean initialized = new AtomicBoolean(false);
    private static final AtomicBoolean uncaughtHandlerInstalled = new AtomicBoolean(false);
    /** Bumped each time the log moves to a new folder; a release for an older folder is ignored. */
    private static long generation;
    /** Engines currently writing to the open log folder. */
    private static int holders;

    private DiagnosticsLogger() {
    }

    public static synchronized void init() {
        init(Engine.defaultDataDir().resolve("logs"));
    }

    /**
     * Opens (or keeps) the log in {@code dir} and returns a token for {@link #release(long)}. The log file stays open
     * until every holder of the current folder has released it, so a closed engine does not keep its folder locked
     * (on Windows an open file cannot be deleted).
     */
    public static synchronized long init(Path dir) {
        if (dir == null) {
            dir = Engine.defaultDataDir().resolve("logs");
        }
        if (initialized.get() && dir.equals(logDir)) {
            holders++;
            return generation;
        }

        close();
        generation++;
        holders = 1;
        logDir = dir;
        primaryLogFile = dir.resolve("harpoon.log");

        try {
            CertAuthority.createPrivateDir(dir);
            // FileHandler: log pattern, limit, count, append
            String pattern = primaryLogFile.toAbsolutePath().toString().replace("%", "%%");   // % starts a placeholder
            final Path targetDir = dir;
            fileHandler = new FileHandler(pattern, MAX_FILE_SIZE, FILE_COUNT, true) {
                private long lastZeroSize = currentZeroSize(targetDir);

                @Override
                public synchronized void publish(LogRecord record) {
                    super.publish(record);
                    // FileHandler rotates after super.publish when written >= limit, creating a fresh
                    // harpoon.log.0 with the process umask; re-tighten permissions immediately.
                    long size = currentZeroSize(targetDir);
                    if (size == 0 || (size > 0 && size < lastZeroSize)) {
                        restrictLogFiles(targetDir);
                    }
                    lastZeroSize = size;
                }
            };
            fileHandler.setFormatter(new Formatter() {
                @Override
                public String format(LogRecord record) {
                    String time = TIMESTAMP_FORMAT.format(Instant.ofEpochMilli(record.getMillis()));
                    String level = record.getLevel().getName();
                    String src = record.getLoggerName() != null ? record.getLoggerName() : "harpoon";
                    String rawMsg = formatMessage(record);
                    String redactedMsg = DiagnosticsRedactor.redact(rawMsg != null ? rawMsg : "");

                    StringBuilder sb = new StringBuilder(time)
                            .append(" [").append(level).append("] [")
                            .append(src).append("] ")
                            .append(redactedMsg)
                            .append(System.lineSeparator());

                    if (record.getThrown() != null) {
                        StringWriter sw = new StringWriter();
                        record.getThrown().printStackTrace(new PrintWriter(sw));
                        sb.append(DiagnosticsRedactor.redact(sw.toString())).append(System.lineSeparator());
                    }
                    return sb.toString();
                }
            });

            Logger root = Logger.getLogger("");
            root.addHandler(fileHandler);
            initialized.set(true);

            restrictOwner(dir, true);
            restrictLogFiles(dir);

            installUncaughtExceptionHandler();

        } catch (IOException e) {
            System.err.println("[DiagnosticsLogger] Could not start the log manager: " + e.getMessage());
        }
        return generation;
    }

    /** Gives back a token from {@link #init(Path)}; the last holder of the current folder closes the log file. */
    public static synchronized void release(long token) {
        if (token != generation || !initialized.get()) {
            return;
        }
        if (--holders <= 0) {
            close();
        }
    }

    public static synchronized void close() {
        if (fileHandler != null) {
            try {
                Logger root = Logger.getLogger("");
                root.removeHandler(fileHandler);
                fileHandler.close();
            } catch (Exception ignored) {
            }
            fileHandler = null;
        }
        holders = 0;
        initialized.set(false);
    }

    public static Path getLogDir() {
        return logDir != null ? logDir : Engine.defaultDataDir().resolve("logs");
    }

    /**
     * Halihazırda yazılmakta olan veya en güncel log dosyasını döner.
     */
    public static Path getActiveLogFile() {
        Path dir = getLogDir();
        Path zero = dir.resolve("harpoon.log.0");
        if (Files.exists(zero)) {
            return zero;
        }
        Path base = dir.resolve("harpoon.log");
        if (Files.exists(base)) {
            return base;
        }
        return zero;
    }

    /**
     * Belirtilen dosyadan sondan en fazla {@code maxLines} kadar satırı, dosya sonundan
     * {@link #MAX_TAIL_BYTES} ile sınırlandırılmış aralıkta geriye doğru tarayarak okur.
     */
    public static List<String> readTail(Path file, int maxLines) throws IOException {
        if (file == null || maxLines <= 0 || !Files.exists(file)) {
            return List.of();
        }
        try (SeekableByteChannel channel = Files.newByteChannel(file, StandardOpenOption.READ)) {
            long fileSize = channel.size();
            if (fileSize == 0) {
                return List.of();
            }

            long minOffset = Math.max(0L, fileSize - MAX_TAIL_BYTES);
            long startOffset = findTailStartOffset(channel, fileSize, minOffset, maxLines);
            if (startOffset > 0 && startOffset == minOffset) {
                startOffset = alignToUtf8Start(channel, startOffset, fileSize);
            }

            channel.position(startOffset);
            CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE);
            List<String> lines = new ArrayList<>();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(Channels.newInputStream(channel), decoder))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    lines.add(line);
                    if (lines.size() > maxLines * 2) {
                        lines = new ArrayList<>(lines.subList(lines.size() - maxLines, lines.size()));
                    }
                }
            }
            if (lines.size() > maxLines) {
                return new ArrayList<>(lines.subList(lines.size() - maxLines, lines.size()));
            }
            return lines;
        }
    }

    private static long findTailStartOffset(SeekableByteChannel channel, long fileSize, long minOffset, int maxLines)
            throws IOException {
        int chunkSize = 64 * 1024;
        ByteBuffer buf = ByteBuffer.allocate(chunkSize);
        long pos = fileSize;

        // Ignore a single trailing newline so it does not count as an extra empty line.
        if (pos > minOffset) {
            ByteBuffer last = ByteBuffer.allocate(1);
            channel.position(pos - 1);
            if (channel.read(last) == 1 && last.get(0) == '\n') {
                pos--;
            }
        }

        int newlinesFound = 0;
        while (pos > minOffset) {
            long readStart = Math.max(minOffset, pos - chunkSize);
            int len = (int) (pos - readStart);
            buf.clear();
            buf.limit(len);
            channel.position(readStart);
            int read = 0;
            while (read < len) {
                int n = channel.read(buf);
                if (n < 0) {
                    break;
                }
                read += n;
            }
            for (int i = read - 1; i >= 0; i--) {
                if (buf.get(i) == '\n') {
                    newlinesFound++;
                    if (newlinesFound == maxLines) {
                        return readStart + i + 1;
                    }
                }
            }
            pos = readStart;
        }
        return minOffset;
    }

    private static long alignToUtf8Start(SeekableByteChannel channel, long offset, long fileSize) throws IOException {
        ByteBuffer probe = ByteBuffer.allocate(4);
        channel.position(offset);
        int read = channel.read(probe);
        for (int i = 0; i < read; i++) {
            if ((probe.get(i) & 0xC0) != 0x80) {
                return offset + i;
            }
        }
        return Math.min(fileSize, offset + Math.max(0, read));
    }

    private static long currentZeroSize(Path dir) {
        if (dir == null) {
            return -1;
        }
        Path zero = dir.resolve("harpoon.log.0");
        try {
            return Files.exists(zero) ? Files.size(zero) : -1;
        } catch (IOException e) {
            return -1;
        }
    }

    /**
     * Dizin içerisindeki tüm log dosyalarını yalnızca sahibine özel (600) izinlerle kısıtlar.
     */
    public static void restrictLogFiles(Path dir) {
        if (dir == null || !Files.isDirectory(dir)) {
            return;
        }
        try (var s = Files.list(dir)) {
            s.forEach(p -> restrictOwner(p, false));
        } catch (IOException ignored) {
        }
    }

    private static void restrictOwner(Path path, boolean directory) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
        if (view == null) {
            return;
        }
        try {
            view.setPermissions(PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        } catch (IOException ignored) {
        }
    }

    private static void installUncaughtExceptionHandler() {
        if (!uncaughtHandlerInstalled.compareAndSet(false, true)) {
            return;
        }
        Thread.UncaughtExceptionHandler existing = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            Logger.getLogger("UncaughtException").log(Level.SEVERE,
                    "Uncaught exception in thread [" + thread.getName() + "]: " + throwable.getMessage(), throwable);
            if (existing != null) {
                existing.uncaughtException(thread, throwable);
            }
        });
    }
}

