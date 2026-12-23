package com.harpoon.core;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Project-local wire-message spools. All methods doing I/O are worker-thread-only. */
public final class BodyStore {
    public static final int PREVIEW_BYTES = 64 * 1024;
    public static final long DEFAULT_THRESHOLD = 1024 * 1024, DEFAULT_LIMIT = 5L * 1024 * 1024 * 1024;
    public record Ref(String file, long size) {
        public Ref {
            if (file == null || !file.matches("[a-f0-9-]{36}\\.wire") || size < 0) throw new IllegalArgumentException("Invalid body reference");
        }
    }
    /** {@code incomplete}: why the stored message is only a preview (storage error, early end); {@code null} = complete. */
    public record Stored(byte[] preview, Ref reference, String incomplete) {
        public Stored(byte[] preview, Ref reference) { this(preview, reference, null); }
    }
    /** Header that {@link #incomplete} adds to a recorded message whose rest is missing. */
    public static final String INCOMPLETE_HEADER = "X-Harpoon-Incomplete";
    /**
     * What History records when a message could not be stored or did not arrive completely: its first bytes, with
     * {@value #INCOMPLETE_HEADER} added after the first line (as {@link MapRules#mark} marks rerouted responses), so the
     * message viewer says why the rest is missing. {@code size} is the real length. The result is at most
     * {@link #PREVIEW_BYTES}, so it is never spooled itself.
     */
    public static byte[] incomplete(byte[] message, long size, String reason) {
        String why = reason.replaceAll("[\\r\\n]+", " ");
        String text = INCOMPLETE_HEADER + ": " + (why.length() > 512 ? why.substring(0, 512) : why) + "; History keeps a preview of the " + size + "-byte message\r\n";
        byte[] note = new String(text.getBytes(java.nio.charset.StandardCharsets.UTF_8), java.nio.charset.StandardCharsets.ISO_8859_1)
                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        int kept = Math.min(message.length, PREVIEW_BYTES - note.length), line = 0;
        while (line < kept && message[line] != '\n') line++;
        line = line < kept ? line + 1 : 0;
        byte[] marked = new byte[kept + note.length];
        System.arraycopy(message, 0, marked, 0, line);
        System.arraycopy(note, 0, marked, line, note.length);
        System.arraycopy(message, line, marked, line + note.length, kept - line);
        return marked;
    }
    private final Path dir, settings;
    private long used;
    private volatile long generation;
    private volatile long threshold = DEFAULT_THRESHOLD, limit = DEFAULT_LIMIT;
    public BodyStore(Path project) throws IOException {
        dir = project.resolve("bodies"); settings = project.resolve("bodies.properties"); Files.createDirectories(dir);
        if (Files.exists(settings)) {
            Properties props = new Properties(); try (var in = Files.newInputStream(settings)) { props.load(in); }
            try { threshold = Long.parseLong(props.getProperty("threshold", "1048576")); limit = Long.parseLong(props.getProperty("limit", "5368709120")); validate(threshold, limit); }
            catch (IllegalArgumentException ex) { throw new IOException("Invalid body storage settings"); }
        }
        try (var files = Files.list(dir)) {
            for (var iterator = files.filter(f -> owned(f.getFileName().toString())).iterator(); iterator.hasNext();) {
                Path file = iterator.next();
                String name = file.getFileName().toString();
                // A crashed capture leaves .part and .chunks; chunk sizes are kept only next to a completed .wire.
                if (name.endsWith(".part") || (name.endsWith(".chunks") && !Files.exists(dir.resolve(name.replace(".chunks", ".wire")))))
                    Files.deleteIfExists(file);
                else used += Files.size(file);
            }
        }
    }
    public long threshold() { return threshold; }
    public long limit() { return limit; }
    public synchronized long used() { return used; }
    private static boolean owned(String name) { return name.matches("[a-f0-9-]{36}\\.(wire|chunks|part)"); }
    private static void validate(long threshold, long limit) {
        if (threshold < PREVIEW_BYTES || threshold > 64L * 1024 * 1024 || limit < threshold)
            throw new IllegalArgumentException("Threshold must be 64 KiB–64 MiB and disk limit must cover it");
    }
    public synchronized void configure(long newThreshold, long newLimit) throws IOException {
        validate(newThreshold, newLimit);
        Properties props = new Properties(); props.setProperty("threshold", Long.toString(newThreshold)); props.setProperty("limit", Long.toString(newLimit));
        try (var out = Files.newOutputStream(settings)) { props.store(out, "Body storage bytes"); }
        threshold = newThreshold; limit = newLimit;
    }
    private synchronized void reserve(long bytes, long epoch) throws IOException {
        if (epoch != generation) throw new IOException("History was cleared");
        if (bytes > limit - used) throw new IOException("Body storage disk limit reached; clear history or increase the limit");
        used += bytes;
    }
    /** Lock-free creation: clearing many files must never stall a Netty event loop. */
    public Capture capture() { return new Capture(generation, threshold); }
    public Stored store(byte[] wire) throws IOException {
        try (Capture capture = capture()) { capture.append(wire); return capture.finish(); }
    }
    public InputStream open(Ref ref) throws IOException { return Files.newInputStream(dir.resolve(ref.file())); }
    /** Explicit full load, never used for the History preview. Streaming exports should use open(). */
    public byte[] load(Ref ref) throws IOException {
        if (ref.size() > Integer.MAX_VALUE - 8) throw new IOException("Message exceeds the byte-array API; export the spool instead");
        try (InputStream in = open(ref)) { return in.readAllBytes(); }
    }
    public void export(Ref ref, Path destination) throws IOException {
        try (var in = open(ref); var out = Files.newOutputStream(destination)) { in.transferTo(out); }
    }
    public List<Long> chunkSizes(Ref ref, int maximum) throws IOException {
        List<Long> result = new ArrayList<>();
        Path path = dir.resolve(ref.file().replace(".wire", ".chunks"));
        if (!Files.exists(path)) return result;
        try (var in = new DataInputStream(Files.newInputStream(path))) {
            while (result.size() < maximum) { try { result.add(in.readLong()); } catch (EOFException end) { break; } }
        }
        return List.copyOf(result);
    }
    /** Invalidates active captures so a clear cannot resurrect old streamed entries. */
    public synchronized void clear() throws IOException {
        generation++;
        long left = 0;
        try (var files = Files.list(dir)) {
            for (var iterator = files.filter(f -> owned(f.getFileName().toString())).iterator(); iterator.hasNext();) {
                Path file = iterator.next();
                // Windows does not delete a file that is open. The others go all the same; a capture still writing
                // deletes its own when it ends.
                try { Files.deleteIfExists(file); }
                catch (IOException open) { if (!file.toString().endsWith(".part") && Files.exists(file)) left += Files.size(file); }
            }
        }
        used = left;
    }
    public final class Capture implements AutoCloseable {
        private final long epoch, spillAt;
        private final String id = UUID.randomUUID().toString();
        private ByteArrayOutputStream memory = new ByteArrayOutputStream(), preview = new ByteArrayOutputStream();
        private OutputStream out;
        private DataOutputStream chunks;
        private long size, reserved;
        private boolean finished, closed;
        /** Set by {@link #abandon}: the spool is gone and only the preview is kept. */
        private String failure;
        private final WireChunks parser = new WireChunks();
        Capture(long epoch, long threshold) { this.epoch = epoch; spillAt = threshold; }
        /**
         * {@link #append} for proxied traffic, where storage must never stop the exchange: on a storage error (quota,
         * disk, clear) the spool is dropped with its quota reservation, and the capture goes on counting and
         * previewing so the exchange can still be recorded, flagged incomplete.
         */
        public synchronized void appendOrAbandon(byte[] bytes) {
            if (closed || finished) return;
            long before = size;
            if (failure == null) {
                try { append(bytes); return; } catch (IOException ex) { abandon(ex); }
                if (size != before) return; // the failed append had already counted these bytes
            }
            preview.write(bytes, 0, Math.min(bytes.length, PREVIEW_BYTES - preview.size()));
            size += bytes.length;
        }
        private void abandon(IOException cause) {
            failure = "storage error: " + cause.getMessage();
            memory = null;
            try { if (out != null) out.close(); } catch (IOException ignored) { }
            try { if (chunks != null) chunks.close(); } catch (IOException ignored) { }
            out = null; chunks = null;
            try { Files.deleteIfExists(dir.resolve(id + ".part")); Files.deleteIfExists(dir.resolve(id + ".chunks")); }
            catch (IOException ignored) { } // a leftover is removed at the next open
            synchronized (BodyStore.this) { if (epoch == generation) used -= reserved; }
            reserved = 0;
        }
        /** {@link #finish} for proxied traffic: a storage error while completing the spool also only flags the record. */
        public synchronized Stored finishOrAbandon() throws IOException {
            try { return finish(); }
            catch (IOException ex) {
                if (closed || finished || failure != null) throw ex;
                abandon(ex); return finish();
            }
        }
        /**
         * What was captured of an exchange that ended early (target, client or cancel), flagged incomplete;
         * {@code null} when History was cleared since the capture began, so a clear cannot bring the exchange back.
         */
        public synchronized Stored partial(String reason) {
            synchronized (BodyStore.this) { if (generation != epoch) return null; }
            String why = failure == null ? reason : reason + "; " + failure;
            return new Stored(incomplete(preview.toByteArray(), size, why), null, why);
        }
        public synchronized void append(byte[] bytes) throws IOException {
            if (closed || finished || failure != null) throw new IOException("Body capture closed");
            synchronized (BodyStore.this) { if (generation != epoch) throw new IOException("History was cleared"); }
            if (out == null && size + bytes.length > spillAt) {
                spill();
            }
            if (out != null) { reserve(bytes.length, epoch); reserved += bytes.length; out.write(bytes); }
            else memory.write(bytes);
            preview.write(bytes, 0, Math.min(bytes.length, PREVIEW_BYTES - preview.size()));
            size += bytes.length; parser.accept(bytes);
        }
        private void spill() throws IOException {
                reserve(size, epoch); reserved += size;
                Path path = dir.resolve(id + ".part");
                CertAuthority.writePrivate(path, new byte[0]);
                out = new BufferedOutputStream(Files.newOutputStream(path), 64 * 1024); memory.writeTo(out); memory = null;
                // Metadata is disk-backed too: tiny chunks cannot grow an unbounded in-memory list.
                chunks = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(dir.resolve(id + ".chunks"))));
                parser.flushPending();
        }
        public synchronized Stored finish() throws IOException {
            if (closed || finished) throw new IOException("Body capture closed");
            synchronized (BodyStore.this) { if (generation != epoch) throw new IOException("History was cleared"); }
            if (failure != null) { finished = true; return new Stored(incomplete(preview.toByteArray(), size, failure), null, failure); }
            if (out == null) { finished = true; return new Stored(memory.toByteArray(), null); }
            out.close(); chunks.close();
            // Under the same lock as clear(), which would otherwise miss a file renamed while it deletes.
            synchronized (BodyStore.this) {
                if (generation != epoch) throw new IOException("History was cleared");
                Files.move(dir.resolve(id + ".part"), dir.resolve(id + ".wire"), StandardCopyOption.ATOMIC_MOVE);
            }
            finished = true; return new Stored(preview.toByteArray(), new Ref(id + ".wire", size));
        }
        public synchronized void close() throws IOException {
            if (closed) return; closed = true;
            // Each step runs even when one before it fails (a full disk): files and reserved space must not stay behind.
            try (var data = out; var sizes = chunks) {
                // closing is all
            } finally {
                if (!finished) {
                    synchronized (BodyStore.this) { if (epoch == generation) used -= reserved; }
                    try { Files.deleteIfExists(dir.resolve(id + ".part")); }
                    finally { Files.deleteIfExists(dir.resolve(id + ".chunks")); }
                }
            }
        }
        /** Passive framing metadata parser; raw wire (including trailers) remains byte-exact in the spool. */
        private final class WireChunks {
            private final ByteArrayOutputStream line = new ByteArrayOutputStream();
            private final List<Long> pending = new ArrayList<>();
            private boolean headers = true, chunked, sizes = true, disabled;
            private long remaining, skip;
            void flushPending() throws IOException { for (long size : pending) writeSize(size); pending.clear(); }
            void writeSize(long size) throws IOException { reserve(8, epoch); reserved += 8; chunks.writeLong(size); }
            void accept(byte[] bytes) throws IOException {
                for (byte b : bytes) {
                    if (disabled) return;
                    if (headers || (chunked && sizes)) {
                        if (line.size() >= 65536) { disabled = true; return; }
                        line.write(b);
                        if (b == '\n') {
                            String value = line.toString(java.nio.charset.StandardCharsets.ISO_8859_1).strip(); line.reset();
                            if (headers) {
                                if (value.toLowerCase(Locale.ROOT).startsWith("transfer-encoding:") && value.toLowerCase(Locale.ROOT).contains("chunked")) chunked = true;
                                if (value.isEmpty()) { headers = false; if (!chunked) disabled = true; }
                            } else {
                                try { remaining = Long.parseLong(value.split(";", 2)[0].strip(), 16); }
                                catch (NumberFormatException ex) { disabled = true; return; }
                                if (chunks != null) writeSize(remaining);
                                else if (pending.size() < PREVIEW_BYTES / 8) pending.add(remaining);
                                else { // Spill metadata early for pathological one-byte chunks.
                                    spill(); writeSize(remaining);
                                }
                                if (remaining == 0) { disabled = true; return; }
                                sizes = false; skip = 2;
                            }
                        }
                    } else if (remaining > 0) remaining--;
                    else if (--skip == 0) sizes = true;
                }
            }
        }
    }
}
