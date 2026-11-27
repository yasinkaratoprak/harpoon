package com.harpoon.ui;

import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import javafx.application.Platform;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("perf")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class LargeProjectBenchmarkTest {

    private static final Path PERF_DATA_DIR = Path.of("build/perf-data");
    private static final Path REPORT_FILE = Path.of("build/reports/perf.txt");

    private static final String[] SAMPLE_HOSTS = {
            "api.target.com", "login.internal.corp", "cdn.target.com",
            "gateway.lab.local", "auth.target.com"
    };

    private static final String[] SAMPLE_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH"};
    private static final int[] SAMPLE_STATUSES = {200, 201, 204, 301, 302, 400, 401, 403, 404, 500};
    private static final int[] SAMPLE_PORTS = {80, 443, 8080, 8443};

    private static List<byte[]> sampleBodies;

    @BeforeAll
    static void setUp() throws Exception {
        cleanPerfDir();
        Files.createDirectories(PERF_DATA_DIR);
        if (REPORT_FILE.getParent() != null) {
            Files.createDirectories(REPORT_FILE.getParent());
        }
        Files.deleteIfExists(REPORT_FILE);

        // 2 KiB ile 50 KiB arasında değişen, gerçekçi HTTP gövde havuzu (ortalama ~12-13 KiB)
        sampleBodies = new ArrayList<>();
        int[] sizes = {2048, 2048, 2048, 3072, 4096, 4096, 8192, 16384, 32768, 51200};
        for (int size : sizes) {
            byte[] body = new byte[size];
            for (int i = 0; i < size; i++) {
                body[i] = (byte) ('a' + (i % 26));
            }
            sampleBodies.add(body);
        }

        // JavaFX toolkit'i başlat (Test B için)
        CountDownLatch fxReady = new CountDownLatch(1);
        try {
            Platform.startup(fxReady::countDown);
        } catch (IllegalStateException alreadyStarted) {
            fxReady.countDown();
        }
        assertTrue(fxReady.await(15, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
    }

    @AfterAll
    static void tearDown() {
        cleanPerfDir();
    }

    private static void cleanPerfDir() {
        if (Files.exists(PERF_DATA_DIR)) {
            try (var stream = Files.walk(PERF_DATA_DIR)) {
                stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                    try {
                        Files.deleteIfExists(p);
                    } catch (IOException ignored) {
                    }
                });
            } catch (IOException ignored) {
            }
        }
    }

    // =========================================================================
    // Test A (core): 50k ve 200k satırlık geçmiş veritabanı oluşturma ve loadAll()
    // =========================================================================

    @Test
    @Order(1)
    void testA_coreHistoryStoreBenchmark50kAnd200k() throws Exception {
        StringBuilder report = new StringBuilder();
        report.append("============================================================\n");
        report.append("HARPOON PERFORMANCE BENCHMARK REPORT\n");
        report.append("Generated: ").append(LocalDateTime.now().format(DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss"))).append("\n");
        report.append("============================================================\n\n");
        report.append("[Test A: HistoryStore Core Load Performance]\n");

        // 1. 50k benchmark
        Path project50k = PERF_DATA_DIR.resolve("project-50k");
        Path db50k = project50k.resolve("history.db");
        generateDatabase(db50k, 50_000);
        long size50kBytes = Files.size(db50k);

        runGc();
        long heapBefore50k = getUsedHeapBytes();
        long t0 = System.nanoTime();
        List<Entry> loaded50k;
        try (HistoryStore store50k = new HistoryStore(db50k)) {
            loaded50k = store50k.loadAll();
        }
        long wallTime50kMs = (System.nanoTime() - t0) / 1_000_000;
        long heapAfter50k = getUsedHeapBytes();
        long heapUsed50kMb = Math.max(0, heapAfter50k - heapBefore50k) / (1024 * 1024);
        long tps50k = wallTime50kMs > 0 ? (50_000L * 1000 / wallTime50kMs) : 50_000;

        assertEquals(50_000, loaded50k.size());
        assertTrue(wallTime50kMs < 120_000, "50k loadAll took too long: " + wallTime50kMs + " ms");

        String line50k = String.format("- 50k Rows:%n" +
                        "  * Rows: %d%n" +
                        "  * Database size: %.2f MB%n" +
                        "  * loadAll() wall time: %d ms%n" +
                        "  * Peak heap increase: ~%d MB%n" +
                        "  * Throughput: %,d rows/sec%n%n",
                50_000, size50kBytes / (1024.0 * 1024.0), wallTime50kMs, heapUsed50kMb, tps50k);
        report.append(line50k);
        System.out.print(line50k);
        loaded50k = null;

        // 2. 200k benchmark
        Path project200k = PERF_DATA_DIR.resolve("project-200k");
        Path db200k = project200k.resolve("history.db");
        generateDatabase(db200k, 200_000);
        long size200kBytes = Files.size(db200k);

        runGc();
        long heapBefore200k = getUsedHeapBytes();
        long t1 = System.nanoTime();
        List<Entry> loaded200k;
        try (HistoryStore store200k = new HistoryStore(db200k)) {
            loaded200k = store200k.loadAll();
        }
        long wallTime200kMs = (System.nanoTime() - t1) / 1_000_000;
        long heapAfter200k = getUsedHeapBytes();
        long heapUsed200kMb = Math.max(0, heapAfter200k - heapBefore200k) / (1024 * 1024);
        long tps200k = wallTime200kMs > 0 ? (200_000L * 1000 / wallTime200kMs) : 200_000;

        assertEquals(200_000, loaded200k.size());
        assertTrue(wallTime200kMs < 300_000, "200k loadAll took too long: " + wallTime200kMs + " ms");

        String line200k = String.format("- 200k Rows:%n" +
                        "  * Rows: %d%n" +
                        "  * Database size: %.2f MB%n" +
                        "  * loadAll() wall time: %d ms%n" +
                        "  * Peak heap increase: ~%d MB%n" +
                        "  * Throughput: %,d rows/sec%n%n",
                200_000, size200kBytes / (1024.0 * 1024.0), wallTime200kMs, heapUsed200kMb, tps200k);
        report.append(line200k);
        System.out.print(line200k);
        loaded200k = null;
        runGc();

        appendReport(report.toString());
    }

    // =========================================================================
    // Test B (ui, perf): Headless JavaFX ortamında 50k satırlık proje açılışı ve UI stall ölçümü
    // =========================================================================

    @Test
    @Order(2)
    @Tag("ui")
    void testB_uiMainWindowOpenStallOn50kProject() throws Exception {
        Path project50k = PERF_DATA_DIR.resolve("project-50k");
        Path db50k = project50k.resolve("history.db");
        if (!Files.exists(db50k)) {
            generateDatabase(db50k, 50_000);
        }

        Path globalDir = PERF_DATA_DIR.resolve("global");
        Files.createDirectories(globalDir);

        // Periyodik Platform.runLater probu: FX iş parçacığının ne kadar tıkandığını (stall) ölçer
        AtomicLong maxStallNanos = new AtomicLong(0);
        AtomicBoolean probing = new AtomicBoolean(true);

        Thread probeThread = new Thread(() -> {
            while (probing.get()) {
                long submitted = System.nanoTime();
                Platform.runLater(() -> {
                    long elapsed = System.nanoTime() - submitted;
                    maxStallNanos.accumulateAndGet(elapsed, Math::max);
                });
                try {
                    Thread.sleep(10);
                } catch (InterruptedException ignored) {
                    break;
                }
            }
        }, "fx-stall-probe");
        probeThread.setDaemon(true);
        probeThread.start();

        long openStart = System.currentTimeMillis();

        // FX iş parçacığında MainApp'in proje açılış mantığını çalıştır
        fx(() -> {
            Engine engine = new Engine(globalDir, project50k, e -> { });
            HistoryTab history = new HistoryTab(engine,
                    e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { }, e -> { }, e -> { }, e -> { }, () -> { });
            SiteMapTab siteMap = new SiteMapTab(
                    e -> { }, e -> { }, e -> { }, e -> { }, engine.scope, () -> { });
            LoggerTab logger = new LoggerTab(
                    Annotations.loadOrCreate(project50k.resolve("annotations.txt")), e -> { }, e -> { });

            List<Entry> loaded = engine.history.loadAll();
            history.addAll(loaded);
            for (Entry e : loaded) {
                siteMap.add(e);
            }
            logger.addAll(loaded);

            engine.close();
            return null;
        });

        // Kalan FX işlerinin tamamlanmasını bekle
        fx(() -> null);
        long openDurationMs = System.currentTimeMillis() - openStart;

        probing.set(false);
        probeThread.join(2000);

        long maxStallMs = maxStallNanos.get() / 1_000_000;
        assertTrue(maxStallMs < 120_000, "UI stall exceeded generous ceiling: " + maxStallMs + " ms");

        String uiReport = String.format("[Test B: JavaFX Main Window 50k-Row Project Open & UI Stall]%n" +
                        "- Project entries: 50,000%n" +
                        "- Total open wall time: %d ms%n" +
                        "- Longest FX-thread stall: %d ms%n" +
                        "- Status: Baseline measured successfully%n" +
                        "============================================================%n",
                openDurationMs, maxStallMs);

        System.out.print(uiReport);
        appendReport(uiReport);
    }

    // =========================================================================
    // Yardımcı metotlar
    // =========================================================================

    private static void generateDatabase(Path dbFile, int totalRows) throws Exception {
        Files.createDirectories(dbFile.getParent());
        Files.deleteIfExists(dbFile);

        try (HistoryStore store = new HistoryStore(dbFile)) {
            CountDownLatch latch = new CountDownLatch(totalRows);
            AtomicInteger inFlight = new AtomicInteger(0);
            long baseTs = System.currentTimeMillis() - (totalRows * 100L);

            for (int i = 0; i < totalRows; i++) {
                while (inFlight.get() >= 2000) {
                    Thread.sleep(2);
                }
                inFlight.incrementAndGet();

                String host = SAMPLE_HOSTS[i % SAMPLE_HOSTS.length];
                String method = SAMPLE_METHODS[i % SAMPLE_METHODS.length];
                int status = SAMPLE_STATUSES[i % SAMPLE_STATUSES.length];
                int port = SAMPLE_PORTS[i % SAMPLE_PORTS.length];
                boolean tls = port == 443 || port == 8443;
                String path = "/api/v1/resource/" + (i % 200) + "?q=" + i;

                byte[] req;
                if ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method)) {
                    req = sampleBodies.get(i % 5);
                } else {
                    req = ("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n").getBytes(StandardCharsets.UTF_8);
                }
                byte[] res = sampleBodies.get((i + 3) % sampleBodies.size());

                Entry entry = new Entry(0, baseTs + (i * 100L), tls, host, port,
                        method, path, status, req, res, 15 + (i % 50));

                store.add(entry, e -> {
                    inFlight.decrementAndGet();
                    latch.countDown();
                });
            }

            assertTrue(latch.await(300, TimeUnit.SECONDS), "Database population timed out");
        }
    }

    private static void runGc() {
        System.gc();
        try {
            Thread.sleep(150);
        } catch (InterruptedException ignored) {
        }
        System.gc();
    }

    private static long getUsedHeapBytes() {
        Runtime rt = Runtime.getRuntime();
        return rt.totalMemory() - rt.freeMemory();
    }

    private static synchronized void appendReport(String content) {
        try {
            Files.writeString(REPORT_FILE, content, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            System.err.println("Failed to write to report file: " + e.getMessage());
        }
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        if (Platform.isFxApplicationThread()) {
            return action.call();
        }
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(60, TimeUnit.SECONDS);
    }
}
