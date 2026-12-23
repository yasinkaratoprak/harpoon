package com.harpoon.ui;

import com.harpoon.core.CrawlerEngine.Discovered;
import com.harpoon.core.Engine;
import com.harpoon.core.ExtensionApprovals;
import com.harpoon.core.ExtensionManager;
import com.harpoon.core.ExtensionManifest;
import com.harpoon.core.OobBackend;
import com.harpoon.core.OobEvent;
import com.harpoon.core.scan.ScanJob;
import com.harpoon.core.scan.ScanProfile;
import javafx.collections.ObservableList;
import javafx.scene.control.TableColumn.SortType;
import javafx.scene.control.TableView;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static com.harpoon.ui.UiTestSupport.sortBy;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** A running crawl or scan updates its table all the time; the row the user selected must stay selected. */
@Tag("ui")
class ProgressSelectionTest {

    @TempDir
    Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    private static void call(Object target, String method, Class<?> type, Object argument) throws Exception {
        Method m = target.getClass().getDeclaredMethod(method, type);
        m.setAccessible(true);
        m.invoke(target, argument);
    }

    private static Discovered page(String path, int status) {
        return new Discovered("http://example.test" + path, "example.test", 1, status, status > 0);
    }

    @Test
    void theCrawlerKeepsTheSelectedPage() throws Exception {
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            fx(() -> {
                CrawlerTab tab = new CrawlerTab(engine, e -> { });
                TableView<Discovered> table = field(tab, "table");
                for (String path : List.of("/b", "/c", "/d")) {
                    call(tab, "upsert", Discovered.class, page(path, 0));
                }
                table.getSelectionModel().select(1);
                call(tab, "upsert", Discovered.class, page("/c", 200));
                assertEquals(page("/c", 200), table.getSelectionModel().getSelectedItem());
                call(tab, "upsert", Discovered.class, page("/b", 200));
                call(tab, "upsert", Discovered.class, page("/d", 404));
                call(tab, "upsert", Discovered.class, page("/a", 0));
                assertEquals(page("/c", 200), table.getSelectionModel().getSelectedItem());

                sortBy(table, "Status", SortType.ASCENDING);
                assertEquals(page("/c", 200), table.getSelectionModel().getSelectedItem());
                call(tab, "upsert", Discovered.class, page("/a", 500));     // moves from the first row to the last
                call(tab, "upsert", Discovered.class, page("/c", 503));     // the selected row moves itself
                assertEquals(page("/c", 503), table.getSelectionModel().getSelectedItem());
                assertEquals(List.of(3), table.getSelectionModel().getSelectedIndices());

                table.getSelectionModel().clearSelection();
                call(tab, "upsert", Discovered.class, page("/c", 200));
                assertEquals(List.of(), table.getSelectionModel().getSelectedIndices(), "nothing gets selected by itself");
                return null;
            });
        }
    }

    private static ScanJob job(long id, int done) {
        return new ScanJob(id, ScanJob.Kind.ACTIVE_SCAN, "job " + id, ScanProfile.SAFE_ACTIVE, ScanJob.State.RUNNING,
                10, done, done, 0, 0, 0, 1, 1, 0, "", null);
    }

    @Test
    void theScansTabKeepsTheSelectedJob() throws Exception {
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            engine.scans.ready().join();
            ScansTab tab = fx(() -> new ScansTab(engine.scans));
            fx(() -> {      // after the initial fill, which the constructor queued
                ObservableList<ScanJob> rows = field(tab, "rows");
                TableView<ScanJob> table = field(tab, "table");
                rows.setAll(job(1, 0), job(2, 0), job(3, 0));
                table.getSelectionModel().select(1);
                call(tab, "onJob", ScanJob.class, job(2, 1));
                assertEquals(job(2, 1), table.getSelectionModel().getSelectedItem());
                call(tab, "onJob", ScanJob.class, job(1, 1));
                call(tab, "onJob", ScanJob.class, job(3, 1));
                call(tab, "onJob", ScanJob.class, job(2, 2));
                assertEquals(job(2, 2), table.getSelectionModel().getSelectedItem());
                return null;
            });
        }
    }

    private static OobEvent event(String token) {
        return new OobEvent(token, "HTTP", "192.0.2.1", 1, "GET /" + token);
    }

    @Test
    void theOobPollKeepsTheSelectedInteractionAndTheSortOrder() throws Exception {
        FakeCollector collector = new FakeCollector();
        collector.events = List.of(event("b"), event("c"));
        OobTab tab = fx(() -> new OobTab(new AtomicReference<>(collector), "127.0.0.1"));
        TableView<OobEvent> table = field(tab, "table");
        await("the first poll", () -> table.getItems().size() == 2);
        fx(() -> {
            sortBy(table, "Token", SortType.DESCENDING);
            table.getSelectionModel().select(event("b"));
            return null;
        });
        int polls = collector.polls.get();
        await("two more polls", () -> collector.polls.get() >= polls + 2);
        assertEquals(event("b"), fx(() -> table.getSelectionModel().getSelectedItem()));

        collector.events = List.of(event("b"), event("c"), event("d"));
        await("the new event", () -> table.getItems().size() == 3);
        assertEquals(event("b"), fx(() -> table.getSelectionModel().getSelectedItem()));
        assertEquals(List.of("d", "c", "b"), fx(() -> table.getItems().stream().map(OobEvent::token).toList()));

        collector.events = List.of(event("c"), event("b"));     // the collector dropped some
        await("the shorter list", () -> table.getItems().size() == 2);
        assertEquals(event("b"), fx(() -> table.getSelectionModel().getSelectedItem()));
    }

    @Test
    void theExtensionPollKeepsTheSortOrder() throws Exception {
        Path manifest = tmp.resolve(ExtensionManifest.FILE_NAME);
        List<ExtensionManifest.Entry> entries = new ArrayList<>();
        for (String name : List.of("Alpha", "Beta")) {
            Path source = Files.writeString(tmp.resolve(name + ".java"), "class " + name + " { }");
            entries.add(new ExtensionManifest.Entry(name, source.toAbsolutePath().toString(), ExtensionManifest.sha256(source),
                    false, Set.of(), 2, Map.of()));
        }
        ExtensionManifest.write(manifest, entries);
        try (ExtensionManager manager = new ExtensionManager(manifest, 5, ExtensionApprovals.inMemory())) {
            manager.restore();
            fx(() -> {
                ExtensionsTab tab = new ExtensionsTab(manager);
                TableView<ExtensionManager.Info> table = field(tab, "table");
                sortBy(table, "Name", SortType.DESCENDING);
                tab.reload();
                assertEquals(List.of("Beta", "Alpha"), table.getItems().stream().map(ExtensionManager.Info::name).toList());
                return null;
            });
        }
    }

    /** A collector whose events the test sets. */
    private static final class FakeCollector implements OobBackend {
        final AtomicInteger polls = new AtomicInteger();
        volatile List<OobEvent> events = List.of();

        @Override
        public void start() {
        }

        @Override
        public void stop() {
        }

        @Override
        public boolean isRunning() {
            return true;
        }

        @Override
        public String baseDomain() {
            return "oob.test";
        }

        @Override
        public int dnsPort() {
            return 5353;
        }

        @Override
        public int httpPort() {
            return 8081;
        }

        @Override
        public String newToken() {
            return "token";
        }

        @Override
        public String dnsHost(String token) {
            return token + ".oob.test";
        }

        @Override
        public String httpUrl(String bindHost, String token) {
            return "http://oob.test/" + token;
        }

        @Override
        public List<OobEvent> events(String token) {
            return events;
        }

        @Override
        public List<OobEvent> allEvents() {
            polls.incrementAndGet();
            return events;
        }

        @Override
        public void clear() {
        }
    }
}
