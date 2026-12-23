package com.harpoon.ui;

import com.harpoon.core.AccessControlChecker.IdentityResult;
import com.harpoon.core.Annotations;
import com.harpoon.core.AttackType;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.EncodingPreset;
import com.harpoon.core.Issue;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.Notebook;
import com.harpoon.core.PayloadTransform;
import com.harpoon.core.Severity;
import com.harpoon.core.WsFrame;
import javafx.application.Platform;
import javafx.collections.ObservableList;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.Labeled;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.control.TitledPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Text;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Gerçek JavaFX'i yerleşik başsız platformda (ekran gerekmez) çalıştıran duman testleri. Amaç: her sekme
 * kurulabiliyor mu, iki tema CSS'i ayrıştırılıp sahne çizilebiliyor mu ve son düzeltmelerin arayüz
 * davranışları (üst sınırlar, filtre, doğrulama, arka plan diff) gerçekten çalışıyor mu. {@code ./gradlew uiTest}
 * ile çalışır; yalıtılmış bir {@code user.home} kullanır.
 */
@Tag("ui")
class UiSmokeTest {

    @TempDir
    static Path tmp;

    private static Engine engine;
    private static final List<Throwable> fxErrors = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void startToolkit() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        // Son pencere kapanınca toolkit kapanmasın (testler arasında paylaşılıyor).
        Platform.setImplicitExit(false);
        // FX thread'inde yutulan istisnaları topla (runLater içindeki hatalar testi normalde düşürmez).
        fx(() -> {
            Thread.currentThread().setUncaughtExceptionHandler((t, e) -> fxErrors.add(e));
            return null;
        });
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
    }

    @AfterAll
    static void shutdown() throws Exception {
        engine.close();
    }

    @Test
    void liveSsePreviewRendersBeforeCompletion() throws Exception {
        var stream = engine.liveStreams.start("http://localhost/events");
        stream.sse(true); stream.append("data: hello\n\n");
        fx(() -> {
            LiveStreamsTab tab = new LiveStreamsTab(engine); tab.refresh(engine.liveStreams);
            BodyPane body = field(tab, "body"); assertTrue(body.rawText().contains("data: hello"));
            return null;
        });
        assertFalse(stream.complete()); stream.finish("Complete");
    }

    @Test
    void openApiImportDoesNotSendOrChangeScopeAndSiteMapMarksUnseen() throws Exception {
        var document = com.harpoon.interop.OpenApiImporter.parse("{\"openapi\":\"3.1.0\",\"paths\":{\"/draft\":{\"get\":{}}}}".getBytes());
        var prepared = com.harpoon.interop.OpenApiResolver.resolve(document.operations().getFirst(), "https://api-import-only.test", java.util.Map.of(), null, null).entry();
        java.util.concurrent.atomic.AtomicInteger actions = new java.util.concurrent.atomic.AtomicInteger();
        fx(() -> {
            OpenApiTab imported = new OpenApiTab(engine, e -> actions.incrementAndGet(), e -> actions.incrementAndGet(), e -> actions.incrementAndGet());
            imported.load(document, null);
            SiteMapTab map = new SiteMapTab(e -> { }, e -> { }, e -> { }, e -> { }, engine.scope, () -> { });
            map.addImported(prepared);
            TreeView<String> tree = field(map, "tree");
            TreeItem<String> path = tree.getRoot().getChildren().getFirst().getChildren().getFirst();
            assertTrue(path.getChildren().getFirst().getValue().contains("imported, not seen"));
            map.add(new Entry(7,0,true,prepared.host(),443,"GET","/draft",200,prepared.request(),"HTTP/1.1 200 OK\r\n\r\n".getBytes(),1));
            assertTrue(path.getChildren().isEmpty());
            return null;
        });
        assertEquals(0, actions.get()); assertFalse(engine.scope.contains("api-import-only.test"));
    }

    // ---- sekmeler kurulur, iki tema ile sahne çizilir ----

    @Test
    void everyTabBuildsAndTheSceneRendersInBothThemes() throws Exception {
        List<Tab> tabs = fx(UiSmokeTest::buildAllTabs);
        assertEquals(42, tabs.size());

        fx(() -> {
            TabPane pane = new TabPane();
            pane.getTabs().addAll(tabs);
            Scene scene = new Scene(pane, 1280, 800);
            Stage stage = new Stage();
            stage.setScene(scene);
            stage.show();
            for (Theme theme : Theme.values()) {
                theme.applyTo(scene);
                for (Tab tab : tabs) {
                    pane.getSelectionModel().select(tab);
                    pane.applyCss();
                    pane.layout();
                }
            }
            stage.hide();
            return null;
        });
        fx(() -> null); // bekleyen runLater işleri
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    // ---- üst sınırlar ----

    @Test
    void loggerKeepsOnlyTheNewestEntriesAndShowsThemInBodyPanes() throws Exception {
        LoggerTab tab = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("a2.txt")), e -> { }, e -> { }));
        for (int i = 1; i <= LoggerTab.MAX_ENTRIES + 100; i++) {
            tab.add(entry(i));
        }
        fx(() -> null);
        ObservableList<Entry> all = field(tab, "all");
        assertEquals(LoggerTab.MAX_ENTRIES, all.size());
        assertEquals(101, all.get(0).id());
        assertEquals(LoggerTab.MAX_ENTRIES + 100, all.get(all.size() - 1).id());
        // satır seçilince BodyPane'ler doldurulur (istisna atmamalı)
        TableView<Entry> table = field(tab, "table");
        fx(() -> {
            table.getSelectionModel().select(0);
            return null;
        });
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void webSocketTabBatchesAndKeepsOnlyTheNewestFrames() throws Exception {
        WebSocketTab tab = fx(() -> new WebSocketTab(engine));
        Thread producer = new Thread(() -> {
            for (int i = 1; i <= 6_000; i++) {
                tab.addFrame(new WsFrame(i, 1, System.currentTimeMillis(), "S2C", "TEXT", ("m" + i).getBytes()));
            }
        });
        producer.start();
        producer.join();
        fx(() -> null);
        fx(() -> null);
        ObservableList<WsFrame> frames = field(tab, "frames");
        assertEquals(5_000, frames.size());
        assertEquals(1_001, frames.get(0).id());
        assertEquals(6_000, frames.get(frames.size() - 1).id());
        Button clear = findButton(tab.getContent(), "Clear");
        fx(() -> {
            clear.fire();
            return null;
        });
        assertEquals(0, frames.size());
    }

    // ---- filtre / doğrulama / arka plan ----

    @Test
    void accessControlSuspiciousFilterHidesTheRest() throws Exception {
        AccessControlTab tab = fx(() -> new AccessControlTab(engine));
        ObservableList<IdentityResult> results = field(tab, "results");
        TableView<IdentityResult> table = field(tab, "table");
        CheckBox only = findCheckBox(tab.getContent(), "Show suspicious only");
        fx(() -> {
            results.setAll(
                    new IdentityResult("admin", 200, 10, false, "same"),
                    new IdentityResult("userB", 200, 99, true, "leak"),
                    new IdentityResult("guest", 403, 0, false, "denied"));
            return null;
        });
        assertEquals(3, fx(() -> table.getItems().size()));
        fx(() -> {
            only.setSelected(true);
            return null;
        });
        assertEquals(1, fx(() -> table.getItems().size()));
        assertEquals("userB", fx(() -> table.getItems().get(0).identityName()));
        fx(() -> {
            only.setSelected(false);
            return null;
        });
        assertEquals(3, fx(() -> table.getItems().size()));
    }

    @Test
    void scopeFieldFlagsInvalidRulesAndRefusesToAddThem() throws Exception {
        ScopeTab tab = fx(() -> new ScopeTab(engine.scope));
        TextField field = fx(() -> findTextField(tab.getContent(), "e.g. example.com"));
        fx(() -> {
            field.setText("bad rule!");
            return null;
        });
        assertTrue(fx(() -> field.getStyleClass().contains("field-invalid")));
        fx(() -> {
            field.getOnAction().handle(new javafx.event.ActionEvent());
            return null;
        });
        assertFalse(engine.scope.rules().contains("bad rule!"));
        fx(() -> {
            field.setText("valid-host.example");
            return null;
        });
        assertFalse(fx(() -> field.getStyleClass().contains("field-invalid")));
        fx(() -> {
            field.getOnAction().handle(new javafx.event.ActionEvent());
            return null;
        });
        assertTrue(engine.scope.rules().contains("valid-host.example"));
    }

    @Test
    void comparerComputesTheDiffInTheBackground() throws Exception {
        DiffTab tab = fx(() -> new DiffTab());
        StringBuilder a = new StringBuilder();
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 3_000; i++) {
            a.append("line ").append(i).append('\n');
            b.append(i == 1_500 ? "CHANGED line\n" : "line " + i + "\n");
        }
        fx(() -> {
            tab.setA(a.toString());
            tab.setB(b.toString());
            return null;
        });
        Button compare = findButton(tab.getContent(), "Compare");
        long start = System.nanoTime();
        fx(() -> {
            compare.fire();
            return null;
        });
        long blockedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        Label summary = field(tab, "summary");
        long deadline = System.currentTimeMillis() + 20_000;
        String text = "";
        while (System.currentTimeMillis() < deadline) {
            text = fx(summary::getText);
            if (text.contains("added")) {
                break;
            }
            Thread.sleep(50);
        }
        assertEquals("1 added, 1 removed lines", text);
        assertTrue(blockedMillis < 2_000, "compare button blocked the FX thread for " + blockedMillis + " ms");
    }

    @Test
    void issuesTabDeduplicates() throws Exception {
        IssuesTab tab = fx(() -> new IssuesTab());
        Issue issue = new Issue(Severity.MEDIUM, "t", "d", "h", "/p");
        fx(() -> {
            tab.add(List.of(issue, issue));
            tab.add(List.of(issue));
            return null;
        });
        ObservableList<com.harpoon.core.Finding> all = field(tab, "all");
        assertEquals(1, all.size());
    }

    @Test
    void issueClassificationIsExplicitAndPreservesSeverity() throws Exception {
        IssuesTab tab = fx(IssuesTab::new);
        Issue original = new Issue(Severity.INFO, "Classify", "detail", "host", "/");
        TableView<com.harpoon.core.Finding> table = field(tab, "table");
        ClassificationEditor editor = field(tab, "classification");
        fx(() -> {
            tab.add(List.of(original));
            table.getSelectionModel().selectFirst();
            return null;
        });
        Button apply = findButton(editor, "Apply classification");
        long deadline = System.currentTimeMillis()+10000;
        while (fx(apply::isDisabled) && System.currentTimeMillis()<deadline) Thread.sleep(20);
        assertFalse(fx(apply::isDisabled));
        Object cwePicker = field(editor, "cwe");
        Object owaspPicker = field(editor, "owasp");
        TextField cweSearch = field(cwePicker, "search");
        TextField owaspSearch = field(owaspPicker, "search");
        javafx.scene.control.ListView<com.harpoon.core.classify.ClassificationCatalog.Category> cweList = field(cwePicker,"list");
        javafx.scene.control.ListView<com.harpoon.core.classify.ClassificationCatalog.Category> owaspList = field(owaspPicker,"list");
        fx(() -> {
            cweSearch.setText("CWE-79");
            cweList.getSelectionModel().select(cweList.getItems().stream().filter(c -> c.id().equals("CWE-79")).findFirst().orElseThrow());
            owaspSearch.setText("A02:2021");
            owaspList.getSelectionModel().selectFirst();
            return null;
        });
        TextField vector = field(editor, "vector");
        Button load = findButton(editor, "Load vector");
        String input = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        fx(() -> {
            vector.setText(input);
            load.fire();
            return null;
        });
        assertNull(fx(() -> table.getItems().getFirst().classification().cvss()), "a draft must not attach automatically");
        fx(() -> { apply.fire(); return null; });
        com.harpoon.core.Finding changed = fx(() -> table.getItems().getFirst());
        assertEquals(input,changed.classification().cvss().vector());
        assertEquals(9.3,changed.classification().cvss().score());
        assertEquals(Severity.INFO,changed.severity());
        assertEquals("CWE-79",changed.classification().cwe().id());
        assertEquals("2021",changed.classification().owasp().edition());
        fx(() -> { tab.add(List.of(original)); return null; });
        assertEquals(1,fx(() -> table.getItems().size()), "classification must not break deduplication");
        fx(() -> { vector.setText("CVSS:4.0/AV:invalid"); load.fire(); return null; });
        assertTrue(fx(apply::isDisabled));
        assertEquals(changed,fx(() -> table.getItems().getFirst()));
        javafx.scene.control.CheckBox enabled = field(editor,"enabled");
        fx(() -> { enabled.fire(); apply.fire(); return null; });
        assertNull(fx(() -> table.getItems().getFirst().classification().cvss()));
    }

    @Test
    void graphqlSavedSchemaBuildsAReviewableRequesterDraftWithoutSending() throws Exception {
        Path project=tmp.resolve("graphql-ui-behavior");
        byte[] fixture;
        try (var in=UiSmokeTest.class.getResourceAsStream("/com/harpoon/graphql/schema.json")) { fixture=in.readAllBytes(); }
        var schema=com.harpoon.graphql.GraphQlSchema.parseIntrospection(com.harpoon.core.Json.parse(fixture));
        new com.harpoon.graphql.GraphQlSchemaStore(project).save(
                new com.harpoon.graphql.GraphQlEndpoint("graphql-ui.test",80,false,"/graphql"),java.time.Instant.now(),schema);
        AtomicReference<Entry> transferred=new AtomicReference<>();
        GraphQlTab tab=fx(() -> new GraphQlTab(engine,project,transferred::set,transferred::set));
        javafx.scene.control.ComboBox<com.harpoon.graphql.GraphQlSchemaStore.Saved> saved=field(tab,"saved");
        long deadline=System.currentTimeMillis()+10000;
        while (fx(() -> saved.getItems().isEmpty()) && System.currentTimeMillis()<deadline) Thread.sleep(20);
        assertFalse(fx(() -> saved.getItems().isEmpty()));
        Button load=findButton(tab.getContent(),"Open saved");
        fx(() -> { saved.getSelectionModel().selectFirst(); load.fire(); return null; });
        javafx.scene.control.TreeView<?> tree=field(tab,"tree");
        deadline=System.currentTimeMillis()+10000;
        while (fx(tree::getRoot)==null && System.currentTimeMillis()<deadline) Thread.sleep(20);
        assertNotNull(fx(tree::getRoot));
        fx(() -> {
            @SuppressWarnings("unchecked")
            javafx.scene.control.TreeView<Object> editable=(javafx.scene.control.TreeView<Object>)tree;
            var query=editable.getRoot().getChildren().getFirst();
            var user=query.getChildren().stream().filter(n -> n.getValue().toString().startsWith("user:")).findFirst().orElseThrow();
            var id=user.getChildren().stream().filter(n -> n.getValue().toString().startsWith("id:")).findFirst().orElseThrow();
            editable.getSelectionModel().select(id);
            return null;
        });
        Button build=findButton(tab.getContent(),"Build query/mutation draft");
        fx(() -> { build.fire(); return null; });
        deadline=System.currentTimeMillis()+10000;
        while (!fx(() -> UiSmokeTest.<Boolean>field(tab,"hasDraft")) && System.currentTimeMillis()<deadline) Thread.sleep(20);
        assertTrue(fx(() -> UiSmokeTest.<Boolean>field(tab,"hasDraft")));
        assertEquals(null,transferred.get());
        Button requester=findButton(tab.getContent(),"Send to Requester");
        fx(() -> { requester.fire(); return null; });
        assertNotNull(transferred.get());
        var body=com.harpoon.core.HttpParts.parseRequest(transferred.get().request()).body();
        assertEquals("query HarpoonOperation($v0: ID!) { user(id: $v0) { id } }",
                com.harpoon.core.Json.parse(body).path("query").asText());
        Button introspect=findButton(tab.getContent(),"Run introspection");
        fx(() -> { introspect.fire(); return null; });
        Label status=field(tab,"status");
        assertTrue(fx(status::getText).contains("outside scope"));
    }

    @Test
    void historyGraphqlDetectionIsPassiveAndActionOpensTheSelectedEntry() throws Exception {
        AtomicReference<Entry> opened=new AtomicReference<>();
        Consumer<Entry> noEntry=e -> { };
        Consumer<String> noText=s -> { };
        HistoryTab tab=fx(() -> new HistoryTab(engine,noEntry,noEntry,noText,noText,noText,noEntry,
                noEntry,noEntry,noEntry,() -> { },opened::set));
        Entry entry=new Entry(987,0,false,"graphql-ui.test",80,"POST","/graphql",200,
                "POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"query\":\"{__typename}\"}".getBytes(StandardCharsets.UTF_8),null,0);
        TableView<Entry> table=field(tab,"table");
        fx(() -> { tab.add(entry); table.getSelectionModel().selectFirst(); return null; });
        Label badge=field(tab,"graphqlBadge");
        long deadline=System.currentTimeMillis()+10000;
        while (fx(badge::getText).isEmpty() && System.currentTimeMillis()<deadline) Thread.sleep(20);
        assertTrue(fx(badge::getText).contains("Possible GraphQL"));
        assertEquals(null,opened.get());
        fx(() -> { table.getContextMenu().getItems().stream().filter(i -> i.getText().equals("Open in GraphQL workbench")).findFirst().orElseThrow().fire(); return null; });
        assertEquals(entry,opened.get());
    }

    @Test
    void checklistTabFiltersAndUpdatesProgress() throws Exception {
        com.harpoon.core.WstgChecklist checklist = fx(() -> com.harpoon.core.WstgChecklist.loadOrCreate(tmp.resolve("ui-checklist.json")));
        ChecklistTab tab = fx(() -> new ChecklistTab(checklist, () -> List.of(99L)));
        TableView<com.harpoon.core.ChecklistItem> table = field(tab, "table");
        TextField filterField = field(tab, "filterField");
        ProgressBar progressBar = field(tab, "progressBar");
        Label progressLabel = field(tab, "progressLabel");
        javafx.scene.control.ComboBox<String> categoryFilter = field(tab, "categoryFilter");

        assertEquals(97, fx(() -> table.getItems().size()));
        assertEquals(0.0, fx(progressBar::getProgress), 0.001);

        // Filter by text
        fx(() -> {
            filterField.setText("GraphQL");
            return null;
        });
        assertEquals(1, fx(() -> table.getItems().size()));
        assertEquals("WSTG-APIT-01", fx(() -> table.getItems().get(0).getId()));

        // Clear filter
        fx(() -> {
            filterField.setText("");
            return null;
        });
        assertEquals(97, fx(() -> table.getItems().size()));

        // Filter by category
        fx(() -> {
            categoryFilter.getSelectionModel().select("Information Gathering");
            return null;
        });
        assertEquals(10, fx(() -> table.getItems().size()));

        // Reset category
        fx(() -> {
            categoryFilter.getSelectionModel().selectFirst();
            return null;
        });
        assertEquals(97, fx(() -> table.getItems().size()));

        // Select first item and update status
        fx(() -> {
            table.getSelectionModel().select(0);
            com.harpoon.core.ChecklistItem it = table.getSelectionModel().getSelectedItem();
            it.setStatus(com.harpoon.core.ChecklistStatus.DONE);
            checklist.notifyChanged();
            return null;
        });
        assertTrue(fx(progressBar::getProgress) > 0.0);
        assertTrue(fx(progressLabel::getText).contains("1 / 97"));

        // Verify historyEntryExists validation on manual ID linking
        com.harpoon.core.ChecklistItem selected = fx(() -> table.getSelectionModel().getSelectedItem());
        ChecklistTab validatedTab = fx(() -> new ChecklistTab(checklist, () -> List.of(99L), id -> { },
                id -> java.util.concurrent.CompletableFuture.completedFuture(id == 42L)));
        assertFalse(validatedTab.linkHistoryId(selected, 999L).get(5, java.util.concurrent.TimeUnit.SECONDS));
        assertFalse(selected.getLinkedHistoryIds().contains(999L));
        assertTrue(validatedTab.linkHistoryId(selected, 42L).get(5, java.util.concurrent.TimeUnit.SECONDS));
        fx(() -> null);
        assertTrue(selected.getLinkedHistoryIds().contains(42L));

        // Verify HistoryTab.selectEntryById can load a paged-out entry from HistoryStore
        var stored = new java.util.concurrent.CompletableFuture<com.harpoon.core.Entry>();
        engine.history.add(new com.harpoon.core.Entry(0, System.currentTimeMillis(), false,
                "paged.example.com", 80, "GET", "/old-linked", 200,
                "GET /old-linked HTTP/1.1\r\nHost: paged.example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII),
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong".getBytes(StandardCharsets.US_ASCII), 5),
                stored::complete);
        long storedId = stored.get(5, java.util.concurrent.TimeUnit.SECONDS).id();
        HistoryTab historyTab = fx(() -> new HistoryTab(engine,
                e -> { }, e -> { }, s -> { }, s -> { }, s -> { }, e -> { }, e -> { }, e -> { }, e -> { }, () -> { }));
        fx(() -> {
            historyTab.selectEntryById(storedId);
            return null;
        });
        BodyPane reqPane = field(historyTab, "request");
        for (int i = 0; i < 40 && !fx(reqPane::rawText).contains("/old-linked"); i++) {
            Thread.sleep(25);
        }
        assertTrue(fx(reqPane::rawText).contains("/old-linked"), "paged-out linked entry should display in HistoryTab");
    }

    // ---- UI/UX denetiminde raporlanan davranışlar ----

    @Test
    void bodyPaneFindWrapLineNumbersAndModesWork() throws Exception {
        BodyPane pane = fx(() -> new BodyPane(false));
        fx(() -> {
            pane.showHeadAndBody("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"a\":1,\"b\":[1,2]}\nNeedle one\nneedle two",
                    StandardCharsets.UTF_8);
            return null;
        });
        TextField search = field(pane, "searchField");
        Label status = field(pane, "searchStatus");
        fx(() -> {
            search.setText("NEEDLE");
            return null;
        });
        assertEquals("1/2", fx(status::getText), "case-insensitive find with match counter");
        Button next = findButton(pane.modeBar(), "▶");
        fx(() -> {
            next.fire();
            return null;
        });
        assertEquals("2/2", fx(status::getText));

        javafx.scene.control.ToggleButton wrap = field(pane, "wrapButton");
        javafx.scene.control.TextArea gutter = field(pane, "lineGutter");
        assertTrue(fx(gutter::isVisible), "line numbers are on by default");
        assertTrue(fx(() -> gutter.getText().contains("   1")));
        fx(() -> {
            wrap.setSelected(true);
            return null;
        });
        assertTrue(fx(() -> pane.area().isWrapText()));
        assertFalse(fx(gutter::isVisible), "gutter is hidden while wrapping");
        fx(() -> {
            wrap.setSelected(false);
            return null;
        });
        assertTrue(fx(gutter::isVisible));

        fx(() -> {
            search.clear();
            selectMode(pane, "Hex");
            return null;
        });
        assertTrue(fx(() -> pane.area().getText().contains("\n\n00000000  ")), "hex mode keeps the head and dumps the body");
        fx(() -> {
            pane.showHeadAndBody("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"a\":1,\"b\":[1,2]}",
                    StandardCharsets.UTF_8);
            selectMode(pane, "Pretty");
            return null;
        });
        assertTrue(fx(() -> pane.area().getText().contains("\n  \"a\": 1")), "pretty mode indents JSON");
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void decoderClearEmptiesTheInputToo() throws Exception {
        DecoderTab tab = fx(DecoderTab::new);
        TextArea input = field(tab, "input");
        VBox stageStack = field(tab, "stageStack");
        Button preset = findButton(tab.getContent(), EncodingPreset.PERCENT_ENCODE.label());
        Button clear = findButton(tab.getContent(), "Clear");
        fx(() -> {
            input.setText("secret");
            preset.fire();
            clear.fire();
            assertEquals("", input.getText());
            assertEquals(1, stageStack.getChildren().size());
            preset.fire();
            assertEquals("", ((TextArea) ((VBox) stageStack.getChildren().get(1)).getChildren().get(1)).getText());
            return null;
        });
    }

    @Test
    void decoderShowsEncodingPresetButtonsAndAddsTheExpectedStage() throws Exception {
        DecoderTab tab = fx(DecoderTab::new);
        Button preset = findButton(tab.getContent(), EncodingPreset.PERCENT_ENCODE.label());
        TextArea input = field(tab, "input");
        VBox stageStack = field(tab, "stageStack");

        fx(() -> {
            input.setText("a b/ş");
            preset.fire();
            return null;
        });

        assertEquals(2, fx(() -> stageStack.getChildren().size()));
        VBox stage = fx(() -> (VBox) stageStack.getChildren().get(1));
        assertEquals("Stage 1 — " + EncodingPreset.PERCENT_ENCODE.label(),
                fx(() -> ((Label) stage.getChildren().get(0)).getText()));
        TextArea result = (TextArea) stage.getChildren().get(1);
        assertEquals("a+b%2F%C5%9F", fx(result::getText));
    }

    @Test
    void historyTableCanBeSortedByAColumn() throws Exception {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        HistoryTab tab = fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry,
                noEntry, noEntry, () -> { }));
        fx(() -> {
            for (int i = 1; i <= 3; i++) {
                int status = i == 1 ? 500 : i == 2 ? 200 : 404;
                tab.add(new Entry(i, System.currentTimeMillis(), false, "h", 80, "GET", "/" + i, status,
                        ("GET /" + i + " HTTP/1.1\r\nHost: h\r\n\r\n").getBytes(), "HTTP/1.1 200 OK\r\n\r\n".getBytes(), 1));
            }
            return null;
        });
        fx(() -> null);
        TableView<Entry> table = field(tab, "table");
        fx(() -> {
            var col = table.getColumns().stream().filter(c -> "Status".equals(c.getText())).findFirst().orElseThrow();
            @SuppressWarnings("unchecked")
            var typed = (javafx.scene.control.TableColumn<Entry, ?>) col;
            typed.setSortType(javafx.scene.control.TableColumn.SortType.ASCENDING);
            table.getSortOrder().setAll(List.of(typed));
            return null;
        });
        List<Integer> statuses = fx(() -> table.getItems().stream().map(Entry::status).toList());
        assertEquals(List.of(200, 404, 500), statuses);
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void fuzzerResultFilterNarrowsTheRows() throws Exception {
        FuzzerTab tab = fx(() -> new FuzzerTab(engine, "1", entry(1), s -> { }, e -> { }));
        ObservableList<com.harpoon.core.FuzzerEngine.Result> results = field(tab, "results");
        javafx.collections.transformation.FilteredList<com.harpoon.core.FuzzerEngine.Result> filtered = field(tab, "filteredResults");
        TextField filter = field(tab, "resultFilter");
        fx(() -> {
            results.setAll(
                    new com.harpoon.core.FuzzerEngine.Result(1, List.of("admin"), 200, 10, 1, null, null, null),
                    new com.harpoon.core.FuzzerEngine.Result(2, List.of("guest"), 403, 12, 1, null, null, null),
                    new com.harpoon.core.FuzzerEngine.Result(3, List.of("root"), 200, 14, 1, null, null, null));
            return null;
        });
        assertEquals(3, fx(filtered::size));
        fx(() -> {
            filter.setText("gu");
            return null;
        });
        assertEquals(1, fx(filtered::size), "payload substring filter");
        fx(() -> {
            filter.setText("200");
            return null;
        });
        assertEquals(2, fx(filtered::size), "status filter");
    }

    @Test
    void fuzzerAttackDefinitionRoundTripsThroughFreshTab() throws Exception {
        FuzzerAttackDefinition definition = new FuzzerAttackDefinition(
                "POST /search?q=§one§&page=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.ISO_8859_1,
                "example.com", 443, true, AttackType.PARALLEL,
                List.of(new FuzzerAttackDefinition.PayloadSource("List", "admin\nuser", "0", "9", "1", ""),
                        new FuzzerAttackDefinition.PayloadSource("Number range", "", "1", "3", "1", "")),
                List.of(new PayloadTransform(PayloadTransform.Type.ADD_PREFIX, "pre-")),
                3, true, "success", "Match");

        FuzzerTab first = fx(() -> new FuzzerTab(engine, "1", entry(1), s -> { }, e -> { }));
        fx(() -> {
            first.restoreDefinition(definition);
            return null;
        });
        FuzzerAttackDefinition saved = fx(first::snapshotDefinition);
        Path file = FuzzerAttackDefinition.pathForName(tmp.resolve("project"), "round-trip");
        saved.save(file);

        FuzzerTab fresh = fx(() -> new FuzzerTab(engine, "2", entry(2), s -> { }, e -> { }));
        FuzzerAttackDefinition loaded = FuzzerAttackDefinition.load(file);
        fx(() -> {
            fresh.restoreDefinition(loaded);
            return null;
        });
        assertEquals(saved, fx(fresh::snapshotDefinition));
    }

    @Test
    void keyboardShortcutHelpDialogOpensFiltersAndFitsAtMinimumWindowSize() throws Exception {
        Dialog<Void> dialog = fx(KeyboardShortcutsDialog::create);
        fx(() -> {
            dialog.show();
            dialog.getDialogPane().applyCss();
            dialog.getDialogPane().layout();
            return null;
        });
        TableView<?> table = fx(() -> descendants(dialog.getDialogPane()).stream()
                .filter(n -> n instanceof TableView<?>).map(n -> (TableView<?>) n).findFirst().orElseThrow());
        TextField filter = fx(() -> descendants(dialog.getDialogPane()).stream()
                .filter(n -> n instanceof TextField).map(n -> (TextField) n).findFirst().orElseThrow());
        assertEquals(13, fx(table::getItems).size());
        fx(() -> {
            filter.setText("requester");
            return null;
        });
        assertFalse(fx(table::getItems).isEmpty());
        assertTrue(scanTruncation(dialog.getDialogPane(), "Keyboard shortcuts").isEmpty(),
                "keyboard shortcut dialog controls are truncated");
        fx(() -> {
            dialog.close();
            return null;
        });
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void helpMenuExposesKeyboardShortcuts() throws Exception {
        javafx.scene.control.MenuBar menuBar = fx(() -> MainApp.helpMenu(null));
        assertEquals(1, fx(() -> menuBar.getMenus().size()));
        assertEquals("Help", fx(() -> menuBar.getMenus().get(0).getText()));
        assertEquals("Keyboard shortcuts", fx(() -> menuBar.getMenus().get(0).getItems().get(0).getText()));
    }

    @Test
    void scopeRuleTesterReportsInAndOutOfScope() throws Exception {
        engine.scope.add("tester.example");
        ScopeTab tab = fx(() -> new ScopeTab(engine.scope));
        TextField testField = field(tab, "testField");
        Label result = field(tab, "testResult");
        fx(() -> {
            testField.setText("https://api.tester.example/v1/users");
            return null;
        });
        assertTrue(fx(result::getText).contains("IN SCOPE"), fx(result::getText));
        fx(() -> {
            testField.setText("https://other.org/x");
            return null;
        });
        assertTrue(fx(result::getText).contains("OUT OF SCOPE"), fx(result::getText));
    }

    @Test
    void scopeRuleTesterUnderstandsIpv6() throws Exception {
        ScopeTab tab = fx(() -> new ScopeTab(engine.scope));
        TextField testField = field(tab, "testField");
        Label result = field(tab, "testResult");
        for (String input : List.of("2001:db8::7", "[2001:db8::7]", "[2001:db8::7]:8443", "https://[2001:db8::7]:8443/a?b",
                "http://user@[2001:db8::7]/{id}")) {
            assertEquals("✗ OUT OF SCOPE (2001:db8::7)", fx(() -> {
                testField.setText(input);
                return result.getText();
            }), input);
        }
        for (String input : List.of("my_app.example:8080", "http://my_app.example:8080/{id}", "my_app.example?q=a:b")) {
            assertEquals("✗ OUT OF SCOPE (my_app.example)", fx(() -> {
                testField.setText(input);
                return result.getText();
            }), input);
        }
    }

    @Test
    void interceptTabShowsPendingBadgeOnItselfAndItsGroup() throws Exception {
        Tab group = new Tab("Traffic");
        InterceptTab tab = fx(() -> {
            InterceptTab t = new InterceptTab(engine, s -> { });
            TabPane inner = new TabPane(t);
            inner.getProperties().put("group", group);
            return t;
        });
        engine.intercept.setEnabled(true);
        try {
            var held = engine.intercept.submit("example.com", 80, false,
                    "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            fx(() -> null);
            assertEquals("Intercept (1)", fx(tab::getText));
            assertEquals("Traffic (1)", fx(group::getText));
            Button drop = findButton(tab.getContent(), "Drop");
            fx(() -> {
                drop.fire();
                return null;
            });
            assertTrue(held.get(5, TimeUnit.SECONDS) == null, "Drop must resolve the held request with null");
            assertEquals("Traffic", fx(group::getText));
        } finally {
            engine.intercept.setEnabled(false);
        }
    }

    @Test
    void interceptQueueShowsRequestsAndResponsesAndForwardAllReleasesThem() throws Exception {
        InterceptTab tab = fx(() -> new InterceptTab(engine, s -> { }));
        engine.intercept.setEnabled(true);
        try {
            byte[] req = "GET /q HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            byte[] res = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            var a = engine.intercept.submit("example.com", 80, false, req);
            var b = engine.intercept.submitResponse("example.com", 80, false, req, res, true);
            fx(() -> null);
            TableView<com.harpoon.core.InterceptManager.Held> queue = field(tab, "queue");
            assertEquals(List.of("Request", "Response"), fx(() -> queue.getItems().stream()
                    .map(h -> h.direction == com.harpoon.core.InterceptManager.Direction.REQUEST ? "Request" : "Response").toList()));
            assertEquals("Intercept (2)", fx(tab::getText));
            CheckBox holdResponse = field(tab, "holdResponse");
            assertFalse(fx(holdResponse::isDisabled), "the first (request) row is selected: its response can be held");
            Button forwardAll = findButton(tab.getContent(), "Forward all");
            fx(() -> {
                forwardAll.fire();
                return null;
            });
            assertTrue(a.get(5, TimeUnit.SECONDS) == req && b.get(5, TimeUnit.SECONDS) == res);
            fx(() -> null);
            assertEquals(0, fx(() -> queue.getItems().size()));
        } finally {
            engine.intercept.setEnabled(false);
        }
    }

    @Test
    void requesterHttp2ExpertViewConvertsTheRequestAndShowsAResult() throws Exception {
        RequesterTab tab = fx(() -> new RequesterTab(engine, "h2", entry(5), s -> { }));
        javafx.scene.control.ToggleButton toggle = field(tab, "h2Toggle");
        Button send = field(tab, "send");
        String names = fx(() -> {
            toggle.fire();
            Http2ExpertPane pane = field(tab, "h2Pane");
            assertTrue(((javafx.scene.layout.BorderPane) tab.getContent()).getCenter() == pane, "the expert view replaces the editor");
            assertTrue(send.isDisabled(), "the HTTP/1 Send is off while the expert view is shown");
            pane.show(new com.harpoon.core.Http2ExpertSender.Result(200,
                    List.of(new com.harpoon.core.Http2ExpertSender.Header(":status", "200")), "ok".getBytes(StandardCharsets.UTF_8),
                    List.of(new com.harpoon.core.Http2ExpertSender.Header("grpc-status", "0")),
                    List.of(new com.harpoon.core.Http2ExpertSender.Frame(0, com.harpoon.core.Http2ExpertSender.Direction.IN,
                            "HEADERS", 3, "END_HEADERS", -1, "1 header(s): :status")),
                    java.util.Map.of(), java.util.Map.of(), null, null, null, null, 5));
            return pane.headerList().stream().map(com.harpoon.core.Http2ExpertSender.Header::name).toList().toString();
        });
        assertTrue(names.startsWith("[:method, :scheme, :authority, :path"), names);
        fx(() -> {
            toggle.fire();
            return null;
        });
        assertFalse(fx(send::isDisabled));
    }

    @Test
    void requesterRawViewEditsExactBytesAndShowsTheParsedSplit() throws Exception {
        char cr = com.harpoon.core.WireText.CR_MARK;
        char lf = com.harpoon.core.WireText.LF_MARK;
        RequesterTab tab = fx(() -> new RequesterTab(engine, "raw", entry(6), s -> { }));
        javafx.scene.control.ToggleButton raw = field(tab, "rawToggle");
        javafx.scene.control.ToggleButton h2 = field(tab, "h2Toggle");
        Button send = field(tab, "send");
        fx(() -> {
            raw.fire();
            return null;
        });
        RawH1Pane pane = field(tab, "rawPane");
        assertTrue(fx(() -> ((javafx.scene.layout.BorderPane) tab.getContent()).getCenter() == pane), "the raw view replaces the editor");
        assertTrue(fx(send::isDisabled), "the HTTP/1 Send is off while the raw view is shown");
        String text = fx(() -> pane.requestPane().area().getText());
        assertTrue(text.contains("Host: example.com" + cr + lf + "\n"), text);
        assertEquals("GET /p6 HTTP/1.1\r\nHost: example.com\r\n\r\n",
                new String(fx(() -> pane.decoded().bytes()), StandardCharsets.ISO_8859_1));

        // Enter at the end of the request line opens a new CRLF line; what is typed goes in front of its markers.
        fx(() -> {
            TextArea a = pane.requestPane().area();
            a.positionCaret(a.getText().indexOf(lf) + 1);
            a.replaceSelection("\n");
            a.replaceSelection("X-Test: 1");
            return null;
        });
        assertEquals("GET /p6 HTTP/1.1\r\nX-Test: 1\r\nHost: example.com\r\n\r\n",
                new String(fx(() -> pane.decoded().bytes()), StandardCharsets.ISO_8859_1));
        // Deleting a LF marker also removes its line break: the lines join and the LF is gone from the bytes.
        fx(() -> {
            TextArea a = pane.requestPane().area();
            int at = a.getText().indexOf("X-Test: 1" + cr + lf) + "X-Test: 1".length() + 1;
            a.deleteText(at, at + 1);
            return null;
        });
        assertEquals("GET /p6 HTTP/1.1\r\nX-Test: 1\rHost: example.com\r\n\r\n",
                new String(fx(() -> pane.decoded().bytes()), StandardCharsets.ISO_8859_1));
        assertTrue(fx(() -> pane.requestPane().area().getText()).contains("X-Test: 1" + cr + "Host"));

        byte[] req = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] two = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        int items = fx(() -> {
            pane.show(new com.harpoon.core.RawH1Sender.Result(1, false, req, List.of(req.length), two, new byte[0],
                    com.harpoon.core.RawH1Sender.End.IDLE, null,
                    new com.harpoon.core.RawH1Sender.Timings(1_000_000, -1, 2_000_000, 3_000_000, 4_000_000), null, false));
            return pane.messagePicker().getItems().size();
        });
        assertEquals(2, items, "two pipelined responses are split");

        // Only one expert view at a time; leaving both brings back the editor and its Send button.
        fx(() -> {
            h2.fire();
            return null;
        });
        assertFalse(fx(raw::isSelected));
        fx(() -> {
            h2.fire();
            return null;
        });
        assertFalse(fx(send::isDisabled));
        fx(() -> {
            raw.fire();
            return null;
        });
        assertTrue(new String(fx(() -> pane.decoded().bytes()), StandardCharsets.ISO_8859_1).contains("X-Test: 1"),
                "raw edits survive switching views while the HTTP/1 text is unchanged");
    }

    @Test
    void tlsProfileTabsChangeTheLiveListAndRemovingABrokenProfileRepairsIt() throws Exception {
        java.nio.file.Path project = java.nio.file.Files.createDirectories(tmp.resolve("tls-project"));
        java.nio.file.Path global = tmp.resolve("global"); // the shared engine's: same CA and log folder
        new com.harpoon.core.TlsProfileStore(project, global).save(List.of(
                new com.harpoon.core.TlsProfile("a.test", "Any", null, "", tmp.resolve("gone-a.p12").toString(), false),
                new com.harpoon.core.TlsProfile("b.test", "Any", null, "", tmp.resolve("gone-b.p12").toString(), false)));
        try (Engine own = new Engine(global, project, e -> { })) {
            var contexts = own.upstream.tlsContexts();
            assertTrue(contexts.unavailable("a.test") != null && contexts.unavailable("b.test") != null);
            // Two tabs open on the broken profiles (each with its own snapshot of the list).
            fx(() -> new TlsProfilesTab(own));
            fx(() -> new TlsProfilesTab(own));
            // Removing one broken profile works while another is still broken; that one stays fail-closed.
            assertEquals(List.of("b.test"), TlsProfilesTab.removeProfile(own, "a.test").stream()
                    .map(com.harpoon.core.TlsProfile::hostPattern).toList());
            assertEquals(null, own.upstream.tlsContexts().refusal("a.test", null));
            assertTrue(own.upstream.tlsContexts().unavailable("b.test").startsWith("TLS profile b.test is unavailable"));
            assertEquals(List.of("b.test"), own.tlsProfiles.load().stream().map(com.harpoon.core.TlsProfile::hostPattern).toList());
            TlsProfilesTab.removeProfile(own, "b.test");
            // Saves from two tabs at once are serialised on the live list: neither drops the other's profile.
            var c = java.util.concurrent.CompletableFuture.runAsync(() -> save(own, "c.test"));
            var d = java.util.concurrent.CompletableFuture.runAsync(() -> save(own, "d.test"));
            c.get(20, TimeUnit.SECONDS);
            d.get(20, TimeUnit.SECONDS);
            assertEquals(java.util.Set.of("c.test", "d.test"), own.tlsProfiles.load().stream()
                    .map(com.harpoon.core.TlsProfile::hostPattern).collect(java.util.stream.Collectors.toSet()));
            assertEquals(2, own.upstream.tlsContexts().profiles().size());
        }
    }

    private static void save(Engine engine, String host) {
        try {
            TlsProfilesTab.saveProfile(engine, new com.harpoon.core.TlsProfile(host, "Any", null, "", "", false), "");
        } catch (Exception e) {
            throw new java.util.concurrent.CompletionException(e);
        }
    }

    /** MainApp'in kurduğu 23 sekmeyi (düz bir listede) kurar; FX thread'inde çağrılmalıdır. */
    private static List<Tab> buildAllTabs() {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        Entry sample = entry(1);
        List<Tab> list = new ArrayList<>();
        list.add(new ImportedTab());
        list.add(new CookieJarTab(engine.cookies));
        list.add(new OpenApiTab(engine, noEntry, noEntry, noEntry));
        list.add(new DecoderTab());
        list.add(new DiffTab());
        list.add(new InspectorTab());
        list.add(new IssuesTab());
        list.add(new ScansTab(engine.scans));
        list.add(new GraphQlTab(engine,tmp.resolve("graphql-smoke"),noEntry,noEntry));
        list.add(new ScopeTab(engine.scope));
        list.add(new ScopeGuardTab(engine.scopeGuard, engine.history::getPreview, id -> { }));
        list.add(new RewriteRulesTab(engine.rewriteRules));
        list.add(new MapRulesTab(engine.mapRules));
        list.add(new LoggerTab(Annotations.loadOrCreate(tmp.resolve("annotations.txt")), noEntry, noEntry));
        list.add(new NotebookTab(Notebook.loadOrCreate(tmp.resolve("notebook.txt")), noEntry));
        list.add(new SiteMapTab(noEntry, noEntry, noEntry, noEntry, engine.scope, () -> { }));
        list.add(new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry, noEntry,
                noEntry, () -> { }));
        list.add(new RequesterTab(engine, "1", sample, noText));
        list.add(new MutationMatrixTab(engine, new com.harpoon.mutation.MutationMatrix.Target(sample.host(), sample.port(), sample.tls()), sample.request()));
        // Requester'ın bayt-bayt ham görünümü de en küçük pencerede ve iki temada kurulur.
        RequesterTab raw = new RequesterTab(engine, "raw", sample, noText);
        raw.openRawView();
        list.add(raw);
        list.add(new FuzzerTab(engine, "1", sample, noText, noEntry));
        list.add(new InterceptTab(engine, noText));
        list.add(new TokenAnalyzerTab(engine));
        list.add(new CrawlerTab(engine, noEntry));
        // The assistant's proposal buttons and the Settings opt-in are laid out too (both themes, minimum window).
        com.harpoon.core.action.ActionDispatcher actions = com.harpoon.core.action.ActionDispatcher
                .withDefaultPolicies(null, null, engine.scope, engine.scopeGuard);
        AiAssistantTab assistant = new AiAssistantTab(engine, java.util.List::of, actions);
        assistant.showSuggestions(java.util.List.of(
                new com.harpoon.ai.AiSuggestion(com.harpoon.ai.AiSuggestion.Kind.NOTE, 1,
                        "The session cookie is set without HttpOnly; compare with the authenticated response. ".repeat(3)),
                new com.harpoon.ai.AiSuggestion(com.harpoon.ai.AiSuggestion.Kind.REQUESTER, 1, "")));
        list.add(assistant);
        CrawlerTab browserCrawl = new CrawlerTab(engine, noEntry);
        browserCrawl.getContent().lookupAll(".check-box").stream()
                .filter(n -> n instanceof CheckBox c && c.getText().equals("Browser mode"))
                .forEach(n -> ((CheckBox) n).setSelected(true));
        list.add(browserCrawl);
        list.add(new WebSocketTab(engine));
        list.add(new LiveStreamsTab(engine));
        list.add(new WebSocketReplayTab(engine, sample));
        list.add(new BrowserTab());
        list.add(new AccessControlTab(engine));
        list.add(new IdentityMatrixTab(engine, issues -> { }));
        list.add(new CollectionsTab(engine, e -> { }));
        list.add(new SessionRulesTab(engine.sessionRules, engine.upstream));
        list.add(new ExtensionsTab(engine.extensions));
        list.add(new EnvironmentsTab(engine.environments));
        list.add(new JwtTab(noText));
        list.add(new OobTab(new AtomicReference<>(new com.harpoon.core.OobServer("oob.test", 0, 0, "127.0.0.1")), "127.0.0.1"));
        list.add(new TlsProfilesTab(engine));
        list.add(new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }, () -> { }, actions));
        list.add(new ChecklistTab(com.harpoon.core.WstgChecklist.loadOrCreate(tmp.resolve("checklist.json")), () -> List.of(1L)));
        list.add(new CustomChecksTab(com.harpoon.core.check.CheckStore.discover(tmp.resolve("checks"), null),
                () -> java.util.List.of(), issues -> { }, null, engine.scope));
        return list;
    }

    // ---- komut paleti ve ortak Send-to menüsü ----

    /** HistoryTab bağlam menüsünün beklenen sırası ("|" = ayırıcı). */
    private static final List<String> HISTORY_MENU = List.of(
            "Open in GraphQL workbench", "Send to Requester (Ctrl/Cmd+R)", "Send to Fuzzer (Ctrl/Cmd+I)",
            "Send to Decoder", "Send to Inspector", "Save to Notebook", "|",
            "Copy URL", "Copy as", "|",
            "Send to Diff (A)", "Send to Diff (B)", "|",
            "Add to scope (host)", "Active scan (selected)", "Send to Access Control", "|",
            "Create finding…", "Tags…", "Toggle bookmark ★", "Export as HAR (selected)…", "Export as HAR (all)…", "WebSocket Replay…", "Target certificate…");

    private static List<String> menuLabels(ContextMenu menu) {
        return menu.getItems().stream().map(i -> i instanceof SeparatorMenuItem ? "|" : i.getText()).toList();
    }

    private static javafx.scene.control.MenuItem menuItem(ContextMenu menu, String label) {
        return menu.getItems().stream().filter(i -> label.equals(i.getText())).findFirst()
                .orElseThrow(() -> new AssertionError("no menu item: " + label));
    }

    @Test
    void historySendToMenuIncludesHarAndPreservesDestinations() throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HistoryTab tab = fx(() -> new HistoryTab(engine,
                e -> calls.add("requester:" + e.id()), e -> calls.add("fuzzer:" + e.id()),
                s -> calls.add("decoder:" + s.lines().findFirst().orElse("")),
                s -> calls.add("diffA:" + s.lines().findFirst().orElse("")),
                s -> calls.add("diffB:" + s.lines().findFirst().orElse("")),
                e -> calls.add("inspector:" + e.id()), e -> calls.add("scan:" + e.id()),
                e -> calls.add("access:" + e.id()), e -> calls.add("notebook:" + e.id()), () -> { },
                e -> calls.add("graphql:" + e.id())));
        TableView<Entry> table = field(tab, "table");
        ContextMenu menu = fx(table::getContextMenu);
        assertEquals(HISTORY_MENU, fx(() -> menuLabels(menu)));

        // Selection actions are no-ops without a selection. The all-entry export opens its own dialog.
        fx(() -> {
            menu.getItems().stream().filter(i -> !"Export as HAR (all)…".equals(i.getText())).forEach(i -> i.fire());
            return null;
        });
        assertTrue(calls.isEmpty(), calls.toString());

        fx(() -> {
            tab.add(entry(7));
            table.getSelectionModel().selectFirst();
            return null;
        });
        assertEquals(entry(7).id(), fx(() -> tab.selectedEntry().id()));
        for (String label : List.of("Open in GraphQL workbench", "Send to Requester (Ctrl/Cmd+R)",
                "Send to Fuzzer (Ctrl/Cmd+I)", "Send to Decoder", "Send to Inspector", "Save to Notebook",
                "Send to Diff (A)", "Send to Diff (B)", "Active scan (selected)", "Send to Access Control")) {
            fx(() -> {
                menuItem(menu, label).fire();
                return null;
            });
        }
        assertEquals(List.of("graphql:7", "requester:7", "fuzzer:7", "decoder:GET /p7 HTTP/1.1",
                "inspector:7", "notebook:7", "diffA:HTTP/1.1 200 OK", "diffB:HTTP/1.1 200 OK",
                "scan:7", "access:7"), calls);
    }

    @Test
    void siteMapSendToMenuKeepsItsItemsAndIsDisabledOnFolderNodes() throws Exception {
        Consumer<Entry> noEntry = e -> { };
        SiteMapTab tab = fx(() -> new SiteMapTab(noEntry, noEntry, noEntry, noEntry, engine.scope, () -> { }));
        TreeView<String> tree = field(tab, "tree");
        ContextMenu menu = fx(tree::getContextMenu);
        assertEquals(List.of("Send to Requester (Ctrl/Cmd+R)", "Send to Fuzzer (Ctrl/Cmd+I)", "Active scan",
                "Save to Notebook", "|", "Add to scope (host)", "|", "Copy URL", "Copy as", "Export as HAR (selected)…"),
                fx(() -> menuLabels(menu)));
        fx(() -> {
            tab.add(entry(3));
            menu.getOnShowing().handle(new javafx.stage.WindowEvent(null, javafx.stage.WindowEvent.WINDOW_SHOWING));
            return null;
        });
        assertTrue(fx(() -> menu.getItems().stream()
                .filter(i -> !(i instanceof SeparatorMenuItem)).allMatch(javafx.scene.control.MenuItem::isDisable)));
        fx(() -> {
            // host node -> "p3" leaf, the only node that carries an entry
            tree.getSelectionModel().select(tree.getRoot().getChildren().get(0).getChildren().get(0));
            menu.getOnShowing().handle(new javafx.stage.WindowEvent(null, javafx.stage.WindowEvent.WINDOW_SHOWING));
            return null;
        });
        assertTrue(fx(() -> menu.getItems().stream()
                .filter(i -> !(i instanceof SeparatorMenuItem)).noneMatch(javafx.scene.control.MenuItem::isDisable)));
    }

    @Test
    void sendToMenuCanBeBuiltFromRawRequestBytesWithoutReframingThem() throws Exception {
        byte[] wire = "POST /x?a=1 HTTP/1.1\r\nHost: t\r\nContent-Length: 999\r\n\r\nab".getBytes(StandardCharsets.ISO_8859_1);
        AtomicReference<Entry> got = new AtomicReference<>();
        ContextMenu menu = fx(() -> SendToMenu.forRequest(null, () -> wire, "t.example", 8443, true)
                .entry(SendToMenu.Destination.REQUESTER, got::set).build());
        fx(() -> {
            menu.getItems().get(0).fire();
            return null;
        });
        assertEquals("POST", got.get().method());
        assertEquals("/x?a=1", got.get().path());
        assertEquals("t.example", got.get().host());
        assertEquals(8443, got.get().port());
        assertTrue(got.get().tls());
        assertEquals(new String(wire, StandardCharsets.ISO_8859_1),
                new String(got.get().request(), StandardCharsets.ISO_8859_1)); // wrong Content-Length stays
    }

    /** Gruplu bir sekme düzeni (MainApp'in kurduğunun küçük hali) ve kayıt defteri. */
    private static TabPane commandTestTabs() {
        TabPane outer = new TabPane();
        outer.getTabs().addAll(
                MainApp.groupTab("Traffic", "#58a6ff", new Tab("HTTP History"), new Tab("Intercept")),
                MainApp.groupTab("Attack", "#f85149", new Tab("Requester"), new Tab("Fuzzer")),
                MainApp.groupTab("Analysis", "#d6a622", new Tab("Decoder"), new Tab("Diff")));
        return outer;
    }

    private static AppCommands.Hooks commandTestHooks(Supplier<Entry> historySelection, List<String> log) {
        return new AppCommands.Hooks(() -> log.add("new-requester"), () -> log.add("new-fuzzer"),
                () -> log.add("curl"), () -> log.add("shortcuts"), () -> log.add("wizard"),
                () -> log.add("palette"), () -> true, historySelection,
                e -> log.add("requester:" + e.id()), e -> log.add("fuzzer:" + e.id()), e -> log.add("scan:" + e.id()));
    }

    @Test
    void paletteHistoryCommandsHandOverTheFullMessageNotTheTablePreview() throws Exception {
        try (Engine own = new Engine(tmp.resolve("big-global"), tmp.resolve("big-project"), e -> { })) {
        byte[] head = "POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2097152\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] req = new byte[head.length + 2 * 1024 * 1024];
        System.arraycopy(head, 0, req, 0, head.length);
        java.util.Arrays.fill(req, head.length, req.length, (byte) 'a');
        Entry original = new Entry(0, System.currentTimeMillis(), false, "example.com", 80, "POST", "/big", 200,
                req, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 1);
        java.util.concurrent.CompletableFuture<Entry> stored = new java.util.concurrent.CompletableFuture<>();
        own.history.add(original, stored::complete);
        Entry preview = stored.get(20, TimeUnit.SECONDS);
        assertTrue(preview.request().length < req.length, "the stored row is only a preview");

        java.util.concurrent.CompletableFuture<Entry> got = new java.util.concurrent.CompletableFuture<>();
        AppCommands.Hooks h = new AppCommands.Hooks(() -> { }, () -> { }, () -> { }, () -> { }, () -> { },
                () -> { }, () -> true, () -> preview, HistoryTab.fullEntry(own, got::complete),
                e -> { }, e -> { });
        CommandRegistry registry = new CommandRegistry();
        fx(() -> {
            AppCommands.register(registry, commandTestTabs(), h);
            registry.all().stream().filter(c -> c.id().equals("history.selected.to-requester"))
                    .findFirst().orElseThrow().action().run();
            return null;
        });
        assertEquals(req.length, got.get(20, TimeUnit.SECONDS).request().length);
        }
    }

    @Test
    void sameTitledTabsInDifferentGroupsGetDistinctCommands() throws Exception {
        CommandRegistry registry = new CommandRegistry();
        fx(() -> {
            TabPane outer = new TabPane();
            outer.getTabs().addAll(
                    MainApp.groupTab("Alpha", "#58a6ff", new Tab("Settings"), new Tab("!!!")),
                    MainApp.groupTab("Beta", "#f85149", new Tab("settings"), new Tab("Settings"), new Tab("???")));
            AppCommands.register(registry, outer, commandTestHooks(() -> null, new ArrayList<>()));
            return null;
        });
        List<String> names = registry.all().stream().filter(c -> c.id().startsWith("goto."))
                .map(CommandRegistry.Command::name).toList();
        assertEquals(5, names.size());
        assertEquals(5, names.stream().distinct().count(), names.toString());
        assertTrue(names.contains("Go to Settings"), names.toString());
        assertTrue(names.contains("Go to settings (Beta)"), names.toString());
    }

    @Test
    void everyRegisteredCommandPredicateIsSafeWithNoSelectionAndSelectionCommandsAreOff() throws Exception {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        HistoryTab history = fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry,
                noEntry, noEntry, noEntry, () -> { }));
        CommandRegistry registry = fx(() -> {
            CommandRegistry r = new CommandRegistry();
            AppCommands.register(r, commandTestTabs(), commandTestHooks(history::selectedEntry, new ArrayList<>()));
            return r;
        });
        assertTrue(registry.all().size() >= 15, "expected tab and action commands, got " + registry.all().size());
        for (CommandRegistry.Command c : registry.all()) {
            // the raw predicate, not isEnabled(): isEnabled would hide an exception
            boolean enabled = fx(() -> c.enabled().getAsBoolean());
            assertEquals(!c.id().startsWith("history.selected."), enabled, c.id());
        }
        assertEquals(registry.all().size(), registry.all().stream().map(CommandRegistry.Command::id).distinct().count());
        // a History row becomes selected -> the three selection commands turn on
        fx(() -> {
            history.add(entry(5));
            ((TableView<?>) field(history, "table")).getSelectionModel().selectFirst();
            return null;
        });
        assertEquals(3, fx(() -> registry.search("selected history").size()));
    }

    @Test
    void paletteOpensFiltersAndRunsTheChosenCommand() throws Exception {
        List<String> log = new CopyOnWriteArrayList<>();
        TabPane outer = fx(UiSmokeTest::commandTestTabs);
        CommandRegistry registry = new CommandRegistry();
        fx(() -> {
            AppCommands.register(registry, outer, commandTestHooks(() -> null, log));
            return null;
        });
        CommandPalette palette = fx(() -> new CommandPalette(registry));
        fx(() -> {
            palette.show(null);
            return null;
        });
        assertTrue(fx(palette::isShowing));
        int everything = fx(() -> palette.shown().size());
        assertTrue(everything > 10);
        assertFalse(fx(() -> palette.shown().stream().anyMatch(c -> c.id().startsWith("history.selected."))),
                "commands that need a selection are not offered without one");

        fx(() -> {
            palette.queryField().setText("reque");
            return null;
        });
        List<String> ids = fx(() -> palette.shown().stream().map(CommandRegistry.Command::id).toList());
        assertTrue(ids.contains("goto.requester") && ids.contains("requester.new"), ids.toString());
        assertFalse(ids.contains("goto.decoder"), ids.toString());
        assertTrue(ids.size() < everything);

        fx(() -> {
            palette.queryField().setText("go dec");     // every word has to match, fuzzy
            return null;
        });
        assertEquals(List.of("goto.decoder"), fx(() -> palette.shown().stream().map(CommandRegistry.Command::id).toList()));
        fx(() -> {
            palette.queryField().setText("zzzzqq");
            return null;
        });
        assertTrue(fx(() -> palette.shown().isEmpty()));

        fx(() -> {
            palette.queryField().setText("go dec");
            palette.runSelected();                        // what Enter does
            return null;
        });
        fx(() -> null);                                    // the action is queued with runLater
        assertFalse(fx(palette::isShowing));
        assertEquals("Analysis", fx(() -> outer.getSelectionModel().getSelectedItem().getText()));
        assertEquals("Decoder", fx(() -> ((TabPane) outer.getSelectionModel().getSelectedItem().getContent())
                .getSelectionModel().getSelectedItem().getText()));
        assertTrue(log.isEmpty(), "focusing a tab must not trigger any other action: " + log);
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void paletteShortcutIsCtrlOrCmdShiftPAndSelectsTheOpenPaletteCommand() throws Exception {
        CommandRegistry registry = new CommandRegistry();
        fx(() -> {
            AppCommands.register(registry, commandTestTabs(), commandTestHooks(() -> null, new ArrayList<>()));
            return null;
        });
        boolean mac = System.getProperty("os.name", "").toLowerCase().contains("mac");
        KeyEvent press = new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.P, true, !mac, false, mac);
        assertEquals("palette.open", registry.byShortcut(press).id());
        KeyEvent withoutShift = new KeyEvent(KeyEvent.KEY_PRESSED, "", "", KeyCode.P, false, !mac, false, mac);
        assertNull(registry.byShortcut(withoutShift));
    }

    @Test
    void paletteFitsTheMinimumWindowInBothThemesWithoutTruncation() throws Exception {
        CommandRegistry registry = new CommandRegistry();
        fx(() -> {
            AppCommands.register(registry, commandTestTabs(), commandTestHooks(() -> null, new ArrayList<>()));
            return null;
        });
        CommandPalette palette = fx(() -> new CommandPalette(registry));
        fx(() -> {
            palette.show(null);
            return null;
        });
        Scene scene = fx(() -> palette.queryField().getScene());
        List<String> findings = new ArrayList<>();
        for (Theme theme : Theme.values()) {
            fx(() -> {
                theme.applyTo(scene);
                return null;
            });
            settle();
            findings.addAll(scanTruncation(scene.getRoot(), theme + " / command palette"));
        }
        fx(() -> {
            palette.close();
            return null;
        });
        assertTrue(findings.isEmpty(), "palette controls truncated:\n" + String.join("\n", findings));
    }

    // ---- filtre sorgu dili (History ve Logger) ----

    private static Entry queryRow(long id) {
        // her 100. satırın gövdesinde iğne var; durum kodu 200..599 döner; yöntem GET/POST değişir
        boolean needle = id % 100 == 0;
        String method = id % 2 == 0 ? "GET" : "POST";
        byte[] req = (method + " /item/" + id + " HTTP/1.1\r\nHost: bulk.example\r\n\r\n"
                + "x".repeat(1500) + (needle ? "needle-xyz" : "")).getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(id, System.currentTimeMillis(), false, "bulk.example", 80, method, "/item/" + id,
                200 + (int) (id % 4) * 100, req, res, 1);
    }

    private static HistoryTab queryHistory(int rows) throws Exception {
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        HistoryTab tab = fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry,
                noEntry, noEntry, () -> { }));
        List<Entry> list = new ArrayList<>();
        for (int i = 1; i <= rows; i++) {
            list.add(queryRow(i));
        }
        fx(() -> {
            tab.addAll(list);
            return null;
        });
        return tab;
    }

    private static int shownCount(HistoryTab tab) throws Exception {
        javafx.collections.transformation.FilteredList<Entry> shown = field(tab, "shown");
        return fx(shown::size);
    }

    private static void setFilter(HistoryTab tab, String text) throws Exception {
        TextField filter = field(tab, "filter");
        fx(() -> {
            filter.setText(text);
            return null;
        });
    }

    private static void awaitShown(HistoryTab tab, int expected) throws Exception {
        long deadline = System.currentTimeMillis() + 20_000;
        while (shownCount(tab) != expected && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(expected, shownCount(tab));
    }

    @Test
    void historyFilterKeepsPlainSubstringBehaviourAndUnderstandsQueries() throws Exception {
        HistoryTab tab = queryHistory(1_000);
        assertEquals(1_000, shownCount(tab));
        setFilter(tab, "/item/12");                 // plain text: item/12, 120..129, 1200.. -> 11 rows
        assertEquals(11, shownCount(tab));
        setFilter(tab, "post");                     // method, case-insensitive (plain)
        assertEquals(500, shownCount(tab));
        setFilter(tab, "method:POST status:300");   // odd ids with id%4==1 -> 250
        assertEquals(250, shownCount(tab));
        setFilter(tab, "status>=400 AND NOT method:GET");
        assertEquals(250, shownCount(tab));
        setFilter(tab, "");
        assertEquals(1_000, shownCount(tab));
    }

    @Test
    void historyShowsAHintForAnInvalidQueryAndFallsBackToPlainText() throws Exception {
        HistoryTab tab = queryHistory(50);
        QueryFilter queryFilter = field(tab, "queryFilter");
        javafx.scene.control.Label hint = queryFilter.hintLabel();
        assertFalse(fx(hint::isVisible));
        setFilter(tab, "status>=abc");
        assertTrue(fx(hint::isVisible));
        assertTrue(fx(hint::getText).startsWith("Not a valid query"), fx(hint::getText));
        assertEquals(0, shownCount(tab));            // nothing contains the literal text, and no error dialog
        setFilter(tab, "status>=300");
        assertFalse(fx(hint::isVisible));
        assertTrue(shownCount(tab) > 0);
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void tenThousandRowsFilterWithoutBlockingTheFxThreadAndBodySearchRunsInTheBackground() throws Exception {
        HistoryTab tab = queryHistory(10_000);
        long start = System.nanoTime();
        setFilter(tab, "method:POST status>=300");     // cheap query: evaluated on the FX thread
        long cheapMs = (System.nanoTime() - start) / 1_000_000;
        assertEquals(5_000, shownCount(tab));
        assertTrue(cheapMs < 3_000, "cheap query on 10k rows took " + cheapMs + " ms");

        start = System.nanoTime();
        setFilter(tab, "body:needle-xyz");             // reads 10k bodies: must be handed to a background thread
        long handoffMs = (System.nanoTime() - start) / 1_000_000;
        assertTrue(handoffMs < 1_500, "starting a body search blocked the FX thread for " + handoffMs + " ms");
        awaitShown(tab, 100);
        setFilter(tab, "body:re:\"needle-[a-z]{3}\" AND method:GET");
        awaitShown(tab, 100);
        setFilter(tab, "body:nothing-like-this");
        awaitShown(tab, 0);
        setFilter(tab, "");
        awaitShown(tab, 10_000);
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void aNewerKeystrokeSupersedesARunningBodySearch() throws Exception {
        HistoryTab tab = queryHistory(10_000);
        setFilter(tab, "body:nothing-like-this");
        setFilter(tab, "body:needle-xyz");
        setFilter(tab, "method:GET");                   // cheap query typed last wins
        awaitShown(tab, 5_000);
        Thread.sleep(300);                              // a late result of the older searches must not replace it
        assertEquals(5_000, shownCount(tab));
    }

    @Test
    void historyNoteAndColourQueriesFollowAnnotationChanges() throws Exception {
        Annotations annotations = Annotations.loadOrCreate(tmp.resolve("query-annotations.txt"));
        Consumer<Entry> noEntry = e -> { };
        Consumer<String> noText = s -> { };
        HistoryTab tab = fx(() -> new HistoryTab(engine, noEntry, noEntry, noText, noText, noText, noEntry, noEntry,
                noEntry, noEntry, () -> { }, noEntry,
                java.util.concurrent.CompletableFuture.completedFuture(new com.harpoon.core.SavedFilters()),
                annotations));
        fx(() -> {
            tab.addAll(List.of(queryRow(1), queryRow(2), queryRow(3)));
            return null;
        });
        setFilter(tab, "hasNote:true");
        assertEquals(0, shownCount(tab));
        annotations.set(2, "red", "look at me");
        long deadline = System.currentTimeMillis() + 5_000;
        while (shownCount(tab) != 1 && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(1, shownCount(tab));
        setFilter(tab, "colour:red");
        assertEquals(1, shownCount(tab));
        annotations.set(2, "", "");
        deadline = System.currentTimeMillis() + 5_000;
        while (shownCount(tab) != 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(0, shownCount(tab));
    }

    @Test
    void loggerFilterUsesTheSameQueryLanguage() throws Exception {
        LoggerTab tab = fx(() -> new LoggerTab(Annotations.loadOrCreate(tmp.resolve("logger-query.txt")),
                e -> { }, e -> { }));
        for (int i = 1; i <= 40; i++) {
            tab.add(queryRow(i));
        }
        fx(() -> null);
        TextField filter = field(tab, "filter");
        javafx.collections.transformation.FilteredList<Entry> shown = field(tab, "shown");
        fx(() -> {
            filter.setText("method:GET AND status:4xx");   // even ids with id%4==2 -> 10
            return null;
        });
        assertEquals(10, fx(shown::size));
        fx(() -> {
            filter.setText("item/4");                       // plain: 4, 40..49 within 1..40 -> 4 and 40
            return null;
        });
        assertEquals(2, fx(shown::size));
        fx(() -> {
            filter.setText("body:needle-xyz");
            return null;
        });
        long deadline = System.currentTimeMillis() + 10_000;
        while (fx(shown::size) != 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(0, fx(shown::size));                   // ids 100.. are not in this 40-row log
    }

    @Test
    void helpMenuOpensTheQuerySyntaxCheatSheetAndItFitsTheMinimumWindow() throws Exception {
        javafx.scene.control.MenuBar menuBar = fx(() -> MainApp.helpMenu(null));
        assertEquals("Filter query syntax", fx(() -> menuBar.getMenus().get(0).getItems().get(1).getText()));
        Dialog<Void> dialog = fx(QuerySyntaxDialog::create);
        fx(() -> {
            dialog.show();
            dialog.getDialogPane().applyCss();
            dialog.getDialogPane().layout();
            return null;
        });
        TextArea sheet = fx(() -> descendants(dialog.getDialogPane()).stream()
                .filter(n -> n instanceof TextArea).map(n -> (TextArea) n).findFirst().orElseThrow());
        assertTrue(fx(sheet::getText).contains("status>=400"));
        assertFalse(fx(sheet::isEditable));
        assertTrue(scanTruncation(dialog.getDialogPane(), "Filter query syntax").isEmpty(),
                "query syntax dialog controls are truncated");
        fx(() -> {
            dialog.close();
            return null;
        });
    }

    // ---- ortamlar (environments) ----

    @Test
    void environmentPickerFollowsTheStoreWithoutRestartAndWarnsAboutUnresolvedKeys() throws Exception {
        com.harpoon.core.EnvironmentStore store = com.harpoon.core.EnvironmentStore.inMemory();
        EnvironmentPicker picker = fx(() -> new EnvironmentPicker(store));
        assertEquals(List.of("(none)"), fx(() -> List.copyOf(picker.combo().getItems())));
        assertNull(fx(picker::selected));

        store.put(new com.harpoon.core.EnvironmentStore.Environment("dev", List.of(
                new com.harpoon.core.EnvironmentStore.Variable("user", "alice", false))));
        store.put(new com.harpoon.core.EnvironmentStore.Environment("prod", List.of()));
        fx(() -> null);
        assertEquals(List.of("(none)", "dev", "prod"), fx(() -> List.copyOf(picker.combo().getItems())));

        fx(() -> {
            picker.combo().setValue("dev");
            return null;
        });
        assertEquals("dev", fx(picker::selected));
        fx(() -> {
            picker.show(store.apply("GET /{{user}}/{{nope}}".getBytes(StandardCharsets.ISO_8859_1), "dev"));
            return null;
        });
        Label indicator = fx(picker::indicator);
        assertTrue(fx(indicator::isVisible));
        assertTrue(fx(indicator::getText).contains("Substituted: user"), fx(indicator::getText));
        assertTrue(fx(indicator::getText).contains("{{nope}}"), fx(indicator::getText));
        assertFalse(fx(indicator::getText).contains("alice"));

        store.delete("dev");                                 // selected environment disappears: back to (none)
        fx(() -> null);
        assertNull(fx(picker::selected));
        assertEquals("(none)", fx(() -> picker.combo().getValue()));
        fx(() -> {
            picker.show(null);
            return null;
        });
        assertFalse(fx(indicator::isVisible));
    }

    @Test
    void environmentManagerKeepsSecretsMaskedAndSavesThem() throws Exception {
        com.harpoon.core.EnvironmentStore store = com.harpoon.core.EnvironmentStore.inMemory();
        store.put(new com.harpoon.core.EnvironmentStore.Environment("dev", List.of(
                new com.harpoon.core.EnvironmentStore.Variable("host", "dev.example", false),
                new com.harpoon.core.EnvironmentStore.Variable("token", "S3CR3T", true))));
        EnvironmentsTab tab = fx(() -> new EnvironmentsTab(store));
        javafx.scene.control.ListView<String> names = field(tab, "names");
        TableView<EnvironmentsTab.Row> table = field(tab, "table");
        fx(() -> {
            names.getSelectionModel().select("dev");
            return null;
        });
        assertEquals(2, fx(() -> table.getItems().size()));
        // the secret cell renders the mask, the plain one its value
        List<String> shown = fx(() -> {
            TabPane pane = new TabPane(tab);
            Scene sc = new Scene(pane, 900, 600);
            Stage st = new Stage();
            st.setScene(sc);
            st.show();
            pane.applyCss();
            pane.layout();
            List<String> texts = descendants(table).stream()
                    .filter(n -> n instanceof javafx.scene.control.TableCell<?, ?> c && c.getText() != null)
                    .map(n -> ((javafx.scene.control.TableCell<?, ?>) n).getText()).toList();
            st.hide();
            return texts;
        });
        assertTrue(shown.contains(com.harpoon.core.EnvironmentStore.MASK), shown.toString());
        assertTrue(shown.contains("dev.example"), shown.toString());
        assertFalse(shown.contains("S3CR3T"), shown.toString());

        fx(() -> {
            table.getItems().get(0).value.set("changed.example");
            ((Button) field(tab, "save")).fire();
            return null;
        });
        assertEquals("changed.example", store.get("dev").variables().get(0).value());
        assertEquals("S3CR3T", store.get("dev").variables().get(1).value());   // untouched secret is kept
        assertTrue(store.get("dev").variables().get(1).secret());
    }

    @Test
    void requesterSendsExactlyTheTypedBytesUnlessCookieJarApplicationIsTicked() throws Exception {
        long now = System.currentTimeMillis();
        engine.cookies.receive("jarsid=FROM-JAR; Path=/", "127.0.0.1", "/", false, now);
        engine.cookies.receive("typed=JAR-COPY; Path=/", "127.0.0.1", "/", false, now);
        List<String> seen = java.util.Collections.synchronizedList(new ArrayList<>());
        java.net.ServerSocket server = captureServer(seen);
        try {
            String typed = "GET /p HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: typed=1\r\n\r\n";
            Entry source = new Entry(1, 0, false, "127.0.0.1", server.getLocalPort(), "GET", "/p", 0,
                    typed.getBytes(StandardCharsets.ISO_8859_1), null, 0);
            RequesterTab tab = fx(() -> new RequesterTab(engine, "jar", source, s -> { }));
            CheckBox apply = field(tab, "applyCookieJar");
            Button send = field(tab, "send");
            assertFalse(fx(apply::isSelected), "off by default");
            fx(() -> { send.fire(); return null; });
            for (long end = System.currentTimeMillis() + 15_000; seen.isEmpty() && System.currentTimeMillis() < end; ) Thread.sleep(25);
            assertEquals(typed, seen.getFirst(), "opt-in off: byte-for-byte what was typed");
            for (long end = System.currentTimeMillis() + 5_000; fx(send::isDisabled) && System.currentTimeMillis() < end; ) Thread.sleep(25);
            fx(() -> { apply.setSelected(true); send.fire(); return null; });
            for (long end = System.currentTimeMillis() + 15_000; seen.size() < 2 && System.currentTimeMillis() < end; ) Thread.sleep(25);
            assertEquals("GET /p HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: typed=1; jarsid=FROM-JAR\r\n\r\n", seen.get(1),
                    "the typed cookie wins, the jar adds only what is missing");
            Label info = field(tab, "appliedInfo");
            for (long end = System.currentTimeMillis() + 5_000; !fx(info::getText).contains("Cookie jar") && System.currentTimeMillis() < end; ) Thread.sleep(25);
            assertTrue(fx(info::getText).contains("Cookie jar: +jarsid"), fx(info::getText));
        } finally {
            server.close();
            engine.cookies.clear();
        }
    }

    @Test
    void cookieJarTabGroupsByDomainMasksValuesAndEdits() throws Exception {
        com.harpoon.core.CookieJar jar = com.harpoon.core.CookieJar.inMemory();
        long now = System.currentTimeMillis();
        jar.receive("sid=SECRET-VALUE-123; Max-Age=86400; HttpOnly", "a.example", "/", false, now);
        jar.receive("lang=en", "a.example", "/", false, now);
        jar.receive("other=1; Domain=b.example", "www.b.example", "/", false, now);
        CookieJarTab tab = fx(() -> new CookieJarTab(jar));
        javafx.scene.control.TreeTableView<com.harpoon.core.CookieJar.Cookie> tree = field(tab, "tree");
        assertEquals(2, fx(() -> tree.getRoot().getChildren().size()), "one group per domain");
        assertEquals("a.example  (2)", fx(() -> ((Label) tree.getRoot().getChildren().getFirst().getGraphic()).getText()));
        assertFalse(com.harpoon.ui.CookieJarTab.mask("SECRET-VALUE-123").contains("SECRET"));
        assertTrue(com.harpoon.ui.CookieJarTab.expiry(jar.all().get(1), now).startsWith("in "), com.harpoon.ui.CookieJarTab.expiry(jar.all().get(1), now));
        assertEquals("Session", com.harpoon.ui.CookieJarTab.expiry(jar.all().getFirst(), now));
        TextField search = field(tab, "search"), name = field(tab, "name"), value = field(tab, "value"), domain = field(tab, "domain"),
                expires = field(tab, "expires");
        fx(() -> { search.setText("b.ex"); return null; });
        assertEquals(1, fx(() -> tree.getRoot().getChildren().size()));
        fx(() -> {
            search.setText("");
            name.setText("added"); value.setText("v"); domain.setText("c.example"); expires.setText("+7d");
            tab.saveForm();
            return null;
        });
        assertTrue(jar.all().stream().anyMatch(c -> c.name().equals("added") && c.persistent()));
        fx(() -> { expires.setText("next tuesday"); name.setText("bad"); tab.saveForm(); return null; });
        assertTrue(jar.all().stream().noneMatch(c -> c.name().equals("bad")), "an unreadable expiry is refused");
        assertEquals(3, fx(() -> tree.getRoot().getChildren().size()));
    }

    @Test
    void requesterAppliesTheChosenEnvironmentBeforeSendingAndShowsWhatWasSubstituted() throws Exception {
        engine.environments.put(new com.harpoon.core.EnvironmentStore.Environment("requester-env", List.of(
                new com.harpoon.core.EnvironmentStore.Variable("who", "alice", false),
                new com.harpoon.core.EnvironmentStore.Variable("key", "S3CR3T-KEY", true))));
        java.net.ServerSocket server = new java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"));
        AtomicReference<String> seen = new AtomicReference<>();
        Thread t = new Thread(() -> {
            try (java.net.Socket s = server.accept()) {
                StringBuilder sb = new StringBuilder();
                java.io.InputStream in = s.getInputStream();
                while (!sb.toString().endsWith("\r\n\r\n")) {
                    int c = in.read();
                    if (c < 0) {
                        break;
                    }
                    sb.append((char) c);
                }
                seen.set(sb.toString());
                s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .getBytes(StandardCharsets.ISO_8859_1));
                s.getOutputStream().flush();
            } catch (java.io.IOException ignored) {
                // server closed
            }
        });
        t.setDaemon(true);
        t.start();
        try {
            byte[] req = "GET /u/{{who}}?k={{key}}&z={{unknown}} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1);
            Entry source = new Entry(1, 0, false, "127.0.0.1", server.getLocalPort(), "GET", "/", 0, req, null, 0);
            RequesterTab tab = fx(() -> new RequesterTab(engine, "env", source, s -> { }));
            EnvironmentPicker picker = field(tab, "environment");
            Button send = field(tab, "send");
            BodyPane request = field(tab, "request");
            fx(() -> {
                picker.combo().setValue("requester-env");
                send.fire();
                return null;
            });
            long deadline = System.currentTimeMillis() + 15_000;
            while (seen.get() == null && System.currentTimeMillis() < deadline) {
                Thread.sleep(25);
            }
            assertNotNull(seen.get(), "the request never reached the server");
            assertTrue(seen.get().startsWith("GET /u/alice?k=S3CR3T-KEY&z={{unknown}} HTTP/1.1"), seen.get());
            assertTrue(fx(picker.indicator()::getText).contains("{{unknown}}"));
            assertFalse(fx(picker.indicator()::getText).contains("S3CR3T"));
            // the editor keeps the placeholders, so no secret ever shows in the request pane
            assertTrue(fx(request::rawText).contains("{{key}}"));
            assertFalse(fx(request::rawText).contains("S3CR3T"));
        } finally {
            server.close();
            engine.environments.delete("requester-env");
        }
    }

    @Test
    void jwtTabVerifiesWithAJwksKeyPickedByKidAndExplainsConfusion() throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        java.security.KeyPair kp = g.generateKeyPair();
        String jwks = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"other\",\"k\":\"AQID\"},"
                + com.harpoon.core.Jwk.toJson(kp.getPublic(), null, "ec-1", false) + "]}";
        String token = com.harpoon.core.Jwt.sign("{\"alg\":\"ES256\",\"kid\":\"ec-1\"}", "{\"sub\":\"a\"}", "ES256",
                com.harpoon.core.Jwk.parse(com.harpoon.core.Jwk.toJson(kp.getPublic(), kp.getPrivate(), "ec-1", true)));
        JwtTab tab = fx(() -> new JwtTab(s -> { }));
        TextField tokenField = field(tab, "tokenField");
        Label status = field(tab, "verifyStatusLabel");
        Label notes = field(tab, "notesLabel");
        String result = fx(() -> {
            tokenField.setText(token);
            ((Button) field(tab, "decodeButton")).fire();
            tab.loadKeys(jwks);
            ((Button) field(tab, "verifyButton")).fire();
            return status.getText() + "|" + tab.selectedKey().kid();
        });
        assertEquals("Valid signature|ec-1", result, "the kid in the header selects the key from the set");
        String confusion = fx(() -> {
            @SuppressWarnings("unchecked")
            var algCombo = (javafx.scene.control.ComboBox<String>) field(tab, "algCombo");
            algCombo.setValue("HS256");
            return notes.getText();
        });
        assertTrue(confusion.contains("Key confusion"), confusion);
    }

    @Test
    void scansTabShowsQueuedJobsAndEnablesTheRightButtons() throws Exception {
        ScansTab tab = fx(() -> new ScansTab(engine.scans));
        engine.scans.ready().get(5, java.util.concurrent.TimeUnit.SECONDS);
        engine.scope.addTransient("127.0.0.1");
        // Passive job sends nothing, so it is safe to create in a UI test.
        Entry e = entry(3);
        com.harpoon.core.scan.ScanJob job = engine.scans.submitScan("ui job",
                com.harpoon.core.scan.ScanProfile.PASSIVE, List.of(e), false).get(5, java.util.concurrent.TimeUnit.SECONDS);
        TableView<com.harpoon.core.scan.ScanJob> table = field(tab, "table");
        long end = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < end && fx(() -> table.getItems().stream()
                .noneMatch(j -> j.id() == job.id() && j.state().terminal()))) {
            Thread.sleep(50);
        }
        assertTrue(fx(() -> table.getItems().stream().anyMatch(j -> j.id() == job.id() && j.state().terminal())));
        fx(() -> {
            table.getSelectionModel().selectLast();
            return null;
        });
        List<String> labels = fx(() -> ((javafx.scene.layout.FlowPane) ((javafx.scene.layout.VBox)
                ((javafx.scene.layout.BorderPane) tab.getContent()).getTop()).getChildren().get(1)).getChildren().stream()
                .map(n -> ((Button) n).getText() + (((Button) n).isDisable() ? "-off" : "-on")).toList());
        assertEquals(List.of("Pause-off", "Resume-off", "Cancel-off", "Remove-on"), labels);
        engine.scans.remove(job.id());
    }

    @Test
    void identityMatrixPreviewsStateChangingRequestsAndNeverSendsThemUnconfirmed() throws Exception {
        engine.scope.addTransient("matrix.test");
        IdentityMatrixTab tab = fx(() -> new IdentityMatrixTab(engine, issues -> { }));
        TextField host = field(tab, "host");
        javafx.scene.control.TextArea baseline = field(tab, "baseline");
        CheckBox dryRun = field(tab, "dryRun");
        CheckBox confirm = field(tab, "confirm");
        TableView<IdentityMatrixTab.MatrixRow> grid = field(tab, "grid");
        Label status = field(tab, "status");
        Button run = field(tab, "run");
        fx(() -> {
            host.setText("matrix.test");
            confirm.setSelected(true);
            baseline.setText("DELETE /items/1 HTTP/1.1\nHost: matrix.test\nAuthorization: Bearer X\n\n");
            return null;
        });
        assertTrue(fx(dryRun::isSelected), "a state-changing request starts as a dry run");
        assertFalse(fx(confirm::isSelected), "and clears the confirmation");
        fx(() -> {
            run.fire();
            return null;
        });
        long deadline = System.currentTimeMillis() + 15_000;
        while (fx(() -> grid.getItems().isEmpty()) && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals(3, fx(() -> grid.getItems().size()));
        assertTrue(fx(status::getText).startsWith("Preview only"), fx(status::getText));
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    // ---- BodyPane JSON modu ----

    private static javafx.scene.control.ToggleButton modeButton(BodyPane pane, String label) {
        return descendants(pane.modeBar()).stream()
                .filter(n -> n instanceof javafx.scene.control.ToggleButton b && label.equals(b.getText()))
                .map(n -> (javafx.scene.control.ToggleButton) n).findFirst().orElseThrow();
    }

    @Test
    void jsonModeIsOnlyAvailableForJsonBodiesAndFallsBackGracefully() throws Exception {
        BodyPane pane = fx(() -> new BodyPane(true));
        javafx.scene.control.ToggleButton json = fx(() -> modeButton(pane, "JSON"));
        fx(() -> {
            pane.showHeadAndBody("POST / HTTP/1.1\nContent-Type: application/json\n\n{\"a\":1}", StandardCharsets.UTF_8);
            return null;
        });
        assertFalse(fx(json::isDisable));
        fx(() -> {
            json.setSelected(true);
            return null;
        });
        assertTrue(fx(() -> pane.jsonPane().isVisible()));
        // the body becomes invalid JSON: the button is disabled and the pane returns to Raw instead of failing
        fx(() -> {
            pane.showHeadAndBody("POST / HTTP/1.1\n\n{\"a\":", StandardCharsets.UTF_8);
            return null;
        });
        assertTrue(fx(json::isDisable));
        assertFalse(fx(() -> pane.jsonPane().isVisible()));
        assertEquals("POST / HTTP/1.1\n\n{\"a\":", fx(pane::rawText));
        fx(() -> {
            pane.showPlain("(no response received)");
            return null;
        });
        assertTrue(fx(json::isDisable));
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void switchingRawToJsonAndBackWithoutEditsIsByteIdentical() throws Exception {
        BodyPane pane = fx(() -> new BodyPane(true));
        String messy = "POST /x HTTP/1.1\nContent-Type: application/json\n\n{ \"b\" :  1.50,\n  \"a\":[1,   2],\"e\":\"\\u00e9\" }";
        fx(() -> {
            pane.showHeadAndBody(messy, StandardCharsets.UTF_8);
            return null;
        });
        javafx.scene.control.ToggleButton json = fx(() -> modeButton(pane, "JSON"));
        javafx.scene.control.ToggleButton raw = fx(() -> modeButton(pane, "Raw"));
        for (int i = 0; i < 3; i++) {
            fx(() -> {
                json.setSelected(true);
                return null;
            });
            fx(() -> {
                raw.setSelected(true);
                return null;
            });
        }
        assertEquals(messy, fx(pane::rawText));
        assertEquals(messy, fx(() -> pane.area().getText()));
    }

    @Test
    void treeEditsRewriteTheRawTextKeepingHeadersAndKeyOrder() throws Exception {
        BodyPane pane = fx(() -> new BodyPane(true));
        List<String> edits = new CopyOnWriteArrayList<>();
        fx(() -> {
            pane.setOnRawEdited(edits::add);
            pane.showHeadAndBody("POST /x HTTP/1.1\nContent-Type: application/json\n\n{\"z\":1,\"list\":[1,{\"k\":\"v\"}]}",
                    StandardCharsets.UTF_8);
            modeButton(pane, "JSON").setSelected(true);
            return null;
        });
        JsonTreePane tree = fx(pane::jsonPane);
        fx(() -> {
            tree.commitValue("/list/1/k", "changed");
            return null;
        });
        String expected = "POST /x HTTP/1.1\nContent-Type: application/json\n\n{\"z\":1,\"list\":[1,{\"k\":\"changed\"}]}";
        assertEquals(expected, fx(pane::rawText));
        assertEquals(List.of(expected), edits);
        fx(() -> {
            modeButton(pane, "Raw").setSelected(true);
            return null;
        });
        assertEquals(expected, fx(() -> pane.area().getText()));
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void collectionsTabShowsSavedRequestsOpensThemAndRunsOnlyInScope() throws Exception {
        com.harpoon.core.RequesterCollections store = engine.requesterCollections;
        byte[] req = "GET /saved HTTP/1.1\r\nHost: coll.example\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        int c = store.addCollection("ui-collection");
        store.addTab(c, new com.harpoon.core.RequesterCollections.Tab("saved one", "coll.example", 80, false, false, req, List.of()));
        AtomicReference<Entry> opened = new AtomicReference<>();
        CollectionsTab tab = fx(() -> new CollectionsTab(engine, opened::set));
        javafx.scene.control.TreeView<CollectionsTab.Ref> tree = field(tab, "tree");
        fx(() -> null);
        Object ref = fx(() -> {
            javafx.scene.control.TreeItem<CollectionsTab.Ref> col = tree.getRoot().getChildren().stream()
                    .filter(i -> i.getValue().label().startsWith("ui-collection")).findFirst().orElseThrow();
            tree.getSelectionModel().select(col.getChildren().get(0));
            return col.getChildren().get(0).getValue().label();
        });
        assertTrue(ref.toString().contains("GET /saved"), ref.toString());
        // open in Requester
        fx(() -> {
            tree.getOnMouseClicked();
            return null;
        });
        Button open = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof Button b && "Open in Requester".equals(b.getText())).map(n -> (Button) n).findFirst().orElseThrow());
        fx(() -> {
            open.fire();
            return null;
        });
        assertEquals("coll.example", opened.get().host());
        assertEquals(new String(req, StandardCharsets.ISO_8859_1), new String(opened.get().request(), StandardCharsets.ISO_8859_1));
        // run: the host is not in scope, so it is skipped and never sent
        Button run = field(tab, "run");
        fx(() -> {
            tree.getSelectionModel().select(tree.getRoot().getChildren().stream()
                    .filter(i -> i.getValue().label().startsWith("ui-collection")).findFirst().orElseThrow());
            run.fire();
            return null;
        });
        javafx.collections.ObservableList<String[]> results = field(tab, "results");
        long deadline = System.currentTimeMillis() + 10_000;
        while (fx(() -> results.isEmpty() || "waiting".equals(results.get(0)[1])) && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        assertEquals("SKIPPED", fx(() -> results.get(0)[1]));
        store.deleteCollection(store.size() - 1);
    }

    @Test
    void aTagSetInHistoryIsVisibleAndFilterableInNotebookForTheSameRequest() throws Exception {
        com.harpoon.core.TagStore tags = engine.tags;
        Notebook notebook = Notebook.loadOrCreate(tmp.resolve("tag-notebook.txt"));
        Entry tagged = entry(9101);
        Entry other = entry(9102);
        notebook.add("tagged one", "", tagged);
        notebook.add("plain one", "", other);
        HistoryTab history = queryHistory(0);
        fx(() -> {
            history.addAll(List.of(tagged, other));
            ((TableView<?>) field(history, "table")).getSelectionModel().selectFirst();
            return null;
        });
        // the History context menu offers tags; set the tag the way its dialog does
        tags.addTag(com.harpoon.core.TagStore.history(9101), "ui-auth");
        tags.setBookmarked(com.harpoon.core.TagStore.history(9101), true);
        fx(() -> null);

        NotebookTab tab = fx(() -> new NotebookTab(notebook, e -> { }, tags));
        javafx.scene.control.ListView<Notebook.Saved> list = field(tab, "list");
        TagFilterBar filter = field(tab, "tagFilter");
        assertEquals(2, fx(() -> list.getItems().size()));
        fx(() -> {
            filter.tag().setValue("ui-auth");
            return null;
        });
        assertEquals(List.of("tagged one"), fx(() -> list.getItems().stream().map(Notebook.Saved::title).toList()));
        fx(() -> {
            filter.tag().setValue(TagFilterBar.ANY);
            filter.bookmarksOnly().setSelected(true);
            filter.bookmarksOnly().fire();
            filter.bookmarksOnly().setSelected(true);
            return null;
        });
        fx(() -> {
            tab.refresh();
            return null;
        });
        assertEquals(List.of("tagged one"), fx(() -> list.getItems().stream().map(Notebook.Saved::title).toList()));

        // and the History tag filter works on the same tag together with the query field
        TagFilterBar historyFilter = field(history, "tagFilter");
        fx(() -> {
            historyFilter.tag().setValue("ui-auth");
            return null;
        });
        assertEquals(1, shownCount(history));
        setFilter(history, "p9102");
        assertEquals(0, shownCount(history));
        setFilter(history, "");
        assertEquals(1, shownCount(history));

        // deleting the definition removes the usage everywhere
        tags.deleteTag("ui-auth");
        tags.setBookmarked(com.harpoon.core.TagStore.history(9101), false);
        fx(() -> null);
        fx(() -> null);
        assertEquals(com.harpoon.core.TagStore.history(9101), com.harpoon.core.TagStore.keyFor(notebook.all().get(0)));
        assertTrue(tags.tagsOf(com.harpoon.core.TagStore.history(9101)).isEmpty());
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void tagEditorDialogAddsAndRemovesChipsAndFits() throws Exception {
        com.harpoon.core.TagStore store = com.harpoon.core.TagStore.inMemory();
        com.harpoon.core.TagStore.Key key = com.harpoon.core.TagStore.history(5);
        Dialog<Void> dialog = fx(() -> TagEditor.create(store, key, "GET /x"));
        fx(() -> {
            dialog.show();
            return null;
        });
        javafx.scene.control.ComboBox<?> input = fx(() -> descendants(dialog.getDialogPane()).stream()
                .filter(n -> n instanceof javafx.scene.control.ComboBox<?>).map(n -> (javafx.scene.control.ComboBox<?>) n)
                .findFirst().orElseThrow());
        Button add = fx(() -> descendants(dialog.getDialogPane()).stream()
                .filter(n -> n instanceof Button b && "Add tag".equals(b.getText())).map(n -> (Button) n).findFirst().orElseThrow());
        fx(() -> {
            input.getEditor().setText("Login-Flow");
            add.fire();
            return null;
        });
        assertEquals(java.util.Set.of("login-flow"), store.tagsOf(key));
        assertTrue(scanTruncation(dialog.getDialogPane(), "Tag editor").isEmpty());
        fx(() -> {
            dialog.close();
            return null;
        });
    }

    @Test
    void findingsToolbarOffersSarifAndDefectDojoNextToTheExistingExports() throws Exception {
        IssuesTab tab = fx(() -> new IssuesTab(com.harpoon.core.FindingStore.inMemory()));
        findButton(tab.getContent(), "Export JSON");
        findButton(tab.getContent(), "Export CSV");
        findButton(tab.getContent(), "Export SARIF");
        List<String> dojo = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof javafx.scene.control.MenuButton m && "Export DefectDojo".equals(m.getText()))
                .map(n -> ((javafx.scene.control.MenuButton) n).getItems().stream().map(javafx.scene.control.MenuItem::getText).toList())
                .findFirst().orElseThrow(() -> new AssertionError("no DefectDojo export menu")));
        assertEquals(List.of("Generic Findings JSON…", "Generic Findings CSV…"), dojo);
        // DefectDojo picks its parser by file name, so a name typed without the extension gets it appended.
        assertEquals("out.csv", IssuesTab.ToolFormat.DEFECTDOJO_CSV.target(new java.io.File("out")).getFileName().toString());
        assertEquals("out.json", IssuesTab.ToolFormat.DEFECTDOJO_JSON.target(new java.io.File("out.json")).getFileName().toString());
        assertEquals("log.sarif.json", IssuesTab.ToolFormat.SARIF.target(new java.io.File("log.sarif.json")).getFileName().toString());
        assertEquals("log.sarif", IssuesTab.ToolFormat.SARIF.target(new java.io.File("log")).getFileName().toString());
    }

    @Test
    void findingsWorkbenchShowsEvidenceAndChangesStatusInBulkAndByFilter() throws Exception {
        com.harpoon.core.FindingStore store = com.harpoon.core.FindingStore.inMemory();
        IssuesTab tab = fx(() -> new IssuesTab(store));
        fx(() -> {
            tab.add(List.of(new Issue(Severity.MEDIUM, "Weak cookie", "no HttpOnly", "w.example", "/a")), entry(31));
            tab.add(List.of(new Issue(Severity.HIGH, "Reflected input", "marker reflected", "w.example", "/b")), entry(32));
            tab.add(List.of(new Issue(Severity.MEDIUM, "Weak cookie", "no HttpOnly", "w.example", "/a")), entry(31)); // re-scan
            return null;
        });
        TableView<com.harpoon.core.Finding> table = field(tab, "table");
        assertEquals(2, fx(() -> table.getItems().size()));
        fx(() -> {
            table.getSelectionModel().select(0);
            return null;
        });
        BodyPane evidence = field(tab, "evidenceRequest");
        assertTrue(fx(evidence::rawText).startsWith("GET /p31"), fx(evidence::rawText));
        // bulk status on a multi-selection
        fx(() -> {
            table.getSelectionModel().selectAll();
            tab.setStatusOfSelected(com.harpoon.core.Finding.Status.CONFIRMED);
            return null;
        });
        assertTrue(store.all().stream().allMatch(f -> f.status() == com.harpoon.core.Finding.Status.CONFIRMED));
        // status filter
        javafx.scene.control.ComboBox<String> statusFilter = field(tab, "statusFilter");
        fx(() -> {
            statusFilter.setValue("OPEN");
            return null;
        });
        assertEquals(0, fx(() -> table.getItems().size()));
        fx(() -> {
            statusFilter.setValue("CONFIRMED");
            return null;
        });
        assertEquals(2, fx(() -> table.getItems().size()));
        // notes through the editor
        TextField note = field(tab, "newNote");
        fx(() -> {
            table.getSelectionModel().clearAndSelect(0);
            note.setText("checked by hand");
            note.fireEvent(new javafx.event.ActionEvent());
            return null;
        });
        long id = fx(() -> table.getItems().get(0).id());
        assertEquals("checked by hand", store.get(id).notes().get(0).text());
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void theEvidencePickerAndCaptionNameEachSnapshotsRoleAndShowItsOobEvents() throws Exception {
        com.harpoon.core.FindingStore store = com.harpoon.core.FindingStore.inMemory();
        IssuesTab tab = fx(() -> new IssuesTab(store));
        byte[] res = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        Issue active = new Issue(Severity.HIGH, "Out-of-band (OOB) interaction observed: url", "connected back",
                "w.example", "/fetch?url=x").withEvidence(List.of(
                new Issue.Evidence("baseline", "GET /fetch?url=x HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), res, 11),
                new Issue.Evidence("mutation", "GET /fetch?url=http://oob/t HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                        res, 4012, "1 OOB event(s)\nHTTP from 198.51.100.7:40000 at 2026-11-03T00:00:00Z")));
        fx(() -> {
            tab.add(List.of(active));
            return null;
        });
        TableView<com.harpoon.core.Finding> table = field(tab, "table");
        javafx.scene.control.ComboBox<com.harpoon.core.Finding.Evidence> picker = field(tab, "evidencePicker");
        Label caption = field(tab, "evidenceCaption");
        Label oob = field(tab, "evidenceOob");
        fx(() -> {
            table.getSelectionModel().select(0);
            return null;
        });
        // The first snapshot is the baseline; it triggered no OOB interaction.
        assertTrue(fx(caption::getText).contains("baseline (the original request, sent again)"), fx(caption::getText));
        assertFalse(fx(oob::isVisible));
        String choice = fx(() -> IssuesTab.evidenceChoice(picker.getItems().get(1)));
        assertTrue(choice.matches("#\\d+  mutation  GET /fetch\\?url=http://oob/t HTTP/1\\.1  \\(4012 ms\\)"), choice);

        fx(() -> {
            picker.setValue(picker.getItems().get(1));
            return null;
        });
        assertTrue(fx(caption::getText).contains("mutation (the test request)  ·  4012 ms"), fx(caption::getText));
        assertTrue(fx(oob::isVisible));
        assertTrue(fx(oob::getText).contains("HTTP from 198.51.100.7:40000"), fx(oob::getText));
        BodyPane request = field(tab, "evidenceRequest");
        assertTrue(fx(request::rawText).startsWith("GET /fetch?url=http://oob/t"), fx(request::rawText));

        // A manual finding's snapshot has no role: the picker and the caption say nothing about one.
        com.harpoon.core.Finding manual = fx(() -> store.createFromExchange(entry(51), "Manual", Severity.MEDIUM, ""));
        com.harpoon.core.Finding.Evidence plain = manual.evidence().get(0);
        assertTrue(IssuesTab.evidenceChoice(plain).matches("#\\d+  GET /p51 HTTP/1\\.1  \\(1 ms\\)"), IssuesTab.evidenceChoice(plain));
        assertTrue(IssuesTab.evidenceCaption(plain).matches("Snapshot #\\d+  ·  1 ms"), IssuesTab.evidenceCaption(plain));
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void reportSelectionUsesSelectedOrAllProjectFindingsRegardlessOfFilter() throws Exception {
        var store = com.harpoon.core.FindingStore.inMemory();
        IssuesTab tab = fx(() -> new IssuesTab(store));
        fx(() -> {
            tab.add(List.of(new Issue(Severity.HIGH, "One", "proof", "report.example", "/one")), entry(41));
            tab.add(List.of(new Issue(Severity.LOW, "Two", "proof", "report.example", "/two")), entry(42));
            return null;
        });
        TableView<com.harpoon.core.Finding> table = field(tab, "table");
        javafx.scene.control.ComboBox<String> filter = field(tab, "severityFilter");
        fx(() -> { filter.setValue("High"); table.getSelectionModel().selectFirst(); return null; });
        assertEquals(1, fx(() -> tab.reportFindings(true).size()));
        assertEquals(2, fx(() -> tab.reportFindings(false).size()));
        var dialog = fx(() -> new ReportDialog(tab.reportFindings(true), tab.reportFindings(false)));
        fx(() -> {
            assertTrue(descendants(tab.getContent()).stream().filter(Button.class::isInstance).map(Button.class::cast)
                    .anyMatch(b -> "Generate report".equals(b.getText())));
            assertTrue(descendants(dialog.getDialogPane()).stream().filter(Label.class::isInstance).map(Label.class::cast)
                    .anyMatch(l -> l.getText().contains("Save as PDF")));
            assertTrue(descendants(dialog.getDialogPane()).stream().filter(CheckBox.class::isInstance).map(CheckBox.class::cast)
                    .noneMatch(CheckBox::isSelected));
            var result = dialog.getResultConverter().call(javafx.scene.control.ButtonType.OK);
            assertTrue(result.selectedOnly()); assertTrue(result.html()); assertFalse(result.includeSecrets());
            assertNotNull(result.asOf());
            return null;
        });
    }

    @Test
    void mutationMatrixDefaultsToNoPresetsAndReusesDiffForTheSelectedPair() throws Exception {
        var target = new com.harpoon.mutation.MutationMatrix.Target("127.0.0.1", 80, false);
        MutationMatrixTab tab = fx(() -> new MutationMatrixTab(engine, target, entry(1).request()));
        javafx.scene.control.ListView<com.harpoon.mutation.Mutation.Preset> presets = field(tab, "presets");
        assertTrue(fx(() -> presets.getSelectionModel().getSelectedItems().isEmpty()));
        TableView<com.harpoon.mutation.MutationMatrix.Result> table = field(tab, "results");
        Entry a = entry(1), b = entry(2);
        var fp = com.harpoon.mutation.ResponseFingerprint.of(a.response(), List.of(), 1);
        var base = new com.harpoon.mutation.MutationMatrix.Exchange(a, fp, false, "");
        var changed = new com.harpoon.mutation.MutationMatrix.Exchange(b, fp, false, "");
        var row = new com.harpoon.mutation.MutationMatrix.Result("test", changed, base, base);
        fx(() -> { table.getItems().add(row); table.getSelectionModel().selectFirst(); return null; });
        DiffTab diffView = field(tab, "diffView");
        TextArea left = field(diffView, "a"), right = field(diffView, "b");
        assertTrue(fx(left::getText).contains("GET /p1"));
        assertTrue(fx(right::getText).contains("GET /p2"));
        Button run = field(tab, "run"); Button cancel = field(tab, "cancel");
        assertFalse(fx(run::isDisabled)); assertTrue(fx(cancel::isDisabled));
        fx(() -> { presets.getSelectionModel().clearSelection(); run.fire(); return null; });
        Label status = field(tab, "status"); assertTrue(fx(status::getText).contains("Select at least one"));
    }

    @Test
    void destructiveUiWaitsForBackupAndArchivePreviewShowsVerifiedMetadata() throws Exception {
        var pending = new java.util.concurrent.CompletableFuture<Path>();
        var calls = new java.util.concurrent.atomic.AtomicInteger();
        Button anchor = fx(() -> new Button("Delete"));
        fx(() -> { BackupActions.run(anchor, () -> pending, calls::incrementAndGet); return null; });
        assertEquals(0, calls.get()); assertTrue(fx(anchor::isDisabled));
        pending.complete(tmp.resolve("snapshot.harpoonproj"));
        fx(() -> null);
        assertEquals(1, calls.get()); assertFalse(fx(anchor::isDisabled));
        var preview = new com.harpoon.archive.ProjectArchiver.Preview(true, "2026-11-03T00:00:00Z",
                List.of(new com.harpoon.archive.ProjectArchiver.FileInfo("optional/proof.bin", 42, "a".repeat(64), null)));
        String text = ProjectArchiveUi.previewText(preview);
        assertTrue(text.contains("Encrypted: yes")); assertTrue(text.contains("optional/proof.bin")); assertTrue(text.contains("42 bytes"));
    }

    /** Tiny loopback server: records each request head+body and answers 200. */
    private static java.net.ServerSocket captureServer(List<String> seen) throws Exception {
        java.net.ServerSocket server = new java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try (java.net.Socket s = server.accept()) {
                    s.setSoTimeout(500);
                    java.io.InputStream in = s.getInputStream();
                    StringBuilder sb = new StringBuilder();
                    try {
                        int c;
                        while ((c = in.read()) >= 0) {
                            sb.append((char) c);
                            if (sb.toString().endsWith("\r\n\r\n") && !sb.toString().contains("Content-Length")) {
                                break;
                            }
                        }
                    } catch (java.net.SocketTimeoutException done) {
                        // body read until the client stops sending (Content-Length may be deliberately wrong)
                    }
                    seen.add(sb.toString());
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nServer: lab\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .getBytes(StandardCharsets.ISO_8859_1));
                    s.getOutputStream().flush();
                } catch (java.io.IOException e) {
                    return;
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return server;
    }

    @Test
    void theEnableButtonLoadsAnExtensionThatWasRestoredWithoutCompiling(@TempDir Path dir) throws Exception {
        String flag = "harpoon.test.ui.dormant." + System.nanoTime();
        Path src = dir.resolve("UiDormant.java");
        Files.writeString(src, """
                import com.harpoon.core.ExtensionContext;
                import com.harpoon.core.HarpoonExtensionV2;
                public class UiDormant implements HarpoonExtensionV2 {
                    static { System.setProperty("FLAG", "ran"); }
                    public String name() { return "UiDormant"; }
                    public byte[] onRequest(byte[] w, ExtensionContext ctx) { return w; }
                }
                """.replace("FLAG", flag));
        Path manifest = dir.resolve(com.harpoon.core.ExtensionManifest.FILE_NAME);
        String hash = com.harpoon.core.ExtensionManifest.sha256(src);
        com.harpoon.core.ExtensionManifest.write(manifest, List.of(new com.harpoon.core.ExtensionManifest.Entry(
                "UiDormant", src.toAbsolutePath().toString(), hash, false, Set.of(), 2, java.util.Map.of())));
        com.harpoon.core.ExtensionApprovals approvals = com.harpoon.core.ExtensionApprovals.inMemory();
        approvals.approve(src.toAbsolutePath(), hash);
        try (com.harpoon.core.ExtensionManager manager = new com.harpoon.core.ExtensionManager(manifest, 5, approvals)) {
            manager.restore();
            assertNull(System.getProperty(flag), "restored without compiling");
            ExtensionsTab tab = fx(() -> new ExtensionsTab(manager));
            TableView<com.harpoon.core.ExtensionManager.Info> table = field(tab, "table");
            Button toggle = field(tab, "toggle");
            fx(() -> {
                table.getSelectionModel().select(0);
                return null;
            });
            assertEquals("Enable", fx(toggle::getText));
            assertFalse(fx(toggle::isDisabled), "Enable works for an entry that is listed but not loaded");
            fx(() -> {
                toggle.fire();
                return null;
            });
            long deadline = System.currentTimeMillis() + 20_000;
            while (manager.loaded().isEmpty() && System.currentTimeMillis() < deadline) {
                Thread.sleep(50);   // the compile runs off the FX thread
            }
            assertEquals("ran", System.getProperty(flag));
            assertTrue(manager.loaded().get(0).enabled());
            fx(() -> {
                tab.reload();
                return null;
            });
            assertEquals("Disable", fx(toggle::getText));
        } finally {
            System.clearProperty(flag);
        }
    }

    @Test
    void requesterSendsAsTypedByDefaultAndAppliesRewriteRulesAndExtensionsOnlyWhenTicked() throws Exception {
        com.harpoon.core.RewriteRule rule = new com.harpoon.core.RewriteRule(true, com.harpoon.core.RewriteRule.Target.REQUEST,
                "X-Pipeline: typed", "X-Pipeline: rewritten");
        engine.rewriteRules.add(rule);
        engine.extensions.register(new com.harpoon.core.HarpoonExtensionV2() {
            @Override
            public String name() {
                return "ui-pipeline-ext";
            }

            @Override
            public byte[] onRequest(byte[] wire, com.harpoon.core.ExtensionContext ctx) {
                String t = new String(wire, StandardCharsets.ISO_8859_1);
                return t.replace("X-Pipeline:", "X-Ext-Seen: 1\r\nX-Pipeline:").getBytes(StandardCharsets.ISO_8859_1);
            }
        });
        List<String> seen = new CopyOnWriteArrayList<>();
        java.net.ServerSocket server = captureServer(seen);
        try {
            byte[] req = "POST /p HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pipeline: typed\r\nContent-Length: 99999\r\n\r\nbody"
                    .getBytes(StandardCharsets.ISO_8859_1);
            Entry source = new Entry(1, 0, false, "127.0.0.1", server.getLocalPort(), "POST", "/p", 0, req, null, 0);
            RequesterTab tab = fx(() -> new RequesterTab(engine, "pipe", source, s -> { }));
            Button send = field(tab, "send");
            CheckBox rewrite = field(tab, "applyRewrite");
            CheckBox extensions = field(tab, "applyExtensions");
            Label applied = field(tab, "appliedInfo");
            assertFalse(fx(rewrite::isSelected));
            assertFalse(fx(extensions::isSelected));

            java.util.function.Supplier<String> sendAndWait = () -> {
                int before = seen.size();
                try {
                    fx(() -> {
                        send.fire();
                        return null;
                    });
                    long deadline = System.currentTimeMillis() + 15_000;
                    while (seen.size() == before && System.currentTimeMillis() < deadline) {
                        Thread.sleep(25);
                    }
                    // wait for the response to be shown (Send re-enabled)
                    while (fx(send::isDisabled) && System.currentTimeMillis() < deadline) {
                        Thread.sleep(25);
                    }
                } catch (Exception e) {
                    throw new AssertionError(e);
                }
                return seen.get(seen.size() - 1);
            };

            // What the editor produces today (RawHttp.fromView keeps a numeric Content-Length in step with the body);
            // with every pipeline stage off exactly these bytes must reach the target.
            BodyPane editor = field(tab, "request");
            String expected = new String(com.harpoon.core.RawHttp.fromView(fx(editor::rawText), StandardCharsets.UTF_8),
                    StandardCharsets.ISO_8859_1);
            String typed = sendAndWait.get();
            assertEquals(expected, typed, "with the stages off the request goes out exactly as the editor builds it");
            assertTrue(typed.contains("X-Pipeline: typed"), typed);
            assertFalse(typed.contains("X-Ext-Seen"), typed);

            fx(() -> {
                rewrite.setSelected(true);
                return null;
            });
            String rewritten = sendAndWait.get();
            assertTrue(rewritten.contains("X-Pipeline: rewritten"), rewritten);
            assertFalse(rewritten.contains("X-Ext-Seen"), rewritten);
            assertEquals(expected.replace("X-Pipeline: typed", "X-Pipeline: rewritten"), rewritten,
                    "only the rule's bytes changed; no length refresh unless ticked");
            assertTrue(fx(applied::getText).contains("Rewrite Rules (changed)"), fx(applied::getText));

            fx(() -> {
                rewrite.setSelected(false);
                extensions.setSelected(true);
                return null;
            });
            String extended = sendAndWait.get();
            assertTrue(extended.contains("X-Ext-Seen: 1"), extended);
            assertTrue(extended.contains("X-Pipeline: typed"), extended);
            assertTrue(fx(applied::getText).contains("extensions (changed)"), fx(applied::getText));
        } finally {
            server.close();
            engine.rewriteRules.remove(rule);
            engine.extensions.remove("ui-pipeline-ext");
        }
    }

    // ---- görsel cila denetiminden çıkan kalıcı korumalar ----

    @Test
    void noControlIsTruncatedAtTheMinimumWindowSize() throws Exception {
        // MainApp pencere alt sınırı 960x600. Düğme/onay kutusu/etiket metinleri "…" ile kesilmemeli:
        // dar yerlerde yerleşim sarılmalı (FlowPane); yalnızca metin alanları küçülebilir.
        List<Tab> tabs = fx(UiSmokeTest::buildAllTabs);
        Scene scene = fx(() -> {
            TabPane pane = new TabPane();
            pane.getTabs().addAll(tabs);
            Scene sc = new Scene(pane, 960, 600);
            Stage stage = new Stage();
            stage.setScene(sc);
            stage.show();
            return sc;
        });
        TabPane pane = (TabPane) scene.getRoot();
        List<String> findings = new ArrayList<>();
        for (Theme theme : Theme.values()) {
            fx(() -> {
                theme.applyTo(scene);
                return null;
            });
            for (Tab tab : tabs) {
                fx(() -> {
                    pane.getSelectionModel().select(tab);
                    return null;
                });
                settle();
                findings.addAll(scanTruncation(tab.getContent(), theme + " / " + titleOf(tab)));
                // iç içe sekme panelleri (ör. Session Handling: Macros/Rules) de gezilir
                for (TabPane nested : fx(() -> nestedTabPanes(tab.getContent()))) {
                    Tab original = fx(() -> nested.getSelectionModel().getSelectedItem());
                    for (Tab other : new ArrayList<>(nested.getTabs())) {
                        if (other == original) {
                            continue;
                        }
                        fx(() -> {
                            nested.getSelectionModel().select(other);
                            return null;
                        });
                        settle();
                        findings.addAll(scanTruncation(tab.getContent(),
                                theme + " / " + titleOf(tab) + " / " + titleOf(other)));
                    }
                    fx(() -> {
                        nested.getSelectionModel().select(original);
                        return null;
                    });
                }
            }
        }
        fx(() -> {
            scene.getWindow().hide();
            return null;
        });
        assertTrue(findings.isEmpty(), "controls truncated at 960x600:\n" + String.join("\n", findings));
    }

    @Test
    void truncationLintReallyCatchesTruncatedButtonsAndTableHeaders() throws Exception {
        // Pozitif kontrol: tarayıcı gerçekten kesilmiş bir düğmeyi ve sığmayan bir tablo başlığını yakalıyor mu?
        List<String> found = fx(() -> {
            Button button = new Button("A very long caption that cannot possibly fit");
            button.setMinWidth(0);
            HBox box = new HBox(button);
            Scene sc1 = new Scene(box, 60, 40);
            Theme.DARK.applyTo(sc1);
            box.applyCss();
            box.layout();
            List<String> out = new ArrayList<>();
            walkForTruncation(box, "button", out, newNodeSet());

            TableView<String> table = new TableView<>();
            javafx.scene.control.TableColumn<String, String> col = new javafx.scene.control.TableColumn<>("A long column header");
            col.setPrefWidth(30);
            table.getColumns().add(col);
            Scene sc2 = new Scene(table, 300, 120);
            Theme.DARK.applyTo(sc2);
            Stage stage = new Stage();
            stage.setScene(sc2);
            stage.show();
            table.applyCss();
            table.layout();
            walkForTruncation(table, "table", out, newNodeSet());
            stage.hide();
            return out;
        });
        assertTrue(found.stream().anyMatch(f -> f.startsWith("button")), "button not flagged: " + found);
        assertTrue(found.stream().anyMatch(f -> f.startsWith("table")), "table header not flagged: " + found);
    }

    @Test
    void emptyBodyPaneDoesNotCoverTheEditorWithAWebView() throws Exception {
        // Render modu seçilmeden WebView görünür olmamalı: aksi halde boş panel koyu temada beyaz bir dikdörtgen olur.
        BodyPane pane = fx(() -> new BodyPane(false));
        List<Node> layers = fx(() -> List.copyOf(pane.container().getChildren()));
        assertEquals(3, layers.size());   // editor, WebView, JSON tree
        assertTrue(fx(() -> layers.get(0).isVisible()), "the editor must be visible");
        assertFalse(fx(() -> layers.get(1).isVisible()), "the WebView must be hidden until Render mode is chosen");
        assertFalse(fx(() -> layers.get(1).isManaged()));
        assertFalse(fx(() -> layers.get(2).isVisible()), "the JSON tree must be hidden until JSON mode is chosen");
        assertFalse(fx(() -> layers.get(2).isManaged()));
    }

    @Test
    void promptTextIsReadableInBothThemes() throws Exception {
        for (Theme theme : Theme.values()) {
            double ratio = fx(() -> {
                TextField field = new TextField();
                field.setPromptText("Filter: host, path, or method…");
                HBox box = new HBox(field);
                Scene sc = new Scene(box, 400, 60);
                theme.applyTo(sc);
                Stage stage = new Stage();
                stage.setScene(sc);
                stage.show();
                box.applyCss();
                box.layout();
                Text prompt = field.lookupAll(".text").stream()
                        .filter(n -> n instanceof Text t && "Filter: host, path, or method…".equals(t.getText()))
                        .map(n -> (Text) n).findFirst().orElseThrow(() -> new AssertionError("no prompt node"));
                Color foreground = (Color) prompt.getFill();
                var fills = field.getBackground().getFills();
                Color background = solid(fills.get(fills.size() - 1).getFill());
                stage.hide();
                return contrast(foreground, background);
            });
            assertTrue(ratio >= 3.0, theme + ": prompt text contrast is only " + String.format("%.2f", ratio) + ":1");
        }
    }

    @Test
    void inspectorStartsWithEmptySectionsCollapsed() throws Exception {
        InspectorTab tab = fx(() -> new InspectorTab());
        List<javafx.scene.control.TitledPane> panes = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof javafx.scene.control.TitledPane)
                .map(n -> (javafx.scene.control.TitledPane) n).toList());
        assertEquals(5, panes.size());
        for (var pane : panes) {
            assertFalse(fx(pane::isExpanded), pane.getText() + " should start collapsed");
        }
    }

    @Test
    void networkPanelSavesOverridesAndShapingAndTheStatusBarShowsThem() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createDirectories(tmp.resolve("network-panel"));
        var network = new com.harpoon.core.NetworkControls(dir);
        NetworkIndicator indicator = fx(() -> new NetworkIndicator(network));
        assertFalse(fx(indicator::isVisible), "hidden while nothing is active");
        NetworkPanel panel = fx(() -> new NetworkPanel(network));
        TextField host = field(panel, "host"), ip = field(panel, "address"), latency = field(panel, "latency");
        CheckBox on = field(panel, "shapingOn");
        fx(() -> { host.setText("Staging.UI.test"); ip.setText("127.0.0.9"); panel.addOverride(); return null; });
        assertEquals(List.of(new com.harpoon.core.NetworkControls.HostOverride("staging.ui.test", "127.0.0.9")), network.overrides());
        fx(() -> { host.setText("other.ui.test"); ip.setText("not-an-ip"); panel.addOverride(); return null; });
        assertEquals(1, network.overrides().size(), "invalid input changes nothing");
        fx(() -> { on.setSelected(true); latency.setText("250"); panel.applyShaping(); return null; });
        assertEquals(250, network.shaping().latencyMs());
        assertTrue(fx(indicator::isVisible));
        String text = fx(indicator::getText);
        assertTrue(text.contains("DNS overrides: 1") && text.contains("+250 ms"), text);
        java.nio.file.Path hosts = dir.resolve(com.harpoon.core.NetworkControls.HOSTS_FILE);
        for (int i = 0; i < 50 && !(java.nio.file.Files.exists(hosts) && java.nio.file.Files.readString(hosts).contains("staging.ui.test")); i++) Thread.sleep(50);
        assertTrue(java.nio.file.Files.readString(hosts).contains("staging.ui.test 127.0.0.9"));
    }

    @Test
    void bodyPaneSaysWhenADisplayDecodingHappened() throws Exception {
        byte[] br;
        try (var in = UiSmokeTest.class.getResourceAsStream("/encoding/sample.json.br")) { br = in.readAllBytes(); }
        byte[] head = "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] wire = java.util.Arrays.copyOf(head, head.length + br.length);
        System.arraycopy(br, 0, wire, head.length, br.length);
        var view = com.harpoon.core.RawHttp.toView(wire, true);
        String note = fx(() -> {
            BodyPane pane = new BodyPane(false);
            pane.showView(view);
            String shown = pane.encodingNote();
            pane.showPlain("(no response)");
            assertNull(pane.encodingNote(), "the indicator goes away with the decoded view");
            return shown;
        });
        assertEquals("Content-Encoding: br (decoded for display)", note);
    }

    @Test
    void localMockTabAddsOrdersAndPreviewsRules() throws Exception {
        com.harpoon.core.MapRules rules = com.harpoon.core.MapRules.loadOrCreate(null);
        MapRulesTab tab = fx(() -> new MapRulesTab(rules));
        TextField host = field(tab, "host"), path = field(tab, "path"), status = field(tab, "status");
        TextArea body = field(tab, "body"), headers = field(tab, "headers");
        BodyPane preview = field(tab, "preview");
        Label message = field(tab, "message");
        fx(() -> {
            host.setText("api.example.test"); path.setText("/health"); status.setText("503");
            headers.setText("Retry-After: 30"); body.setText("{\"down\":true}");
            tab.previewMock();
            tab.save();
            return null;
        });
        assertEquals(1, rules.rules().size());
        assertEquals(503, rules.rules().getFirst().status());
        String shown = fx(preview::rawText);
        assertTrue(shown.startsWith("HTTP/1.1 503 Service Unavailable") && shown.contains("Retry-After: 30") && shown.contains("{\"down\":true}"), shown);
        fx(() -> { host.setText(""); tab.save(); return null; });
        assertTrue(fx(message::getText).contains("host pattern"), fx(message::getText));
        assertEquals(1, rules.rules().size(), "an invalid form changes nothing");
    }

    @Test
    void socksAndPacAreOffByDefaultAndExplainThemselves() throws Exception {
        SettingsTab tab = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        assertFalse(fx(tab.socksOn::isSelected));
        assertFalse(fx(tab.pacOn::isSelected));
        assertEquals("SOCKS5 listener: off.", fx(tab.socksStatus::getText));
        List<String> hints = fx(() -> descendants(tab.getContent()).stream().filter(n -> n instanceof Label)
                .map(n -> ((Label) n).getText()).toList());
        assertTrue(hints.stream().anyMatch(t -> t.contains("Without authentication, any program on this machine")), hints.toString());
        fx(() -> { tab.socksPort.setText("not a port"); tab.socksOn.setSelected(true); tab.applySocks(engine); return null; });
        assertTrue(fx(tab.socksStatus::getText).contains("enter a port"));
        fx(() -> { tab.pacOn.setSelected(true); return null; });
        assertTrue(engine.pacEnabled());
        assertTrue(fx(tab.pacStatus::getText).startsWith("PAC endpoint:"), fx(tab.pacStatus::getText));
        fx(() -> { tab.pacOn.setSelected(false); return null; });
        assertFalse(engine.pacEnabled());
    }

    @Test
    void theOobTabFillsTheAcceptListFromTheScopeAndShowsWhereItListens(@TempDir Path project) throws Exception {
        com.harpoon.core.Scope scope = new com.harpoon.core.Scope();
        scope.add("example.com");
        scope.add("10.0.0.0/24");
        com.harpoon.core.OobServer server = new com.harpoon.core.OobServer("oob.test", 0, 0, "127.0.0.1", "127.0.0.1");
        AtomicReference<com.harpoon.core.OobBackend> active = new AtomicReference<>(server);
        OobTab tab = fx(() -> new OobTab(active, () -> "127.0.0.1", scope, project, com.harpoon.core.OobAcceptFrom.ANYONE));
        Label bound = field(tab, "boundLabel");
        Label status = field(tab, "acceptStatus");
        assertTrue(fx(bound::getText).startsWith("Binds to 127.0.0.1"), fx(bound::getText));
        assertTrue(fx(bound::getText).contains("loopback only"), fx(bound::getText));
        assertEquals("accepting from anyone, dropped: 0", fx(status::getText));

        fx(() -> {
            descendants(tab.getContent()).stream().filter(Button.class::isInstance).map(Button.class::cast)
                    .filter(b -> "Use Scope's addresses".equals(b.getText())).findFirst().orElseThrow().fire();
            return null;
        });
        assertEquals(List.of("10.0.0.0/24", "127.0.0.1", "::1"), server.acceptFrom().entries(), "one click fills and applies");
        TextField list = field(tab, "acceptFromField");
        assertEquals("10.0.0.0/24 127.0.0.1 ::1", fx(list::getText));
        assertEquals("accepting from 3 address rule(s), dropped: 0", fx(status::getText));
        // The tab saves off the FX thread: wait for the content, not just for the file.
        List<String> expected = List.of("10.0.0.0/24", "127.0.0.1", "::1");
        long deadline = System.currentTimeMillis() + 5000;
        while (!com.harpoon.core.OobAcceptFrom.load(project).entries().equals(expected)
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertEquals(expected, com.harpoon.core.OobAcceptFrom.load(project).entries(), "kept in the project");
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }

    @Test
    void settingsShowTheCaInUseAndOfferToRegenerateIt() throws Exception {
        SettingsTab tab = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        TextField fingerprint = field(tab, "caFingerprint");
        assertEquals(engine.ca.info().sha256Fingerprint(), fx(fingerprint::getText));
        assertFalse(fx(fingerprint::isEditable));
        Label validity = field(tab, "caValidity");
        assertTrue(fx(validity::getText).matches("Valid from \\d{4}-\\d{2}-\\d{2}, expires \\d{4}-\\d{2}-\\d{2}\\."),
                fx(validity::getText));
        Label warning = field(tab, "caWarning");
        assertFalse(fx(warning::isVisible), "a CA made by this version needs no regeneration");
        assertTrue(fx(() -> descendants(tab.getContent()).stream().filter(Button.class::isInstance)
                .map(n -> ((Button) n).getText()).anyMatch("Regenerate CA…"::equals)));
    }

    @Test
    void upstreamProxyTypeUsesReadableLabels() throws Exception {
        SettingsTab tab = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }));
        javafx.scene.control.ComboBox<?> combo = fx(() -> descendants(tab.getContent()).stream()
                .filter(n -> n instanceof javafx.scene.control.ComboBox<?> c
                        && c.getItems().contains(com.harpoon.core.UpstreamProxyConfig.Mode.NONE))
                .map(n -> (javafx.scene.control.ComboBox<?>) n).findFirst()
                .orElseThrow(() -> new AssertionError("no upstream proxy combo")));
        @SuppressWarnings("unchecked")
        var converter = (javafx.util.StringConverter<Object>) combo.getConverter();
        assertEquals("None", converter.toString(com.harpoon.core.UpstreamProxyConfig.Mode.NONE));
        assertEquals("SOCKS5", converter.toString(com.harpoon.core.UpstreamProxyConfig.Mode.SOCKS5));
    }

    @Test
    void setupWizardOpensAllStepsAndExportsARealCertificateAtMinimumSize() throws Exception {
        // With a launcher, so the "Launch isolated browser" row is part of the truncation scan below.
        SetupWizard wizard = fx(() -> new SetupWizard(engine, 8080, report -> { }));
        assertEquals(4, fx(() -> wizard.steps().getTabs().size()));
        Path target = tmp.resolve("wizard-export/harpoon-ca.crt");
        fx(() -> {
            wizard.exportCaTo(target);
            return null;
        });
        assertTrue(java.nio.file.Files.isRegularFile(target));
        assertTrue(java.nio.file.Files.readString(target).startsWith("-----BEGIN CERTIFICATE-----"));

        Scene scene = fx(() -> {
            wizard.show(null);
            Scene sc = wizard.content().getScene();
            sc.getWindow().setWidth(960);
            sc.getWindow().setHeight(600);
            return sc;
        });
        for (Theme theme : Theme.values()) {
            fx(() -> {
                theme.applyTo(scene);
                return null;
            });
            for (int i = 0; i < wizard.steps().getTabs().size(); i++) {
                final int index = i;
                fx(() -> {
                    wizard.steps().getSelectionModel().select(index);
                    return null;
                });
                settle();
                assertTrue(scanTruncation(wizard.content(), theme + " / setup step " + i).isEmpty(),
                        "wizard step is truncated: " + theme + " / " + i);
            }
        }
        fx(() -> {
            scene.getWindow().hide();
            return null;
        });
    }

    @Test
    void settingsExposesTheWizardForLaterRuns() throws Exception {
        AtomicReference<Boolean> opened = new AtomicReference<>(false);
        SettingsTab settings = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { },
                () -> opened.set(true)));
        Button button = findButton(settings.getContent(), "Open setup wizard…");
        fx(() -> {
            button.fire();
            return null;
        });
        assertTrue(opened.get());
    }

    @Test
    void wizardSelfTestIgnoresAForeignListenerAndTestsTheRunningProxy() throws Exception {
        try (Engine own = new Engine(tmp.resolve("wizard-global"), tmp.resolve("wizard-project"), e -> { });
             java.net.ServerSocket foreign = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            // The proxy is not running and another program holds the configured port: that is not a success.
            SetupWizard stopped = fx(() -> new SetupWizard(own, foreign.getLocalPort()));
            var notRunning = stopped.selfTest();
            assertFalse(notRunning.reachable(), notRunning.message());
            assertTrue(notRunning.message().contains("not running"), notRunning.message());
            assertTrue(notRunning.message().contains("Another program"), notRunning.message());

            int free;
            try (java.net.ServerSocket probe = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
                free = probe.getLocalPort();
            }
            own.startProxy("127.0.0.1", free);
            // The wizard tests the listener that is really running, whatever port it was opened with.
            var running = stopped.selfTest();
            assertTrue(running.reachable(), running.message());
            assertTrue(running.message().contains("127.0.0.1:" + free), running.message());
        }
    }

    @Test
    void wizardOffersTheBrowserLauncherOrSaysTrustIsManual() throws Exception {
        SetupWizard manual = fx(() -> new SetupWizard(engine, 8080));
        Node manualStep = fx(() -> ((ScrollPane) manual.steps().getTabs().get(2).getContent()).getContent());
        assertTrue(fx(() -> descendants(manualStep).stream().noneMatch(n -> n instanceof Button)),
                "no launch button without a launcher");
        assertTrue(fx(() -> descendants(manualStep).stream()
                .anyMatch(n -> n instanceof Label l && l.getText().contains("manually"))));

        AtomicReference<Consumer<String>> reporter = new AtomicReference<>();
        SetupWizard wizard = fx(() -> new SetupWizard(engine, 8080, reporter::set));
        Node step = fx(() -> ((ScrollPane) wizard.steps().getTabs().get(2).getContent()).getContent());
        Button launch = findButton(step, "Launch isolated browser");
        fx(() -> {
            launch.fire();
            return null;
        });
        assertNotNull(reporter.get(), "the button calls the launcher");
        fx(() -> {
            reporter.get().accept("Browser launched (test).");
            return null;
        });
        assertTrue(fx(() -> descendants(step).stream()
                .anyMatch(n -> n instanceof Label l && "Browser launched (test).".equals(l.getText()))),
                "the launcher's outcome is shown in the wizard");
    }

    @Test
    void wizardExportToAnUnwritableFolderSaysWhy() throws Exception {
        Path locked = Files.createDirectories(tmp.resolve("wizard-locked"));
        org.junit.jupiter.api.Assumptions.assumeTrue(locked.toFile().setWritable(false) && !Files.isWritable(locked),
                "cannot make a folder read-only here");
        try {
            SetupWizard wizard = fx(() -> new SetupWizard(engine, 8080));
            fx(() -> {
                wizard.exportCaTo(locked.resolve("harpoon-ca.crt"));
                return null;
            });
            String status = fx(wizard::exportStatusText);
            assertTrue(status.startsWith("Export failed"), status);
            assertTrue(status.contains("permission denied"), status);
            assertNull(wizard.exportedCertificate());
        } finally {
            locked.toFile().setWritable(true);
        }
    }

    // ---- yardımcılar ----

    // ---- kesilme taraması ----

    /** Gerçek genişliği tercih edilenden küçük (metni "…" ile kesilmiş) kontrolleri bulur. */
    private static List<String> scanTruncation(Node root, String where) throws Exception {
        return fx(() -> {
            List<String> found = new ArrayList<>();
            walkForTruncation(root, where, found, newNodeSet());
            return found;
        });
    }

    private static Set<Node> newNodeSet() {
        return Collections.newSetFromMap(new IdentityHashMap<>());
    }

    private static void walkForTruncation(Node n, String where, List<String> found, Set<Node> seen) {
        if (!n.isVisible() || !n.isManaged() || !seen.add(n)) {
            return;
        }
        // Sarılan ve bilerek kırpılan etiketler (ör. imleç konumu) ile sekme başlıkları kesilmiş sayılmaz.
        if (n instanceof Labeled l && l.getScene() != null && l.getText() != null && !l.getText().isBlank()
                && !l.isWrapText() && l.getTextOverrun() != OverrunStyle.CLIP
                && !l.getStyleClass().contains("tab-label")) {
            double pref = l.prefWidth(-1);
            if (l.getWidth() > 0 && l.getWidth() + 2 < pref) {
                found.add(String.format("%s: %s \"%s\" width=%.0f needs=%.0f", where,
                        n.getClass().getSimpleName(), l.getText().replace('\n', ' '), l.getWidth(), pref));
            }
        }
        if (n instanceof SplitPane sp) {
            sp.getItems().forEach(c -> walkForTruncation(c, where, found, seen));
        } else if (n instanceof TabPane tp) {
            Tab selected = tp.getSelectionModel().getSelectedItem();
            if (selected != null && selected.getContent() != null) {
                walkForTruncation(selected.getContent(), where, found, seen);
            }
        } else if (n instanceof ScrollPane sc && sc.getContent() != null) {
            walkForTruncation(sc.getContent(), where, found, seen);
        } else if (n instanceof TitledPane tp2 && tp2.getContent() != null) {
            walkForTruncation(tp2.getContent(), where, found, seen);
        }
        if (n instanceof Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                walkForTruncation(c, where, found, seen);
            }
        }
    }

    /** Alt sekmeleri olan (birden çok sekmeli) iç TabPane'leri toplar. */
    private static List<TabPane> nestedTabPanes(Node root) {
        List<TabPane> out = new ArrayList<>();
        collectTabPanes(root, out);
        return out;
    }

    private static void collectTabPanes(Node n, List<TabPane> out) {
        if (n instanceof TabPane tp) {
            if (tp.getTabs().size() > 1) {
                out.add(tp);
            }
            for (Tab t : tp.getTabs()) {
                if (t.getContent() != null) {
                    collectTabPanes(t.getContent(), out);
                }
            }
            return;
        }
        if (n instanceof SplitPane sp) {
            sp.getItems().forEach(c -> collectTabPanes(c, out));
        } else if (n instanceof ScrollPane sc && sc.getContent() != null) {
            collectTabPanes(sc.getContent(), out);
        }
        if (n instanceof Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collectTabPanes(c, out);
            }
        }
    }

    private static String titleOf(Tab t) {
        if (t.getText() != null && !t.getText().isBlank()) {
            return t.getText();
        }
        return t.getGraphic() instanceof Labeled l && l.getText() != null ? l.getText() : "tab";
    }

    /** Yerleşimin otursu için birkaç darbe (pulse) bekler. */
    private static void settle() throws Exception {
        for (int i = 0; i < 3; i++) {
            fx(() -> null);
            Thread.sleep(80);
        }
    }

    /** Düz renk ya da gradyan dolgunun (duraklarının ortalaması) tek bir temsilci rengi. */
    private static Color solid(javafx.scene.paint.Paint paint) {
        if (paint instanceof Color c) {
            return c;
        }
        if (paint instanceof javafx.scene.paint.LinearGradient g) {
            double r = 0;
            double gr = 0;
            double b = 0;
            for (var stop : g.getStops()) {
                r += stop.getColor().getRed();
                gr += stop.getColor().getGreen();
                b += stop.getColor().getBlue();
            }
            int n = g.getStops().size();
            return new Color(r / n, gr / n, b / n, 1.0);
        }
        throw new AssertionError("unsupported background fill: " + paint);
    }

    /** WCAG kontrast oranı (1..21). */
    private static double contrast(Color a, Color b) {
        double l1 = luminance(a);
        double l2 = luminance(b);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    private static double luminance(Color c) {
        return 0.2126 * linear(c.getRed()) + 0.7152 * linear(c.getGreen()) + 0.0722 * linear(c.getBlue());
    }

    private static double linear(double v) {
        return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    private static void selectMode(BodyPane pane, String label) {
        descendants(pane.modeBar()).stream()
                .filter(n -> n instanceof javafx.scene.control.ToggleButton b && label.equals(b.getText()))
                .map(n -> (javafx.scene.control.ToggleButton) n).findFirst()
                .orElseThrow(() -> new AssertionError("no mode button: " + label)).setSelected(true);
    }

    private static Entry entry(long id) {
        byte[] req = ("GET /p" + id + " HTTP/1.1\r\nHost: example.com\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(id, System.currentTimeMillis(), false, "example.com", 80, "GET", "/p" + id, 200, req, res, 1);
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        return f.get(20, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(target);
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(Node n, List<Node> out) {
        out.add(n);
        // SplitPane/ScrollPane/TitledPane içerikleri skin oluşmadan alt düğüm olarak görünmez; ayrıca gezilir.
        if (n instanceof javafx.scene.control.SplitPane sp) {
            sp.getItems().forEach(c -> collect(c, out));
        } else if (n instanceof javafx.scene.control.ScrollPane sc && sc.getContent() != null) {
            collect(sc.getContent(), out);
        } else if (n instanceof javafx.scene.control.TitledPane tp && tp.getContent() != null) {
            collect(tp.getContent(), out);
        }
        if (n instanceof javafx.scene.Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collect(c, out);
            }
        }
    }

    private static Button findButton(Node root, String text) throws Exception {
        return fx(() -> descendants(root).stream().filter(n -> n instanceof Button b && text.equals(b.getText()))
                .map(n -> (Button) n).findFirst().orElseThrow(() -> new AssertionError("no button: " + text)));
    }

    private static CheckBox findCheckBox(Node root, String text) throws Exception {
        return fx(() -> descendants(root).stream().filter(n -> n instanceof CheckBox c && text.equals(c.getText()))
                .map(n -> (CheckBox) n).findFirst().orElseThrow(() -> new AssertionError("no checkbox: " + text)));
    }

    private static TextField findTextField(Node root, String promptPrefix) {
        TextField found = descendants(root).stream()
                .filter(n -> n instanceof TextField t && t.getPromptText() != null && t.getPromptText().startsWith(promptPrefix))
                .map(n -> (TextField) n).findFirst().orElse(null);
        assertNotNull(found, "no text field with prompt " + promptPrefix);
        return found;
    }

    @Test
    void logViewerPaneBuildsRendersAndRefreshes() throws Exception {
        Path logFile = tmp.resolve("sample-ui-view.log");
        Files.write(logFile, List.of("2026-11-02 12:00:00 [INFO] [com.harpoon.Test] Sample log line 1",
                "2026-11-02 12:00:01 [INFO] [com.harpoon.Test] Sample log line 2"));

        LogViewerPane pane = fx(() -> new LogViewerPane(logFile));
        fx(() -> {
            Scene scene = new Scene(pane, 800, 600);
            Stage stage = new Stage();
            stage.setScene(scene);
            stage.show();
            for (Theme theme : Theme.values()) {
                theme.applyTo(scene);
                pane.applyCss();
                pane.layout();
            }
            stage.hide();
            return null;
        });

        fx(() -> {
            pane.getRefreshBtn().fire();
            pane.getCopyPathBtn().fire();
            return null;
        });
        fx(() -> null);
        assertTrue(fxErrors.isEmpty(), "exceptions on the FX thread: " + fxErrors);
    }
}
