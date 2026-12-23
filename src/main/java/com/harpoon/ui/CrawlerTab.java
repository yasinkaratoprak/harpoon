package com.harpoon.ui;

import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.scan.ScanJob;
import com.harpoon.core.scan.ScanProfile;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Kapsamdaki bir başlangıç adresinden başlayarak sayfaları gezen (crawler) sekmesi.
 * Gezinme {@link CrawlerEngine} ile yapılır ve yalnızca Kapsam'daki hostlarda, sırayla, nezaket
 * gecikmesiyle; keşfedilen linkler canlı olarak alttaki tabloda listelenir. Bu sınıf Engine'in
 * proxy mekanizmasına dokunmaz, yalnızca {@code engine.sender}/{@code engine.scope} kullanır
 * (oturum kuralları her zaman uygulanır — bu, interaktif tek istek değil toplu/recon bir araç
 * olduğundan açılış/kapanış toggle'ı yok); ziyaret edilen sayfalar dışarıdan verilen
 * {@code onEntry} ile (proxy'nin kullandığı AYNI callback) History/SiteMap/Issues'a düşürülür.
 *
 * <p>Gezinme artık kalıcı tarama kuyruğuna ({@link com.harpoon.core.scan.ScanScheduler}) bir CRAWL işi olarak
 * verilir; bu sekme işi başlatır, canlı keşif listesini ve ilerlemeyi dinler, Stop ile iptal eder. Ziyaret edilen
 * sayfalar zamanlayıcının crawl-entry sink'inden ({@code onEntry} ile aynı) akar, bu yüzden burada ayrıca
 * işlenmez. İş Scans sekmesinde de görünür ve oradan da duraklatılıp sürdürülebilir.
 */
final class CrawlerTab extends Tab {

    private final Engine engine;
    private final CheckBox browserMode = new CheckBox("Browser mode");
    private final CheckBox sameOrigin = new CheckBox("Same origin only");
    private final CheckBox submitForms = new CheckBox("Submit GET forms (aggressive)");
    private final TextField executable = new TextField();
    private final TextField delay = new TextField("250");
    private final javafx.scene.control.ComboBox<String> sessionContext = new javafx.scene.control.ComboBox<>();
    private volatile com.harpoon.browser.BrowserCrawler browserCrawl;
    private final java.util.concurrent.ConcurrentLinkedQueue<CrawlerEngine.Discovered> browserUpdates = new java.util.concurrent.ConcurrentLinkedQueue<>();
    private final java.util.concurrent.atomic.AtomicBoolean updatePending = new java.util.concurrent.atomic.AtomicBoolean();


    private final TextField host = new TextField();
    private final TextField port = new TextField("80");
    private final CheckBox tls = new CheckBox("HTTPS");
    private final TextField startPath = new TextField("/");
    private final TextField maxPages = new TextField("50");
    private final TextField maxDepth = new TextField("3");
    private final Button start = new Button("Start crawl");
    private final Button stop = new Button("Stop");
    private final Label progress = new Label();

    private final ObservableList<CrawlerEngine.Discovered> rows = FXCollections.observableArrayList();
    private final TableView<CrawlerEngine.Discovered> table = new TableView<>();
    /** URL -> satır indeksi; aynı adres tekrar bildirilince satırı yeniden ekleme yerine günceller. */
    private final Map<String, Integer> rowIndex = new HashMap<>();

    /** The crawl job this tab is currently showing, or {@code -1} when none is running. */
    private long jobId = -1;

    CrawlerTab(Engine engine, Consumer<Entry> onEntry) {
        super("Crawler");
        this.engine = engine;
        setClosable(false);

        host.setPrefColumnCount(20);
        port.setPrefColumnCount(5);
        startPath.setPrefColumnCount(16);
        maxPages.setPrefColumnCount(4);
        maxDepth.setPrefColumnCount(4);

        start.getStyleClass().add("button-primary");
        start.setOnAction(a -> startCrawl());
        stop.getStyleClass().add("button-danger");
        stop.setOnAction(a -> {
            if (browserCrawl != null) browserCrawl.cancel();
            if (jobId >= 0) {
                engine.scans.cancel(jobId);
            }
        });
        stop.setDisable(true);

        // Bu sekmenin başlattığı işin durum olayları (bitiş, iptal, hata) FX thread'inde işlenir.
        engine.scans.addListener(job -> Platform.runLater(() -> onJobEvent(job)));

        table.getColumns().add(column("URL", 380, CrawlerEngine.Discovered::url));
        table.getColumns().add(column("Host", 170, CrawlerEngine.Discovered::host));
        table.getColumns().add(Ui.numeric(column("Depth", 70, d -> Integer.toString(d.depth()))));
        table.getColumns().add(Ui.numeric(column("Status", 90, CrawlerTab::formatStatus)));
        table.getColumns().add(column("Visited", 70, d -> d.visited() ? "yes" : "no"));
        Ui.sortable(table, rows);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.setTableMenuButtonVisible(true);
        table.setPlaceholder(Ui.placeholder("No URLs crawled yet. Enter a host in Scope and click 'Start crawl'."));

        javafx.scene.layout.FlowPane row1 = new javafx.scene.layout.FlowPane(8, 6, new Label("Host:"), host, new Label("Port:"), port, tls,
                new Label("Start path:"), startPath);
        row1.setAlignment(Pos.CENTER_LEFT);
        javafx.scene.layout.FlowPane row2 = new javafx.scene.layout.FlowPane(8, 6, new Label("Max pages:"), maxPages, new Label("Max depth:"), maxDepth,
                start, stop);
        row2.setAlignment(Pos.CENTER_LEFT);

        Label hint = Ui.hint("The crawl only visits hosts in Scope; the start host must be in Scope. "
                + "Only GET requests are followed; form (POST) targets are only listed.");

        sameOrigin.setSelected(true);
        executable.setPromptText("Chromium executable (blank = discover)"); executable.setPrefColumnCount(26);
        delay.setPrefColumnCount(5);
        sessionContext.getItems().setAll("Fresh temporary session", "Project cookies for start host");
        sessionContext.getSelectionModel().selectFirst();
        javafx.scene.layout.FlowPane browserOptions = new javafx.scene.layout.FlowPane(8, 6,
                sameOrigin, submitForms, executable, Ui.labeled("Request delay (ms):", delay), sessionContext);
        browserOptions.visibleProperty().bind(browserMode.selectedProperty());
        browserOptions.managedProperty().bind(browserMode.selectedProperty());
        Label browserHint = Ui.hint("Browser mode runs JavaScript through Harpoon's proxy. GET/HEAD only; scope and rate limits apply to every request. "
                + "Workers, popups, downloads and WebSockets are blocked. Stop closes the temporary browser. GET form submission is opt-in; POST is always blocked.");
        browserHint.visibleProperty().bind(browserMode.selectedProperty()); browserHint.managedProperty().bind(browserMode.selectedProperty());
        browserMode.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        row2.getChildren().add(browserMode);
        VBox top = new VBox(8, row1, row2, hint, browserOptions, browserHint, progress);
        top.setPadding(new Insets(8));

        BorderPane root = new BorderPane(table);
        root.setTop(top);
        setContent(root);
    }

    private void startCrawl() {
        String h = host.getText().trim();
        if (h.isEmpty()) {
            Ui.showAlert(Alert.AlertType.WARNING, "Enter a host first.");
            return;
        }
        int p;
        try {
            p = Integer.parseInt(port.getText().trim());
        } catch (NumberFormatException e) {
            Ui.showAlert(Alert.AlertType.WARNING, "Invalid port.");
            return;
        }
        int mp = parseOr(maxPages.getText(), 50);
        int md = parseOr(maxDepth.getText(), 3);
        String path = startPath.getText().trim();
        if (path.isEmpty()) {
            path = "/";
        }

        rows.clear();
        rowIndex.clear();
        progress.setText("");

        if (browserMode.isSelected()) {
            startBrowser(h, p, path, mp, md);
            return;
        }

        start.setDisable(true);
        ScanJob.Crawl seed = new ScanJob.Crawl(h, p, tls.isSelected(), path, mp, md);
        try {
            engine.scans.submitCrawl(null, ScanProfile.SAFE_ACTIVE, seed, false)
                    .whenComplete((job, err) -> {
                        // Listen before the UI thread gets its turn: a small crawl can be over by then.
                        if (err == null) {
                            engine.scans.watchCrawl(job.id(), d -> Platform.runLater(() -> {
                                upsert(d);
                                updateProgress();
                            }));
                        }
                        Platform.runLater(() -> crawlSubmitted(job, err));
                    });
        } catch (IllegalStateException ex) {
            // Ör. kapsam dışı/boş kapsam seed'i: tarama başlatılmaz.
            start.setDisable(false);
            Ui.showAlert(Alert.AlertType.WARNING, ex.getMessage());
        }
    }

    private void crawlSubmitted(ScanJob job, Throwable err) {
        if (err != null) {
            start.setDisable(false);
            Throwable c = err.getCause() != null ? err.getCause() : err;
            Ui.showAlert(Alert.AlertType.WARNING, c.getMessage());
            return;
        }
        jobId = job.id();
        stop.setDisable(false);
        progress.setText("Crawl queued…");
        // The end of a crawl that finished before its id was known here was not recognised as this tab's: look again.
        engine.scans.job(jobId).filter(now -> now.state().terminal())
                .ifPresent(ended -> Platform.runLater(() -> onJobEvent(ended)));
    }

    private void startBrowser(String host, int port, String path, int pages, int depth) {
        try {
            if (engine.listeningPort() < 1) throw new IllegalStateException("Start Harpoon's proxy in Settings before browser crawling.");
            java.net.URI seed = new java.net.URI(tls.isSelected() ? "https" : "http", null, host, port,
                    path.startsWith("/") ? path : "/" + path, null, null);
            // Parse the path as URI text so SPA hashes and queries remain meaningful.
            seed = java.net.URI.create(seed.getScheme() + "://" + seed.getRawAuthority() + (path.startsWith("/") ? path : "/" + path));
            var cookies = sessionContext.getSelectionModel().getSelectedIndex() == 1 ? engine.cookies.all() : java.util.List.<com.harpoon.core.CookieJar.Cookie>of();
            var options = new com.harpoon.browser.BrowserCrawler.Options(pages, depth, sameOrigin.isSelected(), submitForms.isSelected(),
                    parseOr(delay.getText(), 250), 750, 20_000, executable.getText().strip(), cookies);
            var crawl = new com.harpoon.browser.BrowserCrawler(engine.scope, engine.scopeGuard, seed, options, this::browserDiscovered);
            browserCrawl = crawl; start.setDisable(true); stop.setDisable(false); browserMode.setDisable(true);
            progress.setText("Launching isolated headless Chromium…");
            int proxyPort = engine.listeningPort();
            Thread.ofVirtual().name("browser-crawl").start(() -> {
                String outcome;
                try {
                    crawl.run(engine.ca, proxyPort);
                    int slow = crawl.timedOutPages().size();
                    outcome = "Browser crawl finished" + (slow == 0 ? "" : " (" + slow + (slow == 1 ? " page" : " pages")
                            + " never went network-idle and " + (slow == 1 ? "was" : "were") + " cut short)");
                }
                catch (java.util.concurrent.CancellationException e) { outcome = "Browser crawl stopped"; }
                catch (Exception e) {
                    outcome = e instanceof java.io.IOException ? e.getMessage() : "Browser crawl failed; verify Chromium, proxy and scope settings.";
                }
                String message = outcome;
                Platform.runLater(() -> {
                    drainBrowserUpdates(); browserCrawl = null; start.setDisable(false); stop.setDisable(true); browserMode.setDisable(false);
                    progress.setText(message + " — " + visitedCount() + " visited, " + rows.size() + " discovered");
                });
            });
        } catch (Exception e) { Ui.showAlert(Alert.AlertType.WARNING, "Cannot start browser crawl. Start the proxy, add the host to Scope and check the URL / port."); }
    }
    private void browserDiscovered(CrawlerEngine.Discovered item) {
        browserUpdates.add(item);
        if (updatePending.compareAndSet(false, true)) Platform.runLater(this::drainBrowserUpdates);
    }
    private void drainBrowserUpdates() {
        CrawlerEngine.Discovered item;
        while ((item = browserUpdates.poll()) != null) upsert(item);
        updatePending.set(false); updateProgress();
        if (!browserUpdates.isEmpty() && updatePending.compareAndSet(false, true)) Platform.runLater(this::drainBrowserUpdates);
    }
    void shutdown() { if (browserCrawl != null) browserCrawl.cancel(); }

    /** Updates the buttons and the progress line when this tab's crawl job reaches a terminal state. */
    private void onJobEvent(ScanJob job) {
        if (job.id() != jobId) {
            return;
        }
        if (job.state().terminal()) {
            start.setDisable(false);
            stop.setDisable(true);
            String verb = switch (job.state()) {
                case CANCELLED -> "stopped";
                case FAILED -> "failed";
                default -> "finished";
            };
            progress.setText("Crawl " + verb + " — " + visitedCount() + " pages visited, " + rows.size()
                    + " discovered" + (job.message().isBlank() ? "" : " (" + job.message() + ")"));
            engine.scans.watchCrawl(jobId, null);
            jobId = -1;
        } else if (job.state() == ScanJob.State.PAUSED) {
            progress.setText("Crawl paused (resume it from the Scans tab)");
        }
    }

    /** Keşfedilen adresi tabloya ekler ya da (zaten varsa) satırını günceller. */
    private void upsert(CrawlerEngine.Discovered d) {
        Integer idx = rowIndex.get(d.url());
        if (idx != null) {
            Ui.replaceRow(table, rows, idx, d);
        } else {
            rowIndex.put(d.url(), rows.size());
            rows.add(d);
        }
    }

    private void updateProgress() {
        progress.setText(visitedCount() + " pages visited, " + rows.size() + " discovered");
    }

    private int visitedCount() {
        int n = 0;
        for (CrawlerEngine.Discovered d : rows) {
            if (d.visited()) {
                n++;
            }
        }
        return n;
    }

    private static String formatStatus(CrawlerEngine.Discovered d) {
        if (d.status() == -1) {
            return "form/POST";
        }
        if (d.status() == 0) {
            return "-";
        }
        return Integer.toString(d.status());
    }

    private static int parseOr(String s, int fallback) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static TableColumn<CrawlerEngine.Discovered, String> column(
            String title, double width, Function<CrawlerEngine.Discovered, String> f) {
        TableColumn<CrawlerEngine.Discovered, String> c = new TableColumn<>(title);
        c.setPrefWidth(width);
        c.setCellValueFactory(cd -> new ReadOnlyStringWrapper(f.apply(cd.getValue())));
        return c;
    }
}
