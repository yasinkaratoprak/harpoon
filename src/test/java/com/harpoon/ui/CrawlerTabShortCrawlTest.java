package com.harpoon.ui;

import com.harpoon.core.CrawlerEngine;
import com.harpoon.core.Engine;
import com.sun.net.httpserver.HttpServer;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("ui")
class CrawlerTabShortCrawlTest {

    @TempDir
    Path tmp;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    /** The JavaFX thread is busy until the whole crawl is over, as it can be for a site with one small page. */
    @Test
    void aCrawlThatEndsBeforeTheTabLearnsItsIdStillEnablesStartAndListsItsPages() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] page = "<html>one page</html>".getBytes(StandardCharsets.US_ASCII);
            exchange.getResponseHeaders().add("Content-Type", "text/html");
            exchange.sendResponseHeaders(200, page.length);
            exchange.getResponseBody().write(page);
            exchange.close();
        });
        server.start();
        try (Engine engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { })) {
            String host = server.getAddress().getHostString();
            engine.scope.add(host);
            CrawlerTab tab = fx(() -> new CrawlerTab(engine, e -> { }));
            Button start = field(tab, "start");
            Button stop = field(tab, "stop");
            Label progress = field(tab, "progress");
            ObservableList<CrawlerEngine.Discovered> rows = field(tab, "rows");
            fx(() -> {
                ((TextField) field(tab, "host")).setText(host);
                ((TextField) field(tab, "port")).setText(Integer.toString(server.getAddress().getPort()));
                start.fire();
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
                while (engine.scans.jobs().stream().noneMatch(j -> j.state().terminal())) {
                    assertTrue(System.nanoTime() < deadline, "the crawl did not end");
                    Thread.onSpinWait();
                }
                return null;
            });
            await("the tab to report the end", () -> progress.getText().startsWith("Crawl finished"));
            fx(() -> {
                assertTrue(!start.isDisabled() && stop.isDisabled());
                assertEquals(1, rows.size());
                return null;
            });
        } finally {
            server.stop(0);
        }
    }
}
