package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.FuzzerAttackDefinition;
import com.harpoon.core.IdentityMatrix;
import javafx.scene.control.Button;
import javafx.scene.control.Tab;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.DataFormat;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** The tools send CR and control characters of a body, which a JavaFX text area drops from what it shows. */
@Tag("ui")
class RequestAreaTest {

    /** CRLF, a bare LF, a lone CR and other control characters. */
    private static final String BODY = "--X\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\none\r\ntwo\nthree\r\u0000\u001b\u007f\r\n--X--\r\n";

    @TempDir
    Path tmp;

    private Engine engine;
    private ServerSocket server;
    private final BlockingQueue<String> received = new LinkedBlockingQueue<>();

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        engine.scope.addTransient("127.0.0.1");     // these tools send to targets in scope only
        server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    received.add(read(s));
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntok1".getBytes(StandardCharsets.ISO_8859_1));
                } catch (IOException closed) {
                    // the next accept, or the end of the test
                }
            }
        });
    }

    @AfterEach
    void close() throws Exception {
        server.close();
        engine.close();
    }

    private static String read(Socket s) throws IOException {
        ByteArrayOutputStream in = new ByteArrayOutputStream();
        String text = "";
        for (int b; (b = s.getInputStream().read()) >= 0; ) {
            in.write(b);
            text = in.toString(StandardCharsets.ISO_8859_1);
            int head = text.indexOf("\r\n\r\n");
            int length = text.indexOf("Content-Length: ");
            if (head >= 0 && text.length() - head - 4
                    == Integer.parseInt(text.substring(length + 16, text.indexOf("\r\n", length)))) {
                break;
            }
        }
        return text;
    }

    private String request(String body) {
        return request("POST", body);
    }

    private String request(String method, String body) {
        return method + " / HTTP/1.1\r\nHost: " + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort()
                + "\r\nContent-Length: " + body.length() + "\r\n\r\n" + body;
    }

    private Entry entry(String body) {
        return new Entry(0, 0, false, server.getInetAddress().getHostAddress(), server.getLocalPort(), "POST", "/", 0,
                request(body).getBytes(StandardCharsets.UTF_8), null, 0);
    }

    private String nextReceived() throws Exception {
        return received.poll(15, TimeUnit.SECONDS);
    }

    @Test
    void accessControlSendsTheBodyAsItWasRecorded() throws Exception {
        AccessControlTab tab = fx(() -> new AccessControlTab(engine));
        fx(() -> {
            Entry post = entry(BODY);
            tab.setBaseline(new Entry(0, 0, false, post.host(), post.port(), "GET", "/", 0,
                    request("GET", BODY).getBytes(StandardCharsets.UTF_8), null, 0));     // it tests GET and HEAD only
            ((Button) field(tab, "test")).fire();
            return null;
        });
        assertEquals(request("GET", BODY), nextReceived());
    }

    @Test
    void theIdentityMatrixSendsTheBodyAsItWasRecorded() throws Exception {
        IdentityMatrixTab tab = fx(() -> new IdentityMatrixTab(engine, issues -> { }));
        fx(() -> {
            tab.setBaseline(entry(BODY));
            ((Button) field(tab, "run")).fire();        // a dry run: POST changes state
            return null;
        });
        await("the preview", () -> field(tab, "lastResult") != null);
        IdentityMatrix.Result result = field(tab, "lastResult");
        assertEquals(request(BODY), new String(result.exchange("Owner").request(), StandardCharsets.ISO_8859_1));
    }

    @Test
    void theTokenAnalyzerSendsTheBodyAsItWasPasted() throws Exception {
        TokenAnalyzerTab tab = fx(() -> new TokenAnalyzerTab(engine));
        fx(() -> {
            paste(field(tab, "requestArea"), request(BODY));
            target(tab);
            ((javafx.scene.control.CheckBox) field(tab, "tls")).setSelected(false);
            ((TextField) field(tab, "regexField")).setText("(tok1)");
            ((TextField) field(tab, "sampleCountField")).setText("2");
            ((Button) field(tab, "analyzeButton")).fire();
            return null;
        });
        assertEquals(request(BODY), nextReceived());
        awaitAnalysis(tab);
    }

    @Test
    void theTokenAnalyzerSendsLettersOutsideLatin1() throws Exception {
        TokenAnalyzerTab tab = fx(() -> new TokenAnalyzerTab(engine));
        fx(() -> {
            paste(field(tab, "requestArea"), "POST / HTTP/1.1\nHost: a\n\nad=\u015f\u011f");
            target(tab);
            ((javafx.scene.control.CheckBox) field(tab, "tls")).setSelected(false);
            ((TextField) field(tab, "regexField")).setText("(tok1)");
            ((TextField) field(tab, "sampleCountField")).setText("2");
            ((Button) field(tab, "analyzeButton")).fire();
            return null;
        });
        String sent = new String(nextReceived().getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
        assertEquals("ad=\u015f\u011f", sent.substring(sent.indexOf("\r\n\r\n") + 4));
        awaitAnalysis(tab);
    }

    /** Closing the server earlier would leave an error dialog open for the tests that follow. */
    private static void awaitAnalysis(TokenAnalyzerTab tab) throws Exception {
        Button analyze = field(tab, "analyzeButton");
        UiTestSupport.await("the end of the analysis", () -> !analyze.isDisable());
    }

    private void target(Tab tab) throws Exception {
        ((TextField) field(tab, "host")).setText(server.getInetAddress().getHostAddress());
        ((TextField) field(tab, "port")).setText(Integer.toString(server.getLocalPort()));
    }

    private static void paste(TextArea area, String text) {
        Clipboard.getSystemClipboard().setContent(Map.of(DataFormat.PLAIN_TEXT, text));
        area.paste();
    }

    @Test
    void aPasteChangesOnlyTheSelection() throws Exception {
        fx(() -> {
            RequestArea area = new RequestArea();
            area.setFullText("a\r\nb\u0000c\r\nd\ne");
            area.selectRange(2, 4);
            paste(area, "x\r\ny\nz");
            assertEquals("a\r\nx\r\ny\nz\r\nd\ne", area.fullText());
            area.undo();
            assertEquals("a\r\nb\u0000c\r\nd\ne", area.fullText());
            area.selectAll();
            paste(area, "1\r\n2\r");
            assertEquals("1\r\n2\r", area.fullText());
            paste(area, "3");
            assertEquals("1\r\n23\r", area.fullText());
            return null;
        });
    }

    // ---- Fuzzer ----

    @Test
    void theFuzzerChangesOnlyTheMarkedPosition() throws Exception {
        FuzzerTab tab = fuzzer(BODY);
        TextArea area = field(tab, "requestArea");
        fx(() -> {
            area.insertText(area.getText().indexOf("two"), "§");
            area.insertText(area.getText().indexOf("two") + 3, "§");
            for (Object box : (List<?>) field(tab, "editors")) {
                ((TextArea) field(box, "list")).setText("2");
            }
            ((Button) field(tab, "start")).fire();
            return null;
        });
        assertEquals(request(BODY.replace("two", "2")), nextReceived());
    }

    @Test
    void markingAcrossLinesKeepsTheText() throws Exception {
        String marked = BODY.replace("one\r\ntwo\nthree\r", "§one\r\ntwo\nthree§\r");
        for (int way = 0; way < 3; way++) {
            int how = way;
            FuzzerTab tab = fuzzer(BODY);
            TextArea area = field(tab, "requestArea");
            String saved = fx(() -> {
                int from = area.getText().indexOf("one");
                area.selectRange(from, area.getText().indexOf("three") + 5);
                String selected = area.getSelectedText();
                switch (how) {
                    case 0 -> area.replaceSelection("§" + selected + "§");
                    case 1 -> {
                        area.replaceSelection("§");
                        area.replaceSelection(selected);
                        area.replaceSelection("§");
                    }
                    default -> {
                        area.replaceSelection("§");     // typed over the selection by mistake
                        area.undo();
                        area.insertText(from, "§");
                        area.insertText(from + 1 + selected.length(), "§");
                    }
                }
                return body(tab.snapshotDefinition());
            });
            assertEquals(marked, saved, "way " + way);
        }
    }

    @Test
    void aSavedAttackKeepsItsRequest() throws Exception {
        FuzzerTab tab = fuzzer("other");
        String marked = BODY.replace("two", "§two§");
        assertEquals(marked, fx(() -> {
            tab.restoreDefinition(fuzzerDefinition(marked));
            return body(tab.snapshotDefinition());
        }));
        assertEquals(marked.replace("one", "1"), fx(() -> {
            TextArea area = field(tab, "requestArea");
            int at = area.getText().indexOf("one");
            area.replaceText(at, at + 3, "1");
            return body(tab.snapshotDefinition());
        }));
    }

    private FuzzerTab fuzzer(String body) throws Exception {
        return fx(() -> new FuzzerTab(engine, "1", entry(body), s -> { }, e -> { }));
    }

    private FuzzerAttackDefinition fuzzerDefinition(String body) {
        return new FuzzerAttackDefinition("POST / HTTP/1.1\nHost: a\n\n" + body, StandardCharsets.UTF_8, "a", 80, false,
                null, List.of(), List.of(), 1, false, "", "Match");
    }

    private static String body(FuzzerAttackDefinition definition) {
        return definition.requestText().substring(definition.requestText().indexOf("\n\n") + 2);
    }
}
