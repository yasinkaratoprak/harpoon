package com.harpoon.ui;

import com.harpoon.core.Entry;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Shared by the headless UI tests that need the JavaFX toolkit. */
final class UiTestSupport {

    private UiTestSupport() {
    }

    static void startToolkit() throws InterruptedException {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
    }

    /** Runs {@code task} on the JavaFX thread and returns its result; an assertion that fails there fails the test. */
    static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        Platform.runLater(f);
        try {
            return f.get(20, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof AssertionError assertion) {
                throw assertion;
            }
            throw e;
        }
    }

    /** Waits until {@code condition}, checked on the JavaFX thread, holds. */
    static void await(String what, Callable<Boolean> condition) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (!fx(condition)) {
            assertTrue(System.nanoTime() < deadline, "timed out waiting for: " + what);
            Thread.sleep(20);
        }
    }

    @SuppressWarnings("unchecked")
    static <T> T field(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return (T) f.get(target);
    }

    /** Shows {@code tab} in a (headless) window; call on the JavaFX thread and hide the stage afterwards. */
    static Stage show(Tab tab) {
        Stage stage = new Stage();
        stage.setScene(new Scene(new TabPane(tab), 1000, 700));
        stage.show();
        return stage;
    }

    /** Sorts by the column with this header, as a click on it does. */
    static <T> void sortBy(TableView<T> table, String header, TableColumn.SortType type) {
        TableColumn<T, ?> column = table.getColumns().stream().filter(c -> header.equals(c.getText())).findFirst()
                .orElseThrow(() -> new AssertionError("no column: " + header));
        column.setSortType(type);
        table.getSortOrder().clear();
        table.getSortOrder().add(column);
    }

    static Entry entry(long id, int responseSize) {
        byte[] request = ("GET /p" + id + " HTTP/1.1\r\nHost: example.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] response = ("HTTP/1.1 200 OK\r\n\r\n" + "x".repeat(responseSize)).getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(id, 1, false, "example.test", 80, "GET", "/p" + id, 200, request, response, id);
    }
}
