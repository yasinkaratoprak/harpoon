package com.harpoon.ui;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import javafx.application.Platform;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.entry;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("ui")
class LivePassiveScanTest {

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @Test
    void findingsArriveOnTheFxThreadInTrafficOrderAndNothingIsScannedAfterClose() throws Exception {
        List<Long> scanned = new CopyOnWriteArrayList<>();
        List<Issue> all = new CopyOnWriteArrayList<>();
        List<Boolean> onFx = new CopyOnWriteArrayList<>();
        LivePassiveScan scan = new LivePassiveScan((issues, source) -> {
            onFx.add(Platform.isFxApplicationThread());
            all.addAll(issues);
            scanned.add(source.id());
        });
        try (scan) {
            fx(() -> {
                for (long id = 1; id <= 20; id++) {
                    scan.submit(leaky(id));
                }
                assertTrue(scanned.isEmpty(), "submit only queues: the JavaFX thread does no scanning");
                return null;
            });
            await("all findings", () -> scanned.size() == 20);
            assertEquals(java.util.stream.LongStream.rangeClosed(1, 20).boxed().toList(), scanned);
            assertTrue(onFx.stream().allMatch(b -> b));
            assertTrue(all.size() >= 20);
        }
        scan.submit(leaky(21));     // traffic that arrives while the application closes is ignored, not an error
        assertEquals(20, scanned.size());
    }

    /** A page without security headers: the passive scanner always reports something. */
    private static Entry leaky(long id) {
        Entry e = entry(id, 0);
        byte[] response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1\r\n\r\n<html></html>"
                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        return new Entry(id, 1, e.tls(), e.host(), e.port(), e.method(), e.path(), 200, e.request(), response, 1);
    }

    @Test
    void closingDeliversWhatIsStillQueued() throws Exception {
        List<Long> scanned = new CopyOnWriteArrayList<>();
        LivePassiveScan scan = new LivePassiveScan((issues, source) -> scanned.add(source.id()));
        fx(() -> {      // like Application.stop: on the JavaFX thread, so nothing posted to it can run in between
            for (long id = 1; id <= 50; id++) {
                scan.submit(leaky(id));
            }
            scan.close();
            assertEquals(50, scanned.size(), "findings of recorded traffic must not be lost");
            return null;
        });
        fx(() -> null);
        assertEquals(50, scanned.size(), "and they arrive once");
    }

    @Test
    void trafficFromBeforeAClearDoesNotBringFindingsBack() throws Exception {
        List<Long> scanned = new CopyOnWriteArrayList<>();
        try (LivePassiveScan scan = new LivePassiveScan((issues, source) -> scanned.add(source.id()))) {
            fx(() -> {
                for (long id = 1; id <= 20; id++) {
                    scan.submit(leaky(id));
                }
                scan.discardPending();
                scan.submit(leaky(21));
                return null;
            });
            await("the later entry", () -> scanned.contains(21L));
            assertEquals(List.of(21L), scanned);
        }
    }
}
