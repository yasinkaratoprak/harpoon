package com.harpoon.ui;

import com.harpoon.core.OobBackend;
import com.harpoon.core.OobServer;
import com.harpoon.core.RemoteOobClient;
import com.sun.net.httpserver.HttpServer;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.prefs.Preferences;

import static com.harpoon.ui.UiTestSupport.await;
import static com.harpoon.ui.UiTestSupport.field;
import static com.harpoon.ui.UiTestSupport.fx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A payload copied after a switch must point at the backend that is listening, not at the one just replaced. */
@Tag("ui")
class OobBackendSwitchTest {

    private static final List<String> KEYS = List.of("oobLocalBaseDomain", "oobLocalDnsPort", "oobLocalHttpPort",
            "oobLocalAnswerIp", "oobRemoteBaseDomain", "oobRemoteApiBaseUrl", "oobRemoteFingerprint");

    private final Preferences prefs = Preferences.userRoot().node("com/harpoon");
    private final Map<String, String> before = new HashMap<>();
    private final AtomicReference<OobBackend> active =
            new AtomicReference<>(new OobServer("old.test", 5353, 8081, "127.0.0.1", "127.0.0.1"));
    private HttpServer collector;
    private OobTab tab;

    @BeforeAll
    static void toolkit() throws Exception {
        UiTestSupport.startToolkit();
    }

    @BeforeEach
    void open() throws Exception {
        // Both switches save their fields; on macOS the Preferences do not follow the isolated user.home.
        KEYS.forEach(k -> before.put(k, prefs.get(k, null)));
        collector = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        collector.createContext("/", exchange -> {
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        collector.start();
        tab = fx(() -> new OobTab(active, "127.0.0.1"));
    }

    @AfterEach
    void close() {
        active.get().stop();
        collector.stop(0);
        before.forEach((k, v) -> {
            if (v == null) {
                prefs.remove(k);
            } else {
                prefs.put(k, v);
            }
        });
    }

    @Test
    void everySwitchClearsTheAddressesOfTheReplacedBackend() throws Exception {
        OobBackend first = active.get();
        generateToken();
        fire("Use local");
        assertNotSame(first, active.get());
        assertEquals(List.of("", "", ""), addresses(), "local to a new local listener");

        generateToken();
        fx(() -> {
            ((TextField) field(tab, "remoteBaseDomainField")).setText("remote.test");
            ((TextField) field(tab, "remoteApiUrlField")).setText("http://127.0.0.1:" + collector.getAddress().getPort());
            ((TextField) field(tab, "remoteApiKeyField")).setText("key");
            ((TextField) field(tab, "remoteFingerprintField")).setText("");
            return null;
        });
        fire("Connect");
        await("the collector", () -> active.get() instanceof RemoteOobClient);
        assertEquals(List.of("", "", ""), addresses(), "local to remote");

        generateToken();
        assertTrue(addresses().get(1).endsWith(".remote.test"), addresses().toString());
        fire("Use local");
        assertInstanceOf(OobServer.class, active.get());
        assertEquals(List.of("", "", ""), addresses(), "remote to local");
    }

    private void generateToken() throws Exception {
        fire("Generate new token");
        assertTrue(addresses().stream().noneMatch(String::isEmpty), addresses().toString());
    }

    /** Token, DNS host and HTTP URL as shown. */
    private List<String> addresses() throws Exception {
        return fx(() -> {
            List<String> shown = new ArrayList<>();
            for (String name : List.of("tokenField", "dnsHostField", "httpUrlField")) {
                shown.add(((TextField) field(tab, name)).getText());
            }
            return shown;
        });
    }

    private void fire(String text) throws Exception {
        fx(() -> {
            button(tab.getContent(), text).fire();
            return null;
        });
    }

    private static Button button(Node root, String text) {
        if (root instanceof Button b && text.equals(b.getText())) {
            return b;
        }
        if (root instanceof Parent p) {
            for (Node child : p.getChildrenUnmodifiable()) {
                Button found = button(child, text);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }
}
