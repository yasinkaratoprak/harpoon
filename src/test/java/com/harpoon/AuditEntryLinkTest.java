package com.harpoon;

import com.harpoon.core.AccessControlChecker;
import com.harpoon.core.ActiveScanner;
import com.harpoon.core.AuditLog;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.Identity;
import com.harpoon.core.RequestPipeline;
import com.harpoon.core.RequestSender;
import com.harpoon.core.Scope;
import com.harpoon.core.ScopeGuard;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tracing a scope guard decision back to History: tool traffic records the entry it started from, proxied traffic
 * records its flow id and is matched to the stored entry afterwards, and the trail stays append-only throughout.
 *
 * <p>As in {@link ScopeGuardTest} the target is 127.0.0.1 and the project's Scope never contains it.
 */
class AuditEntryLinkTest {

    @TempDir
    Path tmp;

    private HttpServer server;
    private int port;
    private final AtomicInteger hits = new AtomicInteger();
    private final List<Entry> stored = new CopyOnWriteArrayList<>();
    private Engine engine;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            hits.incrementAndGet();
            byte[] b = "<html>ok</html>".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), stored::add);
        engine.scope.add("in-scope.example");
    }

    @AfterEach
    void tearDown() throws Exception {
        engine.close();
        server.stop(0);
    }

    // ---- tool traffic: the source History entry ----

    @Test
    void aRequesterSendFromAHistoryEntryWritesItsIdOnWarnBlockAndOverrideRows() throws Exception {
        long n = 4711;
        RequestSender direct = engine.senderFor(ScopeGuard.Source.REQUESTER);

        engine.scopeGuard.setMode(ScopeGuard.Mode.WARN);
        ScopeGuard.withEntry(n, () -> direct.send("127.0.0.1", port, false, get("/warn"))).get(10, TimeUnit.SECONDS);
        AuditLog.Record warn = newest("REQUESTER", "WARN");
        assertEquals(n, warn.entryId());
        assertEquals(n, warn.historyEntryId());

        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        hits.set(0);
        assertThrows(Exception.class, () -> ScopeGuard.withEntry(n,
                () -> direct.send("127.0.0.1", port, false, get("/block"))).get(10, TimeUnit.SECONDS));
        assertEquals(0, hits.get());
        assertEquals(n, newest("REQUESTER", "BLOCK").entryId());

        // The tab's order: the entry outside, the one-shot override inside.
        ScopeGuard.withEntry(n, () -> ScopeGuard.withOverride("agreed with the owner",
                () -> direct.send("127.0.0.1", port, false, get("/override")))).get(10, TimeUnit.SECONDS);
        AuditLog.Record override = newest("REQUESTER", "OVERRIDE");
        assertEquals(n, override.entryId());
        assertEquals("agreed with the owner", override.overrideReason());

        // The pipeline path (Rewrite Rules on) sends on another thread: the entry id and the flow id travel along.
        engine.scopeGuard.setMode(ScopeGuard.Mode.WARN);
        RequestPipeline.Options stages = RequestPipeline.Options.defaults(RequestPipeline.Source.REQUESTER).withRewrite(true);
        long flow = RequestPipeline.nextFlowId();
        ScopeGuard.withEntry(n, () -> engine.pipeline.send(RequestPipeline.Source.REQUESTER, stages, "127.0.0.1", port,
                false, get("/pipeline"), flow)).get(10, TimeUnit.SECONDS);
        AuditLog.Record piped = newest("REQUESTER", "WARN");
        assertEquals(n, piped.entryId());
        assertEquals(flow, piped.flowId());
        assertNull(piped.linkedEntryId(), "a Requester send is not stored in History, so nothing is linked");

        // The context does not leak: a request typed by hand afterwards has no entry id.
        assertEquals(0, ScopeGuard.currentEntryId());
        direct.send("127.0.0.1", port, false, get("/typed")).get(10, TimeUnit.SECONDS);
        assertNull(newest("REQUESTER", "WARN").entryId());
        ScopeGuard.withEntry(0, () -> direct.send("127.0.0.1", port, false, get("/zero"))).get(10, TimeUnit.SECONDS);
        assertNull(newest("REQUESTER", "WARN").entryId(), "0 means no source entry");
    }

    @Test
    void fuzzerScannerAndAccessCheckCarryTheirSourceEntry() throws Exception {
        engine.scopeGuard.setMode(ScopeGuard.Mode.WARN);
        Scope engineGate = new Scope();
        engineGate.add("127.0.0.1");

        // Fuzzer wraps whichever sender it uses; here the pipeline view.
        ScopeGuard.tagEntry(21, engine.pipeline.asSender(RequestPipeline.Source.FUZZER,
                        RequestPipeline.Options.defaults(RequestPipeline.Source.FUZZER).withRewrite(true)))
                .send("127.0.0.1", port, false, get("/i")).get(10, TimeUnit.SECONDS);
        AuditLog.Record fuzzer = newest("FUZZER", "WARN");
        assertEquals(21L, fuzzer.entryId());
        assertNotNull(fuzzer.flowId());

        // The scanner takes the id from the entry it scans.
        new ActiveScanner(engine.senderFor(ScopeGuard.Source.SCANNER), engineGate)
                .scan(new Entry(22, 0, false, "127.0.0.1", port, "GET", "/a?q=1", 200, get("/a?q=1"), null, 0))
                .get(30, TimeUnit.SECONDS);
        List<AuditLog.Record> scanner = engine.audit.query(new AuditLog.Filter("SCANNER", "WARN", null), 500)
                .get(5, TimeUnit.SECONDS);
        assertFalse(scanner.isEmpty());
        assertTrue(scanner.stream().allMatch(r -> Long.valueOf(22).equals(r.entryId())), scanner.toString());

        new AccessControlChecker(ScopeGuard.tagEntry(23, engine.senderFor(ScopeGuard.Source.ACCESS_CHECK)), engineGate)
                .check(new Entry(0, 0, false, "127.0.0.1", port, "GET", "/ac", 200, get("/ac"), null, 0),
                        List.of(new Identity("guest", ""))).get(20, TimeUnit.SECONDS);
        List<AuditLog.Record> access = engine.audit.query(new AuditLog.Filter("ACCESS_CHECK", "WARN", null), 50)
                .get(5, TimeUnit.SECONDS);
        assertFalse(access.isEmpty());
        assertTrue(access.stream().allMatch(r -> Long.valueOf(23).equals(r.entryId())), access.toString());
    }

    // ---- proxy traffic: the flow id ----

    @Test
    void aProxiedOutOfScopeRequestInWarnModeWritesAFlowIdThatMatchesTheStoredEntry() throws Exception {
        int proxyPort = freePort();
        engine.startProxy("127.0.0.1", proxyPort);
        engine.scopeGuard.setMode(ScopeGuard.Mode.WARN);

        assertEquals(200, viaProxy(proxyPort, "/p1"));
        Entry entry = awaitStored(1);
        assertTrue(entry.id() > 0);
        engine.audit.flush();

        AuditLog.Record row = newest("PROXY", "WARN");
        assertNull(row.entryId(), "the History id is not known when the request is decided");
        assertNotNull(row.flowId());
        assertEquals(entry.id(), row.linkedEntryId(), "the flow id leads to the stored entry");
        assertEquals(entry.id(), row.historyEntryId());

        // The match is on disk, and it got there without touching the audit row.
        engine.audit.flush();
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + tmp.resolve("project").resolve(AuditLog.FILE_NAME));
             Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("SELECT a.entry_id, f.entry_id FROM audit a JOIN flow_entry f"
                     + " ON f.flow_id = a.flow_id WHERE a.source = 'PROXY'")) {
            assertTrue(rs.next());
            rs.getLong(1);
            assertTrue(rs.wasNull(), "audit.entry_id stays NULL for proxy rows");
            assertEquals(entry.id(), rs.getLong(2));
        }
    }

    @Test
    void aBlockedRequestWritesNoDanglingEntryId() throws Exception {
        int proxyPort = freePort();
        engine.startProxy("127.0.0.1", proxyPort);
        engine.scopeGuard.setMode(ScopeGuard.Mode.BLOCK);
        engine.scopeGuard.setBlockProxyTraffic(true);

        hits.set(0);
        assertEquals(502, viaProxy(proxyPort, "/blocked"));
        assertEquals(0, hits.get());
        // Whether or not the proxy leaves a "failed" line in History for the refused request (the buffered path
        // does, the streaming path does not), the audit row must not claim an entry.
        engine.history.barrier().get(5, TimeUnit.SECONDS);
        AuditLog.Record row = newest("PROXY", "BLOCK");
        assertNull(row.entryId());
        assertNotNull(row.flowId(), "the flow id is all a blocked proxy row keeps");
        assertNull(row.linkedEntryId());
        assertNull(row.historyEntryId(), "nothing to show in History for a request that was never sent");

        // A blocked tool request keeps its source entry (if any) and nothing else.
        assertThrows(Exception.class, () -> engine.senderFor(ScopeGuard.Source.REQUESTER)
                .send("127.0.0.1", port, false, get("/typed")).get(5, TimeUnit.SECONDS));
        AuditLog.Record typed = newest("REQUESTER", "BLOCK");
        assertNull(typed.entryId());
        assertNull(typed.historyEntryId());

        // linkFlow only accepts flows that went out with an audit row.
        engine.scopeGuard.linkFlow(row.flowId(), 999);
        engine.scopeGuard.linkFlow(123456789L, 999);
        assertNull(newest("PROXY", "BLOCK").linkedEntryId());
    }

    // ---- the file: migration, append-only, CSV ----

    @Test
    void anAuditDbFromThePreviousSchemaOpensAndMigratesAndStaysAppendOnly() throws Exception {
        Path db = tmp.resolve("old").resolve(AuditLog.FILE_NAME);
        Files.createDirectories(db.getParent());
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            // Exactly what schema version 1 created.
            s.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,"
                    + " source TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, decision TEXT NOT NULL,"
                    + " mode TEXT NOT NULL, override_reason TEXT, entry_id INTEGER)");
            s.execute("CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit"
                    + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
            s.execute("CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit"
                    + " BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END");
            s.execute("INSERT INTO audit(ts, source, host, port, decision, mode, override_reason, entry_id)"
                    + " VALUES(5, 'REQUESTER', 'old.example', 443, 'BLOCK', 'BLOCK', NULL, NULL)");
            s.execute("PRAGMA user_version=1");
        }

        AuditLog audit = AuditLog.open(db);
        audit.append(6, "PROXY", "new.example", 80, "WARN", "WARN", null, null, 77L);
        audit.append(7, "REQUESTER", "tool.example", 80, "WARN", "WARN", null, 12L, null);
        audit.linkFlow(77, 3);
        audit.linkFlow(77, 4);   // a second link of the same flow is ignored, never an update
        List<AuditLog.Record> rows = audit.query(AuditLog.Filter.ALL, 10).get(5, TimeUnit.SECONDS);
        assertEquals(3, rows.size());
        AuditLog.Record old = rows.get(2);
        assertEquals("old.example", old.host());
        assertNull(old.flowId());
        assertNull(old.historyEntryId());
        AuditLog.Record proxied = rows.get(1);
        assertEquals(77L, proxied.flowId());
        assertEquals(3L, proxied.linkedEntryId());
        assertEquals(12L, rows.get(0).historyEntryId());
        // The filter still works over the join.
        assertEquals(1, audit.query(new AuditLog.Filter("proxy", "warn", "NEW."), 10).get(5, TimeUnit.SECONDS).size());

        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            try (ResultSet rs = s.executeQuery("PRAGMA user_version")) {
                assertTrue(rs.next());
                assertEquals(2, rs.getInt(1));
            }
            assertThrows(SQLException.class, () -> s.executeUpdate("UPDATE audit SET entry_id = 1"));
            assertThrows(SQLException.class, () -> s.executeUpdate("UPDATE audit SET flow_id = 1"));
            assertThrows(SQLException.class, () -> s.executeUpdate("DELETE FROM audit"));
            assertThrows(SQLException.class, () -> s.executeUpdate("UPDATE flow_entry SET entry_id = 9"));
            assertThrows(SQLException.class, () -> s.executeUpdate("DELETE FROM flow_entry"));
        }
        audit.close();

        // Opening the migrated file again changes nothing.
        AuditLog again = AuditLog.open(db);
        assertEquals(3, again.query(AuditLog.Filter.ALL, 10).get(5, TimeUnit.SECONDS).size());
        again.close();
    }

    @Test
    void csvExportCarriesTheFlowIdColumnAndKeepsTheFormulaGuard() {
        String csv = AuditLog.toCsv(List.of(
                new AuditLog.Record(1, 0, "PROXY", "=cmd|' /C calc'!A0", 80, "WARN", "WARN", null, null, 1700000000000042L, 9L),
                new AuditLog.Record(2, 0, "REQUESTER", "plain.example", 80, "OVERRIDE", "BLOCK", "+SUM(A1)", 12L, null, null)));
        String[] lines = csv.split("\n");
        assertEquals("id,time,source,host,port,decision,mode,override_reason,entry_id,flow_id", lines[0]);
        assertTrue(lines[1].endsWith(",,1700000000000042"), lines[1]);
        assertTrue(lines[2].endsWith(",12,"), lines[2]);
        assertTrue(csv.contains("\"'=cmd|' /C calc'!A0\""), csv);
        assertTrue(csv.contains("\"'+SUM(A1)\""), csv);
    }

    @Test
    void flowIdsAreNotReusedByALaterRun() {
        // A sequence that restarted at 1 would let an old audit row match a new session's entry.
        long a = RequestPipeline.nextFlowId();
        long b = RequestPipeline.nextFlowId();
        assertNotEquals(a, b);
        assertTrue(a > 1_000_000_000_000L, "flow ids start at the process start time, got " + a);
    }

    // ---- helpers ----

    private AuditLog.Record newest(String source, String decision) throws Exception {
        List<AuditLog.Record> rows = engine.audit.query(new AuditLog.Filter(source, decision, null), 1)
                .get(5, TimeUnit.SECONDS);
        assertFalse(rows.isEmpty(), "no " + decision + " row for " + source);
        return rows.get(0);
    }

    private Entry awaitStored(int count) throws InterruptedException {
        long end = System.currentTimeMillis() + 10_000;
        while (stored.size() < count && System.currentTimeMillis() < end) {
            Thread.sleep(20);
        }
        assertTrue(stored.size() >= count, "the proxied exchange was not stored in History");
        return stored.get(count - 1);
    }

    private byte[] get(String path) {
        return ("GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
    }

    private static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    private int viaProxy(int proxyPort, String path) throws Exception {
        try (Socket s = new Socket("127.0.0.1", proxyPort)) {
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            out.write(("GET http://127.0.0.1:" + port + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            InputStream in = s.getInputStream();
            StringBuilder sb = new StringBuilder();
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    sb.append(new String(buf, 0, n, StandardCharsets.ISO_8859_1));
                    if (sb.indexOf("\r\n\r\n") >= 0) {
                        break;
                    }
                }
            } catch (java.net.SocketTimeoutException | java.net.SocketException ignored) {
                // closed or silent: the caller looks at what arrived
            }
            String[] first = sb.toString().split("\r\n", 2)[0].split(" ");
            return first.length > 1 ? Integer.parseInt(first[1]) : -1;
        }
    }
}
