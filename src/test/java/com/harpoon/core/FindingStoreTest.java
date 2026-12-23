package com.harpoon.core;

import com.harpoon.core.classify.ClassificationCatalog;
import com.harpoon.core.classify.Cvss;
import com.harpoon.core.classify.FindingClassification;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FindingStoreTest {

    @TempDir
    Path dir;

    private static Entry entry(long id, String path, String body) {
        byte[] req = ("GET " + path + " HTTP/1.1\r\nHost: t.example\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = ("HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1);
        return new Entry(id, 1_000 + id, false, "t.example", 80, "GET", path, 200, req, res, 12);
    }

    private static Issue issue(String path, String detail) {
        return new Issue(Severity.MEDIUM, "Missing HSTS header", detail, "t.example", path);
    }

    // ---- dedupe ----

    @Test
    void theSameProofTwiceIsOneFindingAndNewPlacesMergeAsInstances() {
        FindingStore store = FindingStore.inMemory();
        Entry a = entry(1, "/a?x=1", "one");
        FindingStore.Ingested first = store.ingest(issue("/a?x=1", "no HSTS"), a);
        assertTrue(first.created());
        assertFalse(store.ingest(issue("/a?x=1", "no HSTS"), a).created());       // re-scan of the same exchange
        assertEquals(1, store.all().size());
        assertEquals(1, store.all().get(0).instances().size());
        assertEquals(1, store.all().get(0).evidence().size());

        // the same proof at the same URL from another exchange (query values differ) merges into the finding
        FindingStore.Ingested again = store.ingest(issue("/a?x=2", "no  HSTS "), entry(2, "/a?x=2", "two"));
        assertFalse(again.created());
        assertEquals(1, store.all().size());
        assertEquals(2, store.all().get(0).instances().size());
        assertEquals(2, store.all().get(0).evidence().size());

        // another URL, parameter set or proof is a different finding
        store.ingest(issue("/b", "no HSTS"), entry(3, "/b", ""));
        store.ingest(issue("/a?y=1", "no HSTS"), entry(4, "/a?y=1", ""));
        store.ingest(issue("/a?x=1", "HSTS max-age too short"), a);
        assertEquals(4, store.all().size());
        assertEquals("missing-hsts-header", store.all().get(0).ruleId());
    }

    @Test
    void urlNormalisationAndKeys() {
        assertEquals("t.example/a?b&x", FindingStore.normalizeUrl("T.Example", "/a?x=1&b=2#frag"));
        assertEquals("t.example/", FindingStore.normalizeUrl("t.example", ""));
        assertEquals(FindingStore.fingerprint("a  b\n"), FindingStore.fingerprint(" a b"));
        assertTrue(FindingStore.dedupeKey("r", "h", "/p", "header", "q", "fp").contains("|header|q|fp"));
    }

    @Test
    void ingestsBeforeTheBackgroundLoadAreQueuedSoAStartupRescanDoesNotDuplicate() throws Exception {
        FindingStore first = FindingStore.open(dir);
        Entry e = entry(7, "/x", "body");
        first.ingest(issue("/x", "no HSTS"), e);
        first.flush();

        FindingStore reopened = FindingStore.openInBackground(dir);
        reopened.ingest(issue("/x", "no HSTS"), e);                 // the startup passive re-scan
        long deadline = System.currentTimeMillis() + 10_000;
        while (!reopened.isLoaded() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        reopened.flush();
        assertEquals(1, reopened.all().size());
        assertEquals(1, reopened.all().get(0).instances().size());
        assertEquals(1, FindingStore.open(dir).all().size());
    }

    // ---- persistence ----

    @Test
    void findingsWithTheirLifecycleNotesClassificationAndAttachmentsSurviveARestart() throws Exception {
        FindingStore store = FindingStore.open(dir);
        Finding f = store.ingest(issue("/a", "no HSTS"), entry(1, "/a", "ok")).finding();
        store.setStatus(f.id(), Finding.Status.CONFIRMED);
        store.addNote(f.id(), "reproduced on staging");
        store.setText(f.id(), "## Detail\nmissing header", "Send Strict-Transport-Security");
        store.setClassification(f.id(), new FindingClassification(
                Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                ClassificationCatalog.require(true, ClassificationCatalog.cwe().get(0).edition(), ClassificationCatalog.cwe().get(0).id()),
                null));
        Path file = Files.writeString(dir.resolve("shot.txt"), "screenshot bytes");
        store.attach(f.id(), file);
        Finding manual = store.createFromExchange(entry(9, "/admin", "secret page"), "Admin panel exposed", Severity.HIGH, "");
        store.flush();

        FindingStore again = FindingStore.open(dir);
        assertEquals(2, again.all().size());
        Finding back = again.get(f.id());
        assertEquals(Finding.Status.CONFIRMED, back.status());
        assertEquals(List.of("reproduced on staging"), back.notes().stream().map(Finding.Note::text).toList());
        assertEquals("Send Strict-Transport-Security", back.remediation());
        assertTrue(back.description().startsWith("## Detail"));
        assertEquals("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", back.cvssVector());
        assertEquals(1, back.cweIds().size());
        assertTrue(back.owaspTags().isEmpty());
        assertEquals(1, back.attachments().size());
        Path stored = dir.resolve(back.attachments().get(0).storedPath());
        assertTrue(stored.startsWith(dir.resolve(FindingStore.EVIDENCE_DIR)));
        assertEquals("screenshot bytes", Files.readString(stored));
        assertArrayEquals(entry(1, "/a", "ok").request(), back.evidence().get(0).request());
        assertEquals(12, back.evidence().get(0).timingMillis());
        Finding manualBack = again.get(manual.id());
        assertEquals("manual", manualBack.ruleId());
        assertEquals(Finding.Confidence.TENTATIVE, manualBack.confidence());
        assertEquals(9, manualBack.instances().get(0).entryId());
        // ids keep counting after a restart
        Finding next = again.createFromExchange(entry(10, "/z", ""), "z", Severity.LOW, "");
        assertTrue(next.id() > manual.id());
        again.flush();
    }

    @Test
    void attachmentNamesCannotEscapeTheEvidenceFolder() throws Exception {
        FindingStore store = FindingStore.open(dir);
        Finding f = store.createFromExchange(entry(1, "/", ""), "t", Severity.INFO, "");
        Path odd = Files.writeString(dir.resolve("..weird name;.txt"), "x");
        Finding withFile = store.attach(f.id(), odd);
        String storedPath = withFile.attachments().get(0).storedPath();
        assertTrue(storedPath.startsWith("evidence/" + f.id() + "/"), storedPath);
        assertFalse(storedPath.contains(".."), storedPath);
        assertThrows(IllegalArgumentException.class, () -> store.attach(999, odd));
        store.flush();
    }

    @Test
    void bulkStatusAndClear() {
        FindingStore store = FindingStore.inMemory();
        long a = store.ingest(issue("/a", "x"), null).finding().id();
        long b = store.ingest(issue("/b", "x"), null).finding().id();
        store.setStatus(List.of(a, b, 42L), Finding.Status.FALSE_POSITIVE);
        assertTrue(store.all().stream().allMatch(f -> f.status() == Finding.Status.FALSE_POSITIVE));
        assertTrue(store.get(a).updatedAt() >= store.get(a).createdAt());
        store.clear();
        assertTrue(store.all().isEmpty());
        assertNull(store.setStatus(a, Finding.Status.OPEN));
    }

    // ---- immutability ----

    @Test
    void evidenceSnapshotsAreImmutable() {
        byte[] req = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] res = "HTTP/1.1 200 OK\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1);
        Finding.Evidence ev = new Finding.Evidence(1, req, res, List.of(new Finding.Range(true, 0, 8)), 5, "", 1);
        req[0] = 'X';                       // changing the caller's array does not reach the snapshot
        assertEquals('G', ev.request()[0]);
        byte[] out = ev.response();
        out[0] = 'X';                       // nor does changing what the snapshot handed out
        assertEquals('H', ev.response()[0]);
        assertThrows(UnsupportedOperationException.class, () -> ev.highlights().add(new Finding.Range(false, 0, 1)));
        assertThrows(IllegalArgumentException.class, () -> new Finding.Range(false, 5, 2));

        FindingStore store = FindingStore.inMemory();
        Entry e = entry(1, "/a", "ok");
        Finding f = store.ingest(issue("/a", "x"), e).finding();
        assertThrows(UnsupportedOperationException.class, () -> f.evidence().clear());
        store.setStatus(f.id(), Finding.Status.FIXED);
        store.addNote(f.id(), "n");
        assertArrayEquals(e.request(), store.get(f.id()).evidence().get(0).request(), "status and notes never touch evidence");
        assertEquals(f.evidence().get(0).id(), store.get(f.id()).evidence().get(0).id());
    }

    // ---- migration ----

    @Test
    void aVersionOneDatabaseIsMigratedAndItsFindingsKept() throws Exception {
        Path db = dir.resolve(FindingStore.DB_FILE);
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            FindingStore.createV1(c);
            s.execute("PRAGMA user_version=1");
            s.execute("INSERT INTO findings VALUES(5,'k','rule','Old finding','YUKSEK','CERTAIN','ACCEPTED','d','r',10,20)");
            s.execute("INSERT INTO instances VALUES(5,0,'h','/p','','',3)");
        }
        FindingStore store = FindingStore.open(dir);
        Finding f = store.get(5);
        assertNotNull(f);
        assertEquals("Old finding", f.title());
        assertEquals(Finding.Status.ACCEPTED, f.status());
        assertEquals(Finding.Confidence.CERTAIN, f.confidence());
        assertNull(f.cvssVector());
        assertEquals("/p", f.path());
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("PRAGMA user_version")) {
            assertEquals(FindingStore.SCHEMA_VERSION, rs.getInt(1));
        }
        // the new columns work after the migration
        store.setClassification(5, new FindingClassification(Cvss.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), null, null));
        store.flush();
        assertEquals("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", FindingStore.open(dir).get(5).cvssVector());
        // migrating twice is a no-op
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db)) {
            FindingStore.migrate(c);
        }
        assertEquals(1, FindingStore.open(dir).all().size());
        store.flush();
    }

    @Test
    void aCorruptDatabaseStartsEmpty() throws Exception {
        Files.writeString(dir.resolve(FindingStore.DB_FILE), "nope");
        FindingStore store = FindingStore.open(dir);
        assertTrue(store.isLoaded());
        assertTrue(store.all().isEmpty());
        // ... and is moved aside, so findings are saved again instead of every write failing silently
        assertNull(store.storageProblem());
        try (var files = Files.list(dir)) {
            assertTrue(files.anyMatch(f -> f.getFileName().toString().startsWith(FindingStore.DB_FILE + ".corrupt-")));
        }
        store.ingest(issue("/a", "no HSTS"), entry(1, "/a", "x"));
        store.flush();
        assertEquals(1, FindingStore.open(dir).all().size(), "a finding added after the corrupt start must survive a restart");
    }

    // ---- growth: repeated sightings of the same issue ----

    @Test
    void repeatedSightingsCountAsPlacesButStopAddingEvidenceSnapshots() throws Exception {
        FindingStore store = FindingStore.open(dir);
        for (int i = 1; i <= 40; i++) {
            store.ingest(issue("/poll?t=" + i, "no HSTS"), entry(i, "/poll?t=" + i, "body" + i));
        }
        Finding f = store.all().get(0);
        assertEquals(1, store.all().size());
        assertEquals(40, f.instances().size(), "every visit is still a place");
        assertEquals(FindingStore.MAX_SCANNER_EVIDENCE, f.evidence().size(), "but only the first snapshots are kept");
        store.setStatus(f.id(), Finding.Status.CONFIRMED);
        store.addNote(f.id(), "checked");
        store.flush();

        try (Connection db = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve(FindingStore.DB_FILE));
             Statement st = db.createStatement(); ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM evidence")) {
            assertTrue(rs.next());
            assertEquals(FindingStore.MAX_SCANNER_EVIDENCE, rs.getInt(1));
        }
        FindingStore again = FindingStore.open(dir);
        Finding g = again.all().get(0);
        assertEquals(40, g.instances().size());
        assertEquals(Finding.Status.CONFIRMED, g.status());
        assertEquals("checked", g.notes().get(0).text());
        for (int i = 0; i < f.evidence().size(); i++) {
            assertArrayEquals(f.evidence().get(i).response(), g.evidence().get(i).response(), "snapshot " + i + " kept in order");
        }
        // the startup re-scan of the same traffic changes nothing
        for (int i = 1; i <= 40; i++) {
            assertFalse(again.ingest(issue("/poll?t=" + i, "no HSTS"), entry(i, "/poll?t=" + i, "body" + i)).created());
        }
        assertEquals(g, again.all().get(0));
    }

    @Test
    void aFindingStopsCollectingPlacesAtTheLimit() {
        FindingStore store = FindingStore.inMemory();
        for (int i = 1; i <= FindingStore.MAX_INSTANCES + 25; i++) {
            store.ingest(issue("/p?t=" + i, "no HSTS"), entry(i, "/p?t=" + i, "x"));
        }
        assertEquals(FindingStore.MAX_INSTANCES, store.all().get(0).instances().size());
    }

    @Test
    void manyChangesInARowAllReachTheDisk() throws Exception {
        FindingStore store = FindingStore.open(dir);
        String big = "x".repeat(20_000);
        for (int i = 1; i <= 400; i++) {
            store.ingest(issue("/a?t=" + i, "one"), entry(i, "/a?t=" + i, big));
            store.ingest(issue("/b/" + i, "two"), entry(i, "/b/" + i, big));
        }
        long start = System.nanoTime();
        store.flush();
        assertTrue((System.nanoTime() - start) / 1_000_000 < 10_000, "writes pile up behind the flush limit");
        FindingStore again = FindingStore.open(dir);
        assertEquals(store.all().size(), again.all().size());
        assertEquals(401, again.all().size());
        assertEquals(400, again.all().get(0).instances().size());
    }

    @Test
    void aManualFindingKeepsEachDifferentExchangeOfTheSameRequest() {
        FindingStore store = FindingStore.inMemory();
        byte[] req = "GET /x HTTP/1.1\r\nHost: h\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        Entry first = new Entry(0, 1, false, "h", 80, "GET", "/x", 200, req, "HTTP/1.1 200 OK\r\n\r\nfirst".getBytes(), 0);
        Entry second = new Entry(0, 2, false, "h", 80, "GET", "/x", 500, req, "HTTP/1.1 500 X\r\n\r\nsecond".getBytes(), 0);
        store.createFromExchange(first, "tab: GET /x", Severity.MEDIUM, "");
        store.createFromExchange(second, "tab: GET /x", Severity.MEDIUM, "");
        store.createFromExchange(second, "tab: GET /x", Severity.MEDIUM, "");      // the very same exchange again
        assertEquals(1, store.all().size());
        Finding f = store.all().get(0);
        assertEquals(2, f.evidence().size(), "the second response must not be dropped");
        assertTrue(new String(f.evidence().get(1).response(), StandardCharsets.ISO_8859_1).endsWith("second"));
        assertEquals(1, f.instances().size());
    }

    // ---- exports and views ----

    @Test
    void exportsCarryTheNewFieldsAndKeepTheFormulaGuard() {
        FindingStore store = FindingStore.inMemory();
        Finding f = store.ingest(new Issue(Severity.HIGH, "=HYPERLINK(\"x\")", "-d", "h", "/p"), entry(1, "/p", "")).finding();
        store.setStatus(f.id(), Finding.Status.CONFIRMED);
        store.addNote(f.id(), "@note");
        List<Finding> all = store.all();
        String csv = IssueExport.findingsToCsv(all);
        assertTrue(csv.startsWith("Id,RuleId,Status,Severity,Confidence,Title,Host,Path,Instances,Evidence,"), csv);
        assertTrue(csv.contains("\"'=HYPERLINK(\"\"x\"\")\""), csv);
        assertTrue(csv.contains("\"'-d\""), csv);
        assertTrue(csv.contains("\"'@note\""), csv);
        assertTrue(csv.contains("\"CONFIRMED\""), csv);
        String json = IssueExport.findingsToJson(all);
        assertTrue(json.contains("\"status\": \"CONFIRMED\""), json);
        assertTrue(json.contains("\"evidenceCount\": 1"), json);
        assertFalse(json.contains("HTTP/1.1"), "raw evidence bytes are not part of the export");
        assertTrue(Json.parse(json).isArray());
    }

    @Test
    void findingViewAdaptsBothFindingsAndPlainIssues() {
        FindingStore store = FindingStore.inMemory();
        Finding f = store.ingest(issue("/a", "x"), entry(1, "/a", "")).finding();
        FindingView v = FindingView.of(f);
        assertEquals(f.id(), v.id());
        assertEquals("OPEN", v.status());
        assertEquals(List.of("finding/" + f.id() + "/evidence/" + f.evidence().get(0).id()), v.evidenceRefs());
        FindingView raw = FindingView.of(issue("/b", "y"));
        assertEquals("missing-hsts-header", raw.ruleId());
        assertEquals("/b", raw.path());
        assertTrue(raw.evidenceRefs().isEmpty());
        assertNull(raw.cvssVector());
    }

    // ---- evidence roles and OOB events ----

    private static byte[] wire(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static List<String> roles(Finding f) {
        return f.evidence().stream().map(Finding.Evidence::label).toList();
    }

    @Test
    void anActiveScanIssueKeepsItsThreeRolesAndItsOobEventsAfterAReopen() throws Exception {
        String oob = "1 OOB event(s)\nHTTP from 198.51.100.7:40000 at 2026-11-03T00:00:00Z";
        Issue active = new Issue(Severity.HIGH, "Time-based injection indicator: q", "slower", "t.example", "/s?q=1")
                .withEvidence(List.of(
                        new Issue.Evidence("baseline", wire("GET /s?q=1 HTTP/1.1\r\n\r\n"), wire("HTTP/1.1 200 OK\r\n\r\n"), 12),
                        new Issue.Evidence("control", wire("GET /s?q=2 HTTP/1.1\r\n\r\n"), wire("HTTP/1.1 200 OK\r\n\r\n"), 14),
                        new Issue.Evidence("mutation", wire("GET /s?q=1' HTTP/1.1\r\n\r\n"), wire("HTTP/1.1 200 OK\r\n\r\n"),
                                4012, oob)));
        FindingStore store = FindingStore.open(dir);
        Finding f = store.ingest(active, null).finding();
        assertEquals(List.of("baseline", "control", "mutation"), roles(f));
        store.flush();

        Finding back = FindingStore.open(dir).get(f.id());
        assertEquals(List.of("baseline", "control", "mutation"), roles(back));
        assertEquals(4012, back.evidence().get(2).timingMillis());
        assertEquals(oob, back.evidence().get(2).oobEvents(), "the events stay with the request that triggered them");
        assertEquals("", back.evidence().get(0).oobEvents());
        assertArrayEquals(wire("GET /s?q=1' HTTP/1.1\r\n\r\n"), back.evidence().get(2).request());
    }

    @Test
    void manualAndPassiveEvidenceHasNoRole() throws Exception {
        FindingStore store = FindingStore.open(dir);
        Finding manual = store.createFromExchange(entry(3, "/admin", "x"), "Admin panel", Severity.MEDIUM, "");
        Finding passive = store.ingest(issue("/a", "no HSTS"), entry(4, "/a", "ok")).finding();
        assertEquals(List.of(""), roles(manual));
        assertEquals(List.of(""), roles(passive));
        store.flush();
        FindingStore again = FindingStore.open(dir);
        assertEquals(List.of(""), roles(again.get(manual.id())));
        assertEquals(List.of(""), roles(again.get(passive.id())));
    }

    @Test
    void aVersionTwoDatabaseIsMigratedAndItsEvidenceHasNoRole() throws Exception {
        Path db = dir.resolve(FindingStore.DB_FILE);
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            // What the previous release wrote: the v1 tables plus the v2 classification columns, user_version 2.
            FindingStore.createV1(c);
            for (String col : List.of("cvss_vector", "cwe_id", "cwe_edition", "owasp_id", "owasp_edition")) {
                s.execute("ALTER TABLE findings ADD COLUMN " + col + " TEXT");
            }
            s.execute("PRAGMA user_version=2");
            s.execute("INSERT INTO findings(id, dedupe_key, rule_id, title, severity, confidence, status, description,"
                    + " remediation, created_at, updated_at) VALUES(4,'k','rule','Old active finding','YUKSEK','FIRM','OPEN','d','',10,20)");
            s.execute("INSERT INTO instances VALUES(4,0,'h','/p','','',0)");
            s.execute("INSERT INTO evidence VALUES(9,4,0,X'474554202F70',X'48545450',33,'',30)");   // "GET /p", "HTTP"
        }
        FindingStore store = FindingStore.open(dir);
        Finding old = store.get(4);
        assertEquals(1, old.evidence().size());
        assertEquals("", old.evidence().get(0).label(), "a snapshot stored before roles existed has none");
        assertArrayEquals(wire("GET /p"), old.evidence().get(0).request());
        assertEquals(33, old.evidence().get(0).timingMillis());
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("PRAGMA user_version")) {
            assertEquals(FindingStore.SCHEMA_VERSION, rs.getInt(1));
        }

        // New snapshots keep their roles in the migrated file, next to the old one.
        Finding fresh = store.ingest(new Issue(Severity.MEDIUM, "Reflected parameter: q", "reflected", "t.example", "/r")
                .withEvidence(List.of(new Issue.Evidence("baseline", wire("GET /r"), null, 1),
                        new Issue.Evidence("mutation", wire("GET /r?q=m"), null, 2))), null).finding();
        assertTrue(fresh.evidence().get(0).id() > 9, "evidence ids keep counting after the stored ones");
        store.flush();
        FindingStore again = FindingStore.open(dir);
        assertEquals(List.of(""), roles(again.get(4)));
        assertEquals(List.of("baseline", "mutation"), roles(again.get(fresh.id())));
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db)) {
            FindingStore.migrate(c);   // migrating again is a no-op
        }
        assertEquals(2, FindingStore.open(dir).all().size());
    }

    @Test
    void savingOneFindingDoesNotReadTheRowsOfAllOthers() throws Exception {
        Path db = dir.resolve(FindingStore.DB_FILE);
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            FindingStore.migrate(c);
            for (String table : List.of("instances", "evidence", "notes", "attachments")) {
                try (ResultSet rs = s.executeQuery("EXPLAIN QUERY PLAN DELETE FROM " + table + " WHERE finding_id = 1")) {
                    assertTrue(rs.next());
                    assertTrue(rs.getString("detail").startsWith("SEARCH"), rs.getString("detail"));
                }
            }
        }
    }
}
