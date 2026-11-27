package com.harpoon;

import com.harpoon.cli.Cli;
import com.harpoon.core.Annotations;
import com.harpoon.core.Entry;
import com.harpoon.core.HistoryStore;
import com.harpoon.core.RequesterCollections;
import com.harpoon.core.action.ActionLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The CLI as a caller of the action dispatcher: an "action" plan step runs only when its type is in
 * {@code --auto-approve}, and every attempt — run or refused — is in actions.db.
 */
class CliActionTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) {
        return Cli.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String stdout() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private String stderr() {
        return err.toString(StandardCharsets.UTF_8);
    }

    @Test
    void anActionStepWithoutAutoApproveIsDeniedAndWritesNothing(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"ADD_NOTE", "target": { "id": %d },
                               "params": { "text": "check this" } } ] }
                """.formatted(id));

        assertEquals(3, run("run", "--plan", plan.toString(), "--project", project.toString()),
                "a denied action is a failed step: " + stdout());
        assertTrue(stdout().contains("\"status\":\"denied\""), stdout());
        assertTrue(stdout().contains("\"status\":\"DENIED_APPROVAL\""), stdout());
        assertTrue(stderr().contains("--auto-approve ADD_NOTE"), "the message says how to allow it: " + stderr());

        assertFalse(Files.exists(project.resolve("annotations.txt")), "nothing may be written");
        assertEquals("", Annotations.loadOrCreate(project.resolve("annotations.txt")).get(id).text());
        // ...but the refusal itself is on the record.
        List<ActionLog.Row> rows = actionRows(project);
        assertEquals(List.of("REQUEST:SUBMITTED", "DECISION:DENY", "OUTCOME:DENIED_APPROVAL"), phases(rows));
        assertTrue(rows.stream().allMatch(r -> r.actor().equals("CLI") && r.type().equals("ADD_NOTE")),
                rows.toString());
    }

    @Test
    void autoApprovedAddNoteLandsAndIsAudited(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"add_note", "target": { "host": "example.test", "path": "/page" },
                               "params": { "text": "check this", "color": "red" } } ] }
                """);

        assertEquals(0, run("run", "--plan", plan.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE"), stdout() + stderr());
        assertTrue(stdout().contains("\"status\":\"EXECUTED\""), stdout());

        Annotations.Note note = Annotations.loadOrCreate(project.resolve("annotations.txt")).get(id);
        assertEquals("check this", note.text());
        assertEquals("red", note.color());

        List<ActionLog.Row> rows = actionRows(project);
        assertEquals(List.of("REQUEST:SUBMITTED", "DECISION:APPROVE", "OUTCOME:EXECUTED"), phases(rows));
        assertTrue(rows.stream().allMatch(r -> r.actor().equals("CLI") && r.type().equals("ADD_NOTE")),
                rows.toString());
        assertFalse(rows.toString().contains("check this"), "the note text itself stays out of the audit trail");
    }

    @Test
    void anUnknownTypeInTheAutoApproveListFailsTheRun(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"ADD_NOTE", "target": { "id": %d },
                               "params": { "text": "check this" } } ] }
                """.formatted(id));

        assertEquals(2, run("run", "--plan", plan.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE,ADD_NOTES"), "a typo must not be ignored");
        assertTrue(stderr().contains("unknown action type \"ADD_NOTES\""), stderr());
        assertEquals("", stdout(), "nothing ran");
        assertFalse(Files.exists(project.resolve("annotations.txt")));
        assertFalse(Files.exists(project.resolve(ActionLog.FILE_NAME)));

        assertEquals(2, run("run", "--plan", plan.toString(), "--project", project.toString(), "--auto-approve"),
                "the option needs a value");
        assertEquals(2, run("run", "--plan", plan.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE,"), "an empty name is not a type");
    }

    @Test
    void approvalIsPerTypeAndConsecutiveActionsAreNotRateDenied(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        Path plan = writePlan(dir, """
                { "steps": [
                    { "type":"action", "action":"ADD_NOTE", "target": { "id": %d }, "params": { "text": "first" } },
                    { "type":"action", "action":"ADD_NOTE", "target": { "id": %d },
                      "params": { "text": "second", "mode": "append" } },
                    { "type":"action", "action":"CREATE_REQUESTER_TAB", "target": { "id": %d } } ] }
                """.formatted(id, id, id));

        // Only ADD_NOTE is approved: both notes land, the Requester tab is refused and the run reports it.
        assertEquals(3, run("run", "--plan", plan.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE"), stdout() + stderr());
        assertEquals("first\nsecond", Annotations.loadOrCreate(project.resolve("annotations.txt")).get(id).text());
        assertEquals(0, RequesterCollections.open(project.resolve("requester.db")).size(), "no tab was created");
        assertEquals(List.of("REQUEST:SUBMITTED", "DECISION:APPROVE", "OUTCOME:EXECUTED",
                        "REQUEST:SUBMITTED", "DECISION:APPROVE", "OUTCOME:EXECUTED",
                        "REQUEST:SUBMITTED", "DECISION:DENY", "OUTCOME:DENIED_APPROVAL"),
                phases(actionRows(project)));
    }

    @Test
    void autoApprovedRequesterTabIsSavedInTheCollectionsStore(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"CREATE_REQUESTER_TAB", "target": { "id": %d } } ] }
                """.formatted(id));

        assertEquals(0, run("run", "--plan", plan.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE,CREATE_REQUESTER_TAB"), stdout() + stderr());

        List<RequesterCollections.Collection> saved = RequesterCollections.open(project.resolve("requester.db"))
                .collections();
        assertEquals(1, saved.size());
        assertEquals("CLI", saved.get(0).name());
        RequesterCollections.Tab tab = saved.get(0).tabs().get(0);
        assertEquals("example.test", tab.host());
        assertArrayEquals(REQUEST, tab.request(), "the saved request is byte-identical");
    }

    @Test
    void trafficAndUnknownActionsNeverRun(@TempDir Path dir) throws Exception {
        Path project = dir.resolve("project");
        long id = seedHistory(project);
        // Auto-approving a traffic action does not grant traffic:execute: policy still refuses it.
        Path scan = writePlan(dir, """
                { "steps": [ { "type":"scope", "rules":["example.test"] },
                             { "type":"action", "action":"START_SCAN", "target": { "id": %d } } ] }
                """.formatted(id));
        assertEquals(3, run("run", "--plan", scan.toString(), "--project", project.toString(),
                "--auto-approve", "START_SCAN"));
        assertTrue(stdout().contains("\"status\":\"DENIED_POLICY\""), stdout());

        Path unknown = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"CHANGE_SCOPE", "target": { "id": %d } } ] }
                """.formatted(id));
        assertEquals(2, run("run", "--plan", unknown.toString(), "--project", project.toString()));
        Path noTarget = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"ADD_NOTE", "params": { "text": "x" } } ] }
                """);
        assertEquals(2, run("run", "--plan", noTarget.toString(), "--project", project.toString()));

        // A selector that matches nothing fails the step before anything is submitted.
        out.reset();
        Path missing = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"ADD_NOTE", "target": { "id": 99999 },
                               "params": { "text": "x" } } ] }
                """);
        assertEquals(3, run("run", "--plan", missing.toString(), "--project", project.toString(),
                "--auto-approve", "ADD_NOTE"));
        assertTrue(stdout().contains("no history entry #99999"), stdout());
    }

    @Test
    void dryRunShowsWhatWouldBeApproved(@TempDir Path dir) throws Exception {
        Path plan = writePlan(dir, """
                { "steps": [ { "type":"action", "action":"ADD_NOTE", "target": { "id": 1 }, "params": { "text": "x" } } ] }
                """);
        assertEquals(0, run("run", "--plan", plan.toString(), "--dry-run", "--auto-approve", "add_note"));
        assertTrue(stdout().contains("\"autoApprove\":[\"ADD_NOTE\"]"), stdout());
        assertTrue(stdout().contains("\"autoApproved\":true"), stdout());
    }

    // ---- helpers ----

    private static final byte[] REQUEST = "GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n"
            .getBytes(StandardCharsets.ISO_8859_1);

    /** Puts one exchange in the project's history.db and returns its id. */
    private static long seedHistory(Path project) throws Exception {
        Files.createDirectories(project);
        AtomicLong id = new AtomicLong();
        CountDownLatch stored = new CountDownLatch(1);
        try (HistoryStore history = new HistoryStore(project.resolve("history.db"))) {
            history.add(new Entry(0, System.currentTimeMillis(), false, "example.test", 80, "GET", "/page", 200,
                    REQUEST, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1),
                    3), e -> {
                id.set(e.id());
                stored.countDown();
            });
            assertTrue(stored.await(10, TimeUnit.SECONDS), "history entry was not stored");
        }
        assertTrue(id.get() > 0);
        return id.get();
    }

    /** actions.db, oldest row first. */
    private static List<ActionLog.Row> actionRows(Path project) throws Exception {
        ActionLog log = ActionLog.open(project.resolve(ActionLog.FILE_NAME));
        try {
            return log.query(100).get(10, TimeUnit.SECONDS).reversed();
        } finally {
            log.close();
        }
    }

    private static List<String> phases(List<ActionLog.Row> rows) {
        return rows.stream().map(r -> r.phase() + ":" + r.verdict()).toList();
    }

    private static Path writePlan(Path dir, String json) throws IOException {
        Path plan = dir.resolve("plan-" + Math.abs(json.hashCode()) + ".json");
        Files.writeString(plan, json);
        return plan;
    }
}
