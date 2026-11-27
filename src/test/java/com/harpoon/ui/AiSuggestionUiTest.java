package com.harpoon.ui;

import com.harpoon.ai.AiSuggestion;
import com.harpoon.core.Annotations;
import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.action.ActionDispatcher;
import com.harpoon.core.action.ActionLog;
import com.harpoon.core.action.ActionType;
import com.harpoon.core.action.ApprovalGate;
import com.harpoon.core.action.NoteAction;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The assistant's proposals in the real panel (headless JavaFX): a proposal is only a button, the click goes through
 * the dispatcher as the AI actor, the Settings checkbox is what lets it reach the approval gate, and the outcome is
 * shown next to the proposal and recorded.
 */
@Tag("ui")
class AiSuggestionUiTest {

    @TempDir
    static Path tmp;
    private static Engine engine;
    private static long entryId;

    @BeforeAll
    static void start() throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        try {
            Platform.startup(up::countDown);
        } catch (IllegalStateException alreadyStarted) {
            up.countDown();
        }
        assertTrue(up.await(30, TimeUnit.SECONDS), "JavaFX toolkit did not start");
        Platform.setImplicitExit(false);
        engine = new Engine(tmp.resolve("global"), tmp.resolve("project"), e -> { });
        AtomicLong id = new AtomicLong();
        CountDownLatch stored = new CountDownLatch(1);
        engine.history.add(new Entry(0, System.currentTimeMillis(), false, "example.test", 80, "GET", "/page", 200,
                "GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1),
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1), 3), e -> {
            id.set(e.id());
            stored.countDown();
        });
        assertTrue(stored.await(10, TimeUnit.SECONDS), "history entry was not stored");
        entryId = id.get();
    }

    @AfterAll
    static void stop() throws Exception {
        engine.close();
    }

    @Test
    void aProposalDoesNothingUntilClickedAndNeedsTheSettingAndTheApproval() throws Exception {
        Annotations annotations = Annotations.loadOrCreate(tmp.resolve("notes-1.txt"));
        annotations.set(entryId, "red", "my own note");
        List<String> asked = new CopyOnWriteArrayList<>();
        AtomicReference<ApprovalGate.Outcome> answer = new AtomicReference<>(ApprovalGate.Outcome.DENY);
        ActionLog log = ActionLog.inMemory();
        ActionDispatcher dispatcher = ActionDispatcher.withDefaultPolicies(request -> {
            asked.add(request.actor() + " " + request.type() + " " + request.param("text"));
            return answer.get();
        }, log, engine.scope, engine.scopeGuard);
        dispatcher.register(ActionType.ADD_NOTE, r -> NoteAction.apply(annotations, r));
        List<Long> opened = new CopyOnWriteArrayList<>();
        dispatcher.register(ActionType.CREATE_REQUESTER_TAB, r -> {
            opened.add(r.target().id());
            return "opened in Requester";
        });

        AiAssistantTab tab = fx(() -> {
            AiAssistantTab t = new AiAssistantTab(engine, List::of, dispatcher);
            // What the panel does with a reply: parse it, show buttons. Nothing is submitted by this.
            t.showSuggestions(AiSuggestion.parse("Add a note to entry " + entryId + ": cookie lacks HttpOnly\n"
                    + "Open entry " + entryId + " in Requester\nOpen entry 424242 in Requester", List.of(entryId)));
            return t;
        });
        Button addNote = button(tab, "Add note to #" + entryId);
        Button openRequester = button(tab, "Open #" + entryId + " in Requester");
        assertEquals(2, fx(() -> buttons(tab).stream().filter(b -> b.getText().contains("#")).count()),
                "an entry the user did not send gets no button");
        assertTrue(log.query(10).get(5, TimeUnit.SECONDS).isEmpty(), "showing a proposal submits nothing");
        assertEquals("Not submitted.", resultOf(addNote));

        // 1. Setting off (the default): the click is denied by policy and the user is never asked.
        click(addNote);
        String denied = awaitResult(addNote, "Denied by policy");
        assertTrue(denied.contains(AiAssistantTab.ALLOW_SETTING), denied);
        assertTrue(asked.isEmpty(), "a policy denial never raises the approval dialog");
        assertEquals("my own note", annotations.get(entryId).text());
        assertFalse(fx(addNote::isDisabled), "a refused proposal can be tried again");

        // 2. Setting on, user declines: nothing is executed.
        dispatcher.allowAiSuggestions(true);
        Thread.sleep(600);   // the AI actor's default rate cap is 2/s
        click(addNote);
        awaitResult(addNote, "Denied: you declined");
        assertEquals(List.of("AI ADD_NOTE cookie lacks HttpOnly"), asked);
        assertEquals("my own note", annotations.get(entryId).text(), "a denial at the gate executes nothing");

        // 3. Setting on, user approves: the note is appended to the user's own, and the button stays used.
        answer.set(ApprovalGate.Outcome.APPROVE);
        Thread.sleep(600);
        click(addNote);
        String done = awaitResult(addNote, "Executed");
        assertTrue(done.contains("actions.db request"), done);
        assertEquals("my own note\ncookie lacks HttpOnly", annotations.get(entryId).text());
        assertEquals("red", annotations.get(entryId).color());
        assertTrue(fx(addNote::isDisabled), "an executed proposal cannot be repeated by a second click");

        Thread.sleep(600);
        click(openRequester);
        awaitResult(openRequester, "Executed");
        assertEquals(List.of(entryId), opened);

        // Every attempt is in the audit trail as the AI actor.
        List<String> outcomes = log.query(100).get(5, TimeUnit.SECONDS).reversed().stream()
                .filter(r -> r.phase() == ActionLog.Phase.OUTCOME).map(r -> r.actor() + ":" + r.verdict()).toList();
        assertEquals(List.of("AI:DENIED_POLICY", "AI:DENIED_APPROVAL", "AI:EXECUTED", "AI:EXECUTED"), outcomes);
        dispatcher.close();
    }

    @Test
    void theSettingIsOffByDefaultAndIsWhatGrantsTheAiActor() throws Exception {
        ActionDispatcher dispatcher = ActionDispatcher.withDefaultPolicies(null, null, engine.scope, engine.scopeGuard);
        SettingsTab settings = fx(() -> new SettingsTab(engine, 8080, Theme.DARK, tmp, t -> { }, () -> { },
                dispatcher));
        CheckBox allow = fx(() -> descendants(settings.getContent()).stream()
                .filter(n -> n instanceof CheckBox c && AiAssistantTab.ALLOW_SETTING.equals(c.getText()))
                .map(n -> (CheckBox) n).findFirst().orElseThrow(() -> new AssertionError("no opt-in checkbox")));
        assertFalse(fx(allow::isSelected), "off by default");
        assertFalse(dispatcher.aiSuggestionsAllowed());

        fx(() -> {
            allow.setSelected(true);
            return null;
        });
        assertTrue(dispatcher.aiSuggestionsAllowed());
        assertTrue(dispatcher.policyFor(com.harpoon.core.action.Actor.AI)
                .grants(com.harpoon.core.action.ActionScope.NOTES_WRITE));
        assertTrue(dispatcher.policyFor(com.harpoon.core.action.Actor.AI)
                .grants(com.harpoon.core.action.ActionScope.REQUESTER_WRITE));
        assertFalse(dispatcher.policyFor(com.harpoon.core.action.Actor.AI)
                .grants(com.harpoon.core.action.ActionScope.TRAFFIC_EXECUTE), "never traffic:execute");

        fx(() -> {
            allow.setSelected(false);
            return null;
        });
        assertFalse(dispatcher.aiSuggestionsAllowed());
        // Session-only: a new session (a new dispatcher and a new Settings tab) starts with it off again.
        ActionDispatcher next = ActionDispatcher.withDefaultPolicies(null, null, engine.scope, engine.scopeGuard);
        assertFalse(next.aiSuggestionsAllowed());
        settings.shutdown();
        dispatcher.close();
        next.close();
    }

    // ---- helpers ----

    private static void click(Button button) throws Exception {
        fx(() -> {
            button.fire();
            return null;
        });
    }

    /** The result label of a proposal row (the last label next to its button). */
    private static String resultOf(Button button) throws Exception {
        return fx(() -> {
            List<Node> row = button.getParent().getChildrenUnmodifiable();
            return ((Label) row.get(row.size() - 1)).getText();
        });
    }

    private static String awaitResult(Button button, String prefix) throws Exception {
        long deadline = System.currentTimeMillis() + 15_000;
        String text = "";
        while (System.currentTimeMillis() < deadline) {
            text = resultOf(button);
            if (text.startsWith(prefix)) {
                return text;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("expected a result starting with \"" + prefix + "\" but the row says: " + text);
    }

    private static Button button(AiAssistantTab tab, String text) throws Exception {
        return fx(() -> buttons(tab).stream().filter(b -> text.equals(b.getText())).findFirst()
                .orElseThrow(() -> new AssertionError("no button: " + text)));
    }

    private static List<Button> buttons(AiAssistantTab tab) {
        return descendants(tab.getContent()).stream().filter(n -> n instanceof Button).map(n -> (Button) n).toList();
    }

    private static List<Node> descendants(Node root) {
        List<Node> out = new ArrayList<>();
        out.add(root);
        if (root instanceof ScrollPane scroll && scroll.getContent() != null) {
            out.addAll(descendants(scroll.getContent()));
        } else if (root instanceof Parent parent) {
            for (Node child : parent.getChildrenUnmodifiable()) {
                out.addAll(descendants(child));
            }
        }
        return out;
    }

    private static <T> T fx(Callable<T> task) throws Exception {
        FutureTask<T> f = new FutureTask<>(task);
        if (Platform.isFxApplicationThread()) {
            f.run();
        } else {
            Platform.runLater(f);
        }
        return f.get(30, TimeUnit.SECONDS);
    }
}
