package com.harpoon.ui;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommandRegistryTest {

    private static List<String> ids(List<CommandRegistry.Command> commands) {
        return commands.stream().map(CommandRegistry.Command::id).toList();
    }

    private static CommandRegistry sample() {
        CommandRegistry r = new CommandRegistry();
        r.register("goto.requester", "Go to Requester", List.of("attack", "tab"), () -> { });
        r.register("goto.decoder", "Go to Decoder", List.of("analysis", "base64", "tab"), () -> { });
        r.register("requester.new", "New Requester request", List.of("blank"), () -> { });
        r.register("help.shortcuts", "Show keyboard shortcuts", List.of("hotkeys"), () -> { });
        return r;
    }

    @Test
    void emptyQueryListsEveryEnabledCommandInRegistrationOrder() {
        assertEquals(List.of("goto.requester", "goto.decoder", "requester.new", "help.shortcuts"),
                ids(sample().search("")));
        assertEquals(4, sample().search(null).size());
        assertEquals(4, sample().search("   ").size());
    }

    @Test
    void searchMatchesNamesAndKeywordsCaseInsensitively() {
        CommandRegistry r = sample();
        assertEquals(List.of("goto.decoder"), ids(r.search("BASE64")));
        assertEquals(List.of("help.shortcuts"), ids(r.search("hotkeys")));
        assertTrue(ids(r.search("requester")).containsAll(List.of("goto.requester", "requester.new")));
        assertFalse(ids(r.search("requester")).contains("goto.decoder"));
    }

    @Test
    void searchIsFuzzyAndEveryWordMustMatch() {
        CommandRegistry r = sample();
        assertEquals(List.of("help.shortcuts"), ids(r.search("kbs")));          // k-eyboard, s-hortcuts subsequence
        assertEquals(List.of("goto.decoder"), ids(r.search("go dec")));
        assertTrue(r.search("go zzz").isEmpty());
        assertTrue(r.search("qqq").isEmpty());
    }

    @Test
    void contiguousAndWordStartMatchesRankAboveScatteredOnes() {
        assertTrue(CommandRegistry.score("fuz", "go to fuzzer") > CommandRegistry.score("fuz", "find unused zones"));
        assertTrue(CommandRegistry.score("go", "go to requester") > CommandRegistry.score("go", "ask to go"));
        assertEquals(-1, CommandRegistry.score("xyz", "go to requester"));
        // a name match outranks a keyword-only match
        CommandRegistry r = new CommandRegistry();
        r.register("a", "Something else", List.of("decoder"), () -> { });
        r.register("b", "Decoder", List.of(), () -> { });
        assertEquals(List.of("b", "a"), ids(r.search("decoder")));
    }

    @Test
    void disabledCommandsAreNotListedAndAThrowingPredicateCountsAsDisabled() {
        CommandRegistry r = new CommandRegistry();
        AtomicInteger state = new AtomicInteger();
        r.register("needs.selection", "Needs selection", List.of(), null, () -> state.get() > 0, () -> { });
        r.register("broken", "Broken predicate", List.of(), null, () -> {
            throw new IllegalStateException("boom");
        }, () -> { });
        r.register("always", "Always", List.of(), () -> { });
        assertEquals(List.of("always"), ids(r.search("")));
        state.set(1);
        assertEquals(List.of("needs.selection", "always"), ids(r.search("")));
        assertFalse(r.get("broken").isEnabled());
        assertEquals(3, r.all().size());
    }

    @Test
    void duplicateIdsAndIncompleteCommandsAreRejected() {
        CommandRegistry r = sample();
        assertThrows(IllegalArgumentException.class, () -> r.register("goto.decoder", "Again", List.of(), () -> { }));
        assertThrows(IllegalArgumentException.class, () -> r.register("", "No id", List.of(), () -> { }));
        assertThrows(IllegalArgumentException.class, () -> r.register("x", " ", List.of(), () -> { }));
        assertThrows(IllegalArgumentException.class, () -> r.register("y", "No action", List.of(), null));
    }
}
