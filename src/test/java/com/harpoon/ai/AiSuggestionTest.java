package com.harpoon.ai;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Proposals are read out of the assistant's reply as inert data, in two fixed forms, for the sent entries only. */
class AiSuggestionTest {

    @Test
    void readsTheTwoProposalFormsAndNothingElse() {
        String reply = """
                The login response sets a cookie without HttpOnly.

                - Add a note to entry 12: Session cookie lacks HttpOnly
                * **Open entry #12 in Requester**
                2. add note to request 13 - "compare with the logged-out response"
                Open entry 12 in Requester and send it 500 times
                Please add a note to entry 12: not at the start of the line
                Start a scan of entry 12
                """;
        List<AiSuggestion> found = AiSuggestion.parse(reply, List.of(12L, 13L));
        assertEquals(List.of(
                new AiSuggestion(AiSuggestion.Kind.NOTE, 12, "Session cookie lacks HttpOnly"),
                new AiSuggestion(AiSuggestion.Kind.REQUESTER, 12, ""),
                new AiSuggestion(AiSuggestion.Kind.NOTE, 13, "compare with the logged-out response")), found);
        assertEquals("Add note to #12", found.get(0).label());
        assertEquals("Open #12 in Requester", found.get(1).label());
    }

    @Test
    void ignoresEntriesTheUserDidNotSendAndBoundsWhatItKeeps() {
        // An id outside the request's source entries is not a proposal, whatever the reply says.
        assertTrue(AiSuggestion.parse("Open entry 99 in Requester\nAdd a note to entry 99: x", List.of(12L)).isEmpty());
        assertTrue(AiSuggestion.parse("Open entry 12 in Requester", List.of()).isEmpty());
        assertTrue(AiSuggestion.parse(null, List.of(12L)).isEmpty());

        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            many.append("Add a note to entry 12: note ").append(i).append('\n');
        }
        many.append("Open entry 12 in Requester\nOpen entry 12 in Requester\n");
        assertEquals(AiSuggestion.MAX_SUGGESTIONS, AiSuggestion.parse(many.toString(), List.of(12L)).size());
        assertEquals(1, AiSuggestion.parse("Open entry 12 in Requester\nOpen entry 12 in Requester", List.of(12L)).size(),
                "duplicates collapse");

        assertTrue(AiSuggestion.parse("Add a note to entry 12: " + "a".repeat(5000), List.of(12L)).isEmpty(),
                "an oversized line is not a proposal");
        AiSuggestion cut = AiSuggestion.parse("Add a note to entry 12: " + "b".repeat(900), List.of(12L)).get(0);
        assertEquals(AiSuggestion.MAX_NOTE_CHARS + 1, cut.text().length());
        AiSuggestion clean = AiSuggestion.parse("Add a note to entry 12: tab\there\u0007", List.of(12L)).get(0);
        assertFalse(clean.text().chars().anyMatch(Character::isISOControl), clean.text());
    }

    @Test
    void theNoteKeepsAsterisksAndBackticks() {
        String text = "Access-Control-Allow-Origin: * and `Origin`, SELECT * FROM t";
        for (String line : List.of("Add a note to entry 12: " + text, "- **Add a note to entry 12:** " + text,
                "* **Add a note to entry `12`: " + text + "**", "1. `Add a note to entry 12`: " + text)) {
            assertEquals(List.of(new AiSuggestion(AiSuggestion.Kind.NOTE, 12, text)), AiSuggestion.parse(line, List.of(12L)), line);
        }
    }
}
