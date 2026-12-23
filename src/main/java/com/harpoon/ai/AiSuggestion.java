package com.harpoon.ai;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A proposal read out of the assistant's reply: "add a note to entry N" or "open entry N in Requester". It is inert
 * data. Parsing never does anything; the panel shows each proposal as a button, and only the user's click turns it
 * into a request to the action dispatcher (policy, caps, approval dialog, audit) — the model's text never reaches a
 * handler on its own.
 *
 * <p>Only two fixed sentence forms are recognised, one per line, and only for entry ids that were part of the request
 * the user sent: a reply cannot point a proposal at an exchange the user did not select.
 *
 * @param kind    what is proposed
 * @param entryId the history entry it is about
 * @param text    the note text ({@link Kind#NOTE} only, otherwise empty)
 */
public record AiSuggestion(Kind kind, long entryId, String text) {

    public enum Kind { NOTE, REQUESTER }

    /** Most proposals taken from one reply; the rest are ignored. */
    public static final int MAX_SUGGESTIONS = 8;
    /** Longest note text a proposal may carry; longer text is cut. */
    public static final int MAX_NOTE_CHARS = 500;
    private static final int MAX_LINE_CHARS = 2000;

    private static final Pattern LIST_MARKER = Pattern.compile("^(?:[-*•>]+|\\d{1,2}[.)])\\s+");
    private static final Pattern NOTE = Pattern.compile(
            "(?i)^[*`]*add (?:a )?note to (?:entry|request) [*`]*#?(\\d{1,18})[*`]*\\s*[:\\-–—][*`]*\\s*(.+)$");
    private static final Pattern REQUESTER = Pattern.compile(
            "(?i)^open (?:entry|request) #?(\\d{1,18}) in (?:the )?requester\\.?$");

    public AiSuggestion {
        text = text == null ? "" : text;
    }

    /** The button text. */
    public String label() {
        return kind == Kind.NOTE ? "Add note to #" + entryId : "Open #" + entryId + " in Requester";
    }

    /**
     * Reads the proposals out of {@code reply}. Lines that are not exactly one of the two forms, proposals about an
     * entry id outside {@code allowedEntryIds} and duplicates are skipped.
     */
    public static List<AiSuggestion> parse(String reply, Collection<Long> allowedEntryIds) {
        List<AiSuggestion> out = new ArrayList<>();
        if (reply == null || allowedEntryIds == null || allowedEntryIds.isEmpty()) {
            return out;
        }
        Set<Long> allowed = Set.copyOf(allowedEntryIds);
        Set<AiSuggestion> seen = new LinkedHashSet<>();
        for (String raw : reply.split("\\R")) {
            if (seen.size() >= MAX_SUGGESTIONS) {
                break;
            }
            if (raw.length() > MAX_LINE_CHARS) {
                continue;
            }
            // Markdown around the form is dropped; the note itself keeps its asterisks and backticks ("Allow-Origin: *").
            String line = unwrap(LIST_MARKER.matcher(raw.strip()).replaceFirst("").strip());
            AiSuggestion s = null;
            Matcher note = NOTE.matcher(line);
            Matcher requester = REQUESTER.matcher(line.replace("*", "").replace("`", ""));
            if (note.matches()) {
                String text = clean(note.group(2));
                if (!text.isEmpty()) {
                    s = new AiSuggestion(Kind.NOTE, Long.parseLong(note.group(1)), text);
                }
            } else if (requester.matches()) {
                s = new AiSuggestion(Kind.REQUESTER, Long.parseLong(requester.group(1)), "");
            }
            if (s != null && allowed.contains(s.entryId())) {
                seen.add(s);
            }
        }
        out.addAll(seen);
        return out;
    }

    private static String unwrap(String line) {
        for (String mark : List.of("**", "*", "`")) {
            if (line.length() > 2 * mark.length() && line.startsWith(mark) && line.endsWith(mark)) {
                return line.substring(mark.length(), line.length() - mark.length()).strip();
            }
        }
        return line;
    }

    /** One line of plain text: control characters removed, surrounding quotes dropped, length bounded. */
    private static String clean(String text) {
        StringBuilder sb = new StringBuilder();
        text.codePoints().filter(c -> !Character.isISOControl(c)).forEach(sb::appendCodePoint);
        String t = sb.toString().strip();
        if (t.length() >= 2 && (t.charAt(0) == '"' || t.charAt(0) == '\'') && t.charAt(t.length() - 1) == t.charAt(0)) {
            t = t.substring(1, t.length() - 1).strip();
        }
        return t.length() <= MAX_NOTE_CHARS ? t : t.substring(0, MAX_NOTE_CHARS) + "…";
    }
}
