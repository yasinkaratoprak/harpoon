package com.harpoon.core.action;

/**
 * Who is asking for an action. The dispatcher keeps a separate {@link ActionPolicy} per actor, so a human clicking in
 * the UI, a local CLI run, an MCP tool and the AI assistant each get their own capabilities and caps — the AI being
 * the least trusted. This is the only place the caller's identity enters the system; it is never inferred from data.
 */
public enum Actor {
    UI,
    CLI,
    MCP,
    AI
}
