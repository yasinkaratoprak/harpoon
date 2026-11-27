package com.harpoon.core;

/**
 * WSTG kontrol listesi öğesi için durum değerleri.
 */
public enum ChecklistStatus {
    NOT_STARTED("Not started"),
    IN_PROGRESS("In progress"),
    DONE("Done"),
    NA("N/A");

    private final String label;

    ChecklistStatus(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    public boolean isDone() {
        return this == DONE;
    }

    public boolean isApplicable() {
        return this != NA;
    }

    public static ChecklistStatus fromLabel(String text) {
        if (text == null) {
            return NOT_STARTED;
        }
        String trimmed = text.trim();
        for (ChecklistStatus s : values()) {
            if (s.label.equalsIgnoreCase(trimmed) || s.name().equalsIgnoreCase(trimmed)) {
                return s;
            }
        }
        return NOT_STARTED;
    }

    @Override
    public String toString() {
        return label;
    }
}
