package com.harpoon.core;

/** Bir bulgunun önem derecesi. */
public enum Severity {
    HIGH,
    MEDIUM,
    LOW,
    INFO;

    /** Türkçe gösterim etiketi. */
    public String label() {
        return switch (this) {
            case HIGH -> "High";
            case MEDIUM -> "Medium";
            case LOW -> "Low";
            case INFO -> "Info";
        };
    }
}
