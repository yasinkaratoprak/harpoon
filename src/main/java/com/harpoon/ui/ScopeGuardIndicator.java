package com.harpoon.ui;

import com.harpoon.core.ScopeGuard;
import javafx.application.Platform;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Status bar label for the scope guard: the mode and this session's blocked / warned / overridden counts.
 * Decisions can come from any thread at proxy speed, so updates are coalesced into one FX pulse.
 */
final class ScopeGuardIndicator extends Label {

    private final ScopeGuard guard;
    private final AtomicBoolean pending = new AtomicBoolean();

    ScopeGuardIndicator(ScopeGuard guard) {
        this.guard = guard;
        setTooltip(new Tooltip("Central scope guard (Config → Scope guard). Counts are for this session."));
        guard.onChange(() -> {
            if (pending.compareAndSet(false, true)) {
                Platform.runLater(() -> {
                    pending.set(false);
                    refresh();
                });
            }
        });
        refresh();
    }

    String text() {
        String mode = switch (guard.mode()) {
            case OFF -> "off";
            case WARN -> "warn";
            case BLOCK -> guard.blockProxyTraffic() ? "block (proxy too)" : "block";
        };
        return "Scope guard: " + mode + " · " + guard.blockedCount() + " blocked · " + guard.warnedCount() + " warned"
                + (guard.overriddenCount() > 0 ? " · " + guard.overriddenCount() + " overridden" : "");
    }

    void refresh() {
        setText(text());
        getStyleClass().removeAll("status-ok", "status-warn");
        if (guard.blockedCount() > 0 || guard.warnedCount() > 0) {
            getStyleClass().add("status-warn");
        } else if (guard.mode() != ScopeGuard.Mode.OFF) {
            getStyleClass().add("status-ok");
        }
    }
}
