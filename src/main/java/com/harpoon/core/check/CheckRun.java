package com.harpoon.core.check;

import com.harpoon.core.Entry;
import com.harpoon.core.Issue;
import com.harpoon.core.RequestSender;
import com.harpoon.core.ScopeGuard;
import com.harpoon.core.scan.ScanControl;

import java.util.ArrayList;
import java.util.List;

/**
 * Runs a set of custom checks on one exchange as part of a scan job or a CLI step. Passive checks read the stored
 * response. Active checks run only when the caller allows traffic, and always with the default limits: marked
 * {@code safe}, GET/HEAD requests only. Their requests go through the caller's {@link ScanControl}, so the job's
 * rate, request budget, pause and cancel apply on top of each check's own limits.
 */
public final class CheckRun {

    /** The findings, and why a check did not run or stopped early (one line each). */
    public record Outcome(List<Issue> issues, List<String> notes) {
        public Outcome {
            issues = List.copyOf(issues);
            notes = List.copyOf(notes);
        }
    }

    private CheckRun() {
    }

    /**
     * @param sender where active checks send their requests, or null to run the passive checks only
     */
    public static Outcome run(List<HCheck> checks, CheckEngine engine, Entry entry, RequestSender sender,
                              ScanControl control) {
        List<Issue> issues = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        for (HCheck check : checks) {
            try {
                if (check.type() == HCheck.Type.PASSIVE) {
                    CheckEngine.runPassive(check, entry).ifPresent(issues::add);
                } else if (sender != null && !control.isCancelled()) {
                    CheckEngine.ActiveRun r = engine.run(check, entry, wire -> ScopeGuard.withEntry(entry.id(),
                            () -> sender.send(entry.host(), entry.port(), entry.tls(), wire)), false, control);
                    issues.addAll(r.issues());
                    if (r.skipped() != null) {
                        notes.add(check.id() + ": " + r.skipped());
                    }
                }
            } catch (RuntimeException | StackOverflowError e) {
                // One broken check costs its own result, never the scan.
                notes.add(check.id() + ": " + (e instanceof Matcher.MatchAbortedException ? e.getMessage() : "failed (" + e + ")"));
            }
        }
        return new Outcome(issues, notes);
    }
}
