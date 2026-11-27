package com.harpoon.core;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * OWASP WSTG v4.2 kontrol listesi modeli ve kalıcılık yöneticisi.
 * Proje klasöründeki checklist.json dosyasından yükler ve birleştirilmiş (debounced)
 * otomatik kayıt desteği sunar.
 */
public final class WstgChecklist {

    public record Progress(int total, int applicable, int done, int inProgress, int notStarted, int na) {
        public double ratio() {
            return applicable == 0 ? 0.0 : (double) done / applicable;
        }

        public double percentage() {
            return ratio() * 100.0;
        }

        public String display() {
            return String.format("%d / %d (%.1f%%)", done, applicable, percentage());
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record ResourceDoc(String version, String retrievalDate, List<ResourceItem> testCases) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record ResourceItem(String id, String title, String category) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static final class SavedDoc {
        public String version;
        public long updatedAt;
        public List<ChecklistItem> items;

        @JsonCreator
        public SavedDoc(
                @JsonProperty("version") String version,
                @JsonProperty("updatedAt") long updatedAt,
                @JsonProperty("items") List<ChecklistItem> items) {
            this.version = version == null ? "4.2" : version;
            this.updatedAt = updatedAt;
            this.items = items == null ? List.of() : items;
        }
    }

    private static final long AUTO_SAVE_DEBOUNCE_MS = 150;
    private static final ScheduledExecutorService AUTO_SAVE_EXECUTOR =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "harpoon-wstg-autosave");
                t.setDaemon(true);
                return t;
            });

    private final List<ChecklistItem> items = new CopyOnWriteArrayList<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Object autoSaveLock = new Object();
    private volatile Path autoSaveFile;
    private ScheduledFuture<?> pendingSave;

    public WstgChecklist(List<ChecklistItem> initialItems) {
        if (initialItems != null) {
            this.items.addAll(initialItems);
        }
    }

    /** Değişiklik kancası ekler (UI güncellemesi veya autosave için). */
    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    /** Durum veya not değiştiğinde kancaları çalıştırır. */
    public void notifyChanged() {
        for (Runnable hook : hooks) {
            try {
                hook.run();
            } catch (Exception ex) {
                ex.printStackTrace();
            }
        }
    }

    public void bindAutoSave(Path file) {
        if (file == null) {
            return;
        }
        this.autoSaveFile = file;
        onChange(this::scheduleAutoSave);
    }

    private void scheduleAutoSave() {
        Path target = this.autoSaveFile;
        if (target == null) {
            return;
        }
        synchronized (autoSaveLock) {
            if (pendingSave != null) {
                pendingSave.cancel(false);
            }
            pendingSave = AUTO_SAVE_EXECUTOR.schedule(() -> save(target),
                    AUTO_SAVE_DEBOUNCE_MS, TimeUnit.MILLISECONDS);
        }
    }

    public void flushAutoSave() {
        Path target;
        boolean shouldSave = false;
        synchronized (autoSaveLock) {
            target = this.autoSaveFile;
            if (pendingSave != null && !pendingSave.isDone()) {
                pendingSave.cancel(false);
                pendingSave = null;
                shouldSave = true;
            }
        }
        if (shouldSave && target != null) {
            save(target);
        }
    }

    public List<ChecklistItem> items() {
        return List.copyOf(items);
    }

    public Optional<ChecklistItem> findById(String id) {
        if (id == null) {
            return Optional.empty();
        }
        for (ChecklistItem item : items) {
            if (item.getId().equalsIgnoreCase(id)) {
                return Optional.of(item);
            }
        }
        return Optional.empty();
    }

    public List<String> categories() {
        Set<String> cats = new LinkedHashSet<>();
        for (ChecklistItem item : items) {
            if (item.getCategory() != null && !item.getCategory().isBlank()) {
                cats.add(item.getCategory());
            }
        }
        return List.copyOf(cats);
    }

    public Progress progress() {
        int total = items.size();
        int done = 0;
        int inProgress = 0;
        int notStarted = 0;
        int na = 0;
        for (ChecklistItem item : items) {
            switch (item.getStatus()) {
                case DONE -> done++;
                case IN_PROGRESS -> inProgress++;
                case NOT_STARTED -> notStarted++;
                case NA -> na++;
            }
        }
        int applicable = total - na;
        return new Progress(total, applicable, done, inProgress, notStarted, na);
    }

    public Progress progressForCategory(String category) {
        int total = 0;
        int done = 0;
        int inProgress = 0;
        int notStarted = 0;
        int na = 0;
        for (ChecklistItem item : items) {
            if (Objects.equals(item.getCategory(), category)) {
                total++;
                switch (item.getStatus()) {
                    case DONE -> done++;
                    case IN_PROGRESS -> inProgress++;
                    case NOT_STARTED -> notStarted++;
                    case NA -> na++;
                }
            }
        }
        int applicable = total - na;
        return new Progress(total, applicable, done, inProgress, notStarted, na);
    }

    public synchronized void save(Path file) {
        if (file == null) {
            return;
        }
        try {
            SavedDoc doc = new SavedDoc("4.2", System.currentTimeMillis(), List.copyOf(items));
            Json.writePretty(file, doc);
        } catch (IOException e) {
            System.err.println("Failed to save WSTG checklist to " + file + ": " + e.getMessage());
        }
    }

    public String toMarkdown() {
        Progress p = progress();
        StringBuilder sb = new StringBuilder();
        sb.append("# OWASP WSTG v4.2 Assessment Checklist\n\n");
        sb.append("**Overall Progress:** ").append(p.display())
                .append(" | Done: ").append(p.done())
                .append(" | In Progress: ").append(p.inProgress())
                .append(" | Not Started: ").append(p.notStarted())
                .append(" | N/A: ").append(p.na())
                .append(" | Total: ").append(p.total()).append("\n\n");

        sb.append("## Category Summary\n\n");
        sb.append("| Category | Total | Done | In Progress | Not Started | N/A | Progress |\n");
        sb.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n");
        for (String cat : categories()) {
            Progress cp = progressForCategory(cat);
            sb.append(String.format("| %s | %d | %d | %d | %d | %d | %.1f%% |\n",
                    cat, cp.total(), cp.done(), cp.inProgress(), cp.notStarted(), cp.na(), cp.percentage()));
        }
        sb.append("\n## Detailed Test Cases\n\n");
        for (String cat : categories()) {
            sb.append("### ").append(cat).append("\n\n");
            for (ChecklistItem item : items) {
                if (!Objects.equals(item.getCategory(), cat)) {
                    continue;
                }
                String mark = switch (item.getStatus()) {
                    case DONE -> "[x]";
                    case IN_PROGRESS -> "[/]";
                    case NA -> "[-]";
                    case NOT_STARTED -> "[ ]";
                };
                sb.append("- ").append(mark).append(" **").append(item.getId()).append("**: ").append(item.getTitle()).append("\n");
                sb.append("  - **Status:** ").append(item.getStatus().label()).append("\n");
                if (!item.getNote().isBlank()) {
                    sb.append("  - **Notes:** ").append(item.getNote().replace("\n", "\n    ")).append("\n");
                }
                if (!item.getLinkedHistoryIds().isEmpty()) {
                    sb.append("  - **Linked History:** ").append(item.linkedHistoryIdsDisplay()).append("\n");
                }
                sb.append("\n");
            }
        }
        return sb.toString();
    }

    public void exportMarkdown(Path file) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        Files.writeString(file, toMarkdown(), StandardCharsets.UTF_8);
    }

    /**
     * WSTG şablonunu ve varsa proje dosyasındaki durumu yükler.
     */
    public static WstgChecklist loadOrCreate(Path projectFile) {
        List<ChecklistItem> template = loadTemplate();
        if (projectFile == null || !Files.isReadable(projectFile)) {
            return new WstgChecklist(template);
        }
        try {
            SavedDoc saved = Json.parse(Files.readAllBytes(projectFile), SavedDoc.class);
            if (saved != null && saved.items != null && !saved.items.isEmpty()) {
                Map<String, ChecklistItem> savedMap = new LinkedHashMap<>();
                for (ChecklistItem it : saved.items) {
                    if (it != null && it.getId() != null) {
                        savedMap.put(it.getId().toUpperCase(), it);
                    }
                }
                List<ChecklistItem> merged = new ArrayList<>();
                for (ChecklistItem base : template) {
                    ChecklistItem s = savedMap.remove(base.getId().toUpperCase());
                    if (s != null) {
                        base.setStatus(s.getStatus());
                        base.setNote(s.getNote());
                        base.setLinkedHistoryIds(s.getLinkedHistoryIds());
                    }
                    merged.add(base);
                }
                // Ekstra maddeler (kullanıcı eklemişse)
                merged.addAll(savedMap.values());
                return new WstgChecklist(merged);
            }
        } catch (Exception e) {
            System.err.println("Warning: could not parse " + projectFile + ": " + e.getMessage() + "; using default template.");
        }
        return new WstgChecklist(template);
    }

    public static List<ChecklistItem> loadTemplate() {
        List<ChecklistItem> list = new ArrayList<>();
        try (InputStream is = WstgChecklist.class.getResourceAsStream("/wstg-4.2.json")) {
            if (is == null) {
                System.err.println("wstg-4.2.json not found on classpath!");
                return list;
            }
            ResourceDoc doc = Json.parse(is, ResourceDoc.class);
            if (doc != null && doc.testCases != null) {
                for (ResourceItem it : doc.testCases) {
                    list.add(new ChecklistItem(it.id(), it.title(), it.category()));
                }
            }
        } catch (Exception e) {
            System.err.println("Failed to load wstg-4.2.json: " + e.getMessage());
        }
        return list;
    }
}
