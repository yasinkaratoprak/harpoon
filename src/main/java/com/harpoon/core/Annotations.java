package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.LoggerFactory;

/**
 * Entry id'sine bağlı kalıcı not ve vurgu rengi. Entry kaydına dokunmaz, ayrı bir yan tabloda tutar.
 * Thread-safe'tir; her değişiklikten sonra eklenmiş kancalar çalışır.
 */
public final class Annotations {

    public record Note(long entryId, String color, String text) {
    }

    private static final long AUTO_SAVE_DEBOUNCE_MS = 150;
    private static final ScheduledExecutorService AUTO_SAVE_EXECUTOR =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "harpoon-annotations-autosave");
                t.setDaemon(true);
                return t;
            });

    private final Map<Long, Note> notes = new ConcurrentHashMap<>();
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Object autoSaveLock = new Object();
    private volatile Path autoSaveFile;
    private ScheduledFuture<?> pendingSave;

    /** Değişiklik (set/remove) sonrası çağrılacak kancayı ekler (ör. otomatik kaydetmek için). */
    public void onChange(Runnable hook) {
        if (hook != null) {
            hooks.add(hook);
        }
    }

    /**
     * Değişiklikleri çağıran iş parçacığını (ör. JavaFX UI thread) bloklamadan, kısa bir birleştirme
     * (debounce) penceresiyle arka planda {@code file}'a yazar. Kapanışta bekleyen yazmayı hemen
     * tamamlamak için {@link #flushAutoSave()} çağrılabilir.
     */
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

    /** Bekleyen birleştirilmiş (debounced) otomatik kayıt varsa hemen senkron olarak diske yazar. */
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

    /** Rengi ve notu ayarlar. İkisi de boşsa kayıt tamamen silinir. */
    public void set(long entryId, String color, String text) {
        String c = Objects.toString(color, "");
        String t = Objects.toString(text, "");
        if (c.isEmpty() && t.isEmpty()) {
            notes.remove(entryId);
        } else {
            notes.put(entryId, new Note(entryId, c, t));
        }
        changed();
    }

    /** Kayıt yoksa boş renk ve boş not içeren bir Note döner (null dönmez). */
    public Note get(long entryId) {
        Note n = notes.get(entryId);
        return n != null ? n : new Note(entryId, "", "");
    }

    public void remove(long entryId) {
        notes.remove(entryId);
        changed();
    }

    private void changed() {
        hooks.forEach(Runnable::run);
    }

    /** Dosyadan yükler; dosya yoksa ya da okunamıyorsa boş döner, bozuk satırlar atlanır. */
    public static Annotations loadOrCreate(Path file) {
        Annotations a = new Annotations();
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    String[] parts = line.split("\t", 3);
                    if (parts.length < 3) {
                        continue;
                    }
                    try {
                        long id = Long.parseLong(parts[0]);
                        a.notes.put(id, new Note(id, unescape(parts[1]), unescape(parts[2])));
                    } catch (NumberFormatException ex) {
                        // bozuk satır atlanır
                    }
                }
            } catch (IOException e) {
                // okunamadı, boş başla
            }
        }
        return a;
    }

    /** Kayıtları dosyaya yazar (en-iyi-çaba; hata yalnızca loglanır). */
    public synchronized void save(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            List<String> lines = notes.values().stream()
                    .sorted(Comparator.comparingLong(Note::entryId))
                    .map(n -> n.entryId() + "\t" + escape(n.color()) + "\t" + escape(n.text()))
                    .toList();
            TextLines.write(file, lines);
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(Annotations.class).warn("Could not save {}", file, e);
        }
    }

    /** Ters eğik çizgi, TAB ve satır sonlarını tek satırlık kayıt için kaçışlar. */
    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String unescape(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                out.append(switch (next) {
                    case 't' -> '\t';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case '\\' -> '\\';
                    default -> next;
                });
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
