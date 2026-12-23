package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.LoggerFactory;

/**
 * Kullanıcının elle "kaydet" dediği, notlu istek/yanıt listesi. 
 * Geçmişten bağımsızdır ve proje klasöründe kalıcı tutulur. Thread-safe'tir.
 */
public final class Notebook {

    private static final String BLOCK = "===SAVED===";
    private static final long AUTO_SAVE_DEBOUNCE_MS = 150;
    private static final ScheduledExecutorService AUTO_SAVE_EXECUTOR =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "harpoon-notebook-autosave");
                t.setDaemon(true);
                return t;
            });

    public record Saved(long id, String title, String note, Entry entry) {
    }

    private final List<Saved> items = new CopyOnWriteArrayList<>();
    private final AtomicLong nextId = new AtomicLong(1);
    private final List<Runnable> hooks = new CopyOnWriteArrayList<>();
    private final Object autoSaveLock = new Object();
    private volatile Path autoSaveFile;
    private ScheduledFuture<?> pendingSave;

    /** Değişiklik (ekleme, silme, not) sonrası çağrılacak kancayı ekler. */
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

    /** Yeni kayıt ekler; id'yi kendisi atar ve eklenen kaydı döner. */
    public Saved add(String title, String note, Entry entry) {
        Saved saved = new Saved(nextId.getAndIncrement(), title, note, entry);
        items.add(saved);
        changed();
        return saved;
    }

    public void remove(long id) {
        if (items.removeIf(s -> s.id() == id)) {
            changed();
        }
    }

    public void updateNote(long id, String newNote) {
        items.replaceAll(s -> s.id() == id ? new Saved(s.id(), s.title(), newNote, s.entry()) : s);
        changed();
    }

    public void updateTitleAndNote(long id, String newTitle, String newNote) {
        items.replaceAll(s -> {
            if (s.id() != id) {
                return s;
            }
            String cleanTitle = (newTitle == null || newTitle.isBlank()) ? s.title() : newTitle.trim();
            return new Saved(s.id(), cleanTitle, newNote, s.entry());
        });
        changed();
    }

    /** Kayıtların anlık kopyası. */
    public List<Saved> all() {
        return List.copyOf(items);
    }

    private void changed() {
        hooks.forEach(Runnable::run);
    }

    /** Dosyadan yükler; dosya yoksa ya da okunamıyorsa boş döner, bozuk bloklar atlanır. */
    public static Notebook loadOrCreate(Path file) {
        Notebook o = new Notebook();
        if (file != null && Files.isReadable(file)) {
            try {
                Map<String, String> block = null;
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (line.equals(BLOCK)) {
                        if (block != null) {
                            o.restore(block);
                        }
                        block = new HashMap<>();
                    } else if (block != null) {
                        int eq = line.indexOf('=');
                        if (eq > 0) {
                            block.put(line.substring(0, eq), line.substring(eq + 1));
                        }
                    }
                }
                if (block != null) {
                    o.restore(block);
                }
            } catch (IOException e) {
                // okunamadı, boş başla
            }
        }
        long max = o.items.stream().mapToLong(Saved::id).max().orElse(0);
        o.nextId.set(max + 1);
        return o;
    }

    /** Kayıtları dosyaya yazar (en-iyi-çaba; hata yalnızca loglanır). */
    public synchronized void save(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            List<String> lines = new ArrayList<>();
            for (Saved s : items) {
                Entry entry = s.entry();
                lines.add(BLOCK);
                lines.add("id=" + s.id());
                lines.add("title=" + escape(s.title()));
                lines.add("note=" + escape(s.note()));
                lines.add("entryId=" + entry.id());
                lines.add("time=" + entry.timeMillis());
                lines.add("host=" + escape(entry.host()));
                lines.add("port=" + entry.port());
                lines.add("tls=" + entry.tls());
                lines.add("method=" + escape(entry.method()));
                lines.add("path=" + escape(entry.path()));
                lines.add("status=" + entry.status());
                lines.add("duration=" + entry.durationMillis());
                if (entry.request() != null) {
                    lines.add("requestBase64=" + Base64.getEncoder().encodeToString(entry.request()));
                }
                if (entry.response() != null) {
                    lines.add("responseBase64=" + Base64.getEncoder().encodeToString(entry.response()));
                }
            }
            TextLines.write(file, lines);
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(Notebook.class).warn("Could not save {}", file, e);
        }
    }

    /** Bir blok anahtar-değer haritasından kaydı geri kurar; eksik ya da bozuk blok atlanır. */
    private void restore(Map<String, String> m) {
        try {
            Entry entry = new Entry(
                    Long.parseLong(m.get("entryId")),
                    Long.parseLong(m.get("time")),
                    Boolean.parseBoolean(m.get("tls")),
                    unescape(m.get("host")),
                    Integer.parseInt(m.get("port")),
                    unescape(m.get("method")),
                    unescape(m.get("path")),
                    Integer.parseInt(m.get("status")),
                    decode(m.get("requestBase64")),
                    decode(m.get("responseBase64")),
                    Long.parseLong(m.get("duration")));
            items.add(new Saved(Long.parseLong(m.get("id")), unescape(m.get("title")), unescape(m.get("note")), entry));
        } catch (RuntimeException ex) {
            // eksik ya da bozuk blok atlanır
        }
    }

    private static byte[] decode(String s) {
        return s == null ? null : Base64.getDecoder().decode(s);
    }

    /** Ters eğik çizgi, TAB ve satır sonlarını tek satırlık kayıt için kaçışlar (null boş metin sayılır). */
    private static String escape(String s) {
        return Objects.toString(s, "").replace("\\", "\\\\").replace("\t", "\\t")
                .replace("\n", "\\n").replace("\r", "\\r");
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
