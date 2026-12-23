package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.LoggerFactory;

/**
 * Projeye özel, adlandırılmış History filtre metinleri (ad -> filtre metni). Annotations ile aynı düz-metin
 * proje dosyası biçimini ({@code ad<TAB>metin}, kaçışlı) ve birleştirilmiş (debounced) arka plan kaydını
 * kullanır; thread-safe'tir. Adlar büyük/küçük harfe duyarsız tekildir: "API" ile "api" aynı kayıttır.
 * Yalnızca filtre metni saklanır; kapsam onay kutusu gibi diğer arayüz durumu kapsam dışıdır.
 */
public final class SavedFilters {

    public static final int MAX_NAME_LENGTH = 80;
    public static final int MAX_TEXT_LENGTH = 1_000;

    private static final long AUTO_SAVE_DEBOUNCE_MS = 150;
    private static final ScheduledExecutorService AUTO_SAVE_EXECUTOR =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "harpoon-savedfilters-autosave");
                t.setDaemon(true);
                return t;
            });

    /** Saklanan ad yazımıyla filtre metni. */
    public record Filter(String name, String text) {
    }

    private final Map<String, Filter> filters = new ConcurrentHashMap<>();
    private final Object autoSaveLock = new Object();
    private volatile Path autoSaveFile;
    private ScheduledFuture<?> pendingSave;

    /** Adı kırpar; boşsa, {@link #MAX_NAME_LENGTH}'ten uzunsa ya da kontrol karakteri içeriyorsa null döner. */
    public static String normalizeName(String name) {
        if (name == null) {
            return null;
        }
        String n = name.strip();
        if (n.isEmpty() || n.length() > MAX_NAME_LENGTH || n.chars().anyMatch(Character::isISOControl)) {
            return null;
        }
        return n;
    }

    /**
     * Filtre metnini History tablosunun kullandığı kırpmayla ({@code trim}) aynı biçimde hazırlar; boşsa ya da
     * {@link #MAX_TEXT_LENGTH}'ten uzunsa null döner. Böylece kayıtlı metin elle yazılanla aynı satırları gösterir.
     */
    public static String normalizeText(String text) {
        if (text == null) {
            return null;
        }
        String t = text.trim();
        return t.isEmpty() || t.length() > MAX_TEXT_LENGTH ? null : t;
    }

    /** Kayıtlı adlar, büyük/küçük harf gözetmeden alfabetik sırayla. */
    public List<String> names() {
        return sorted().stream().map(Filter::name).toList();
    }

    /** Adın (büyük/küçük harf gözetmeden) filtre metni; kayıt yoksa null. */
    public String get(String name) {
        Filter f = find(name);
        return f == null ? null : f.text();
    }

    /** Aynı ada sahip kayıtlı filtrenin saklanan yazımı (üzerine yazma uyarısı için); yoksa null. */
    public String nameOf(String name) {
        Filter f = find(name);
        return f == null ? null : f.name();
    }

    /** Filtreyi kaydeder; aynı ad varsa üzerine yazar. Ad ya da metin geçersizse {@code false} döner. */
    public boolean put(String name, String text) {
        String n = normalizeName(name);
        String t = normalizeText(text);
        if (n == null || t == null) {
            return false;
        }
        filters.put(key(n), new Filter(n, t));
        changed();
        return true;
    }

    /** Filtreyi siler; böyle bir kayıt yoksa {@code false} döner. */
    public boolean remove(String name) {
        String n = normalizeName(name);
        boolean removed = n != null && filters.remove(key(n)) != null;
        if (removed) {
            changed();
        }
        return removed;
    }

    /**
     * Değişiklikleri çağıran iş parçacığını (ör. JavaFX UI thread) bloklamadan, kısa bir birleştirme (debounce)
     * penceresiyle arka planda {@code file}'a yazar. Kapanışta bekleyen yazmayı hemen tamamlamak için
     * {@link #flushAutoSave()} çağrılabilir.
     */
    public void bindAutoSave(Path file) {
        if (file != null) {
            this.autoSaveFile = file;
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

    /**
     * Dosyayı sanal bir iş parçacığında okur ve otomatik kaydı bağlar; çağıranı (ör. JavaFX UI thread) bloklamaz.
     * Dosya yoksa ya da okunamıyorsa boş bir küme ile tamamlanır.
     */
    public static CompletableFuture<SavedFilters> openInBackground(Path file) {
        return CompletableFuture.supplyAsync(() -> {
            SavedFilters loaded = loadOrCreate(file);
            loaded.bindAutoSave(file);
            return loaded;
        }, task -> Thread.ofVirtual().name("harpoon-savedfilters-load").start(task));
    }

    /** Dosyadan yükler; dosya yoksa ya da okunamıyorsa boş döner, bozuk ya da geçersiz satırlar atlanır. */
    public static SavedFilters loadOrCreate(Path file) {
        SavedFilters s = new SavedFilters();
        if (file != null && Files.isReadable(file)) {
            try {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    String[] parts = line.split("\t", 2);
                    if (parts.length < 2) {
                        continue;
                    }
                    String name = normalizeName(unescape(parts[0]));
                    String text = normalizeText(unescape(parts[1]));
                    if (name != null && text != null) {
                        s.filters.put(key(name), new Filter(name, text));
                    }
                }
            } catch (IOException e) {
                // okunamadı, boş başla
            }
        }
        return s;
    }

    /** Kayıtları dosyaya yazar (en-iyi-çaba; hata yalnızca loglanır). */
    public synchronized void save(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            List<String> lines = sorted().stream()
                    .map(f -> escape(f.name()) + "\t" + escape(f.text()))
                    .toList();
            TextLines.write(file, lines);
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(SavedFilters.class).warn("Could not save {}", file, e);
        }
    }

    private void changed() {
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

    private Filter find(String name) {
        String n = normalizeName(name);
        return n == null ? null : filters.get(key(n));
    }

    private List<Filter> sorted() {
        return filters.values().stream()
                .sorted(Comparator.comparing((Filter f) -> key(f.name())).thenComparing(Filter::name))
                .toList();
    }

    private static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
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
