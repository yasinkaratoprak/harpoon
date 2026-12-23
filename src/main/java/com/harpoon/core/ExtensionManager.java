package com.harpoon.core;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Çalışma anında {@link ScriptCompiler} ile derlenip yüklenen eklentileri yönetir: yükleme/kaldırma/
 * etkinleştirme, proxy'den geçen istek/yanıt/WebSocket çerçevelerine eklenme sırasıyla uygulanmaları,
 * projenin {@code extensions.json} manifest'i ve yetenek (capability) onayları.
 *
 * <p>Yürütme sözleşmesi (bkz. {@link HarpoonExtensionV2}): her eklentinin hook'ları kendi sınırlı
 * {@link HookExecutor} havuzunda, çağrı başına süre sınırıyla çalışır; ağ event-loop iş parçacıkları eklenti
 * kodunu hiç çalıştırmaz. Geç kalan, istisna fırlatan ya da {@code null} dönen hook atlanır ve orijinal baytlar
 * değişmeden geçer (fail-open). Hook kendi kopyasını alır, döndürdüğü dizi kopyalanır.
 *
 * <p>Hata gözlemi ve karantina: her hata (zaman aşımı dahil) {@link ExtensionHealth} halkasına hook, süre ve akış
 * kimliğiyle, ayrıca tanı günlüğüne yazılır. {@link #DEFAULT_AUTO_DISABLE_THRESHOLD} (veya kurucuya verilen
 * eşik) kadar ARDIŞIK hatadan sonra eklenti karantinaya alınır (devre dışı); aynı hook'un başarılı bir çağrısı sayacı sıfırlar;
 * {@link #setEnabled} ile yeniden etkinleştirmek sayacı ve karantinayı sıfırlar.
 *
 * <p>Manifest: bir proje dosyasıyla kurulduğunda ({@link #ExtensionManager(Path)}) her yükleme, etkinleştirme,
 * onay ve ayar değişikliği {@code extensions.json}'a yazılır. {@link #restore} yeniden açılışta dosyaları
 * yükler; SHA-256'sı değişmiş bir kaynak YÜKLENMEZ ve {@link State#CHANGED_ON_DISK} olarak kalır, kullanıcı
 * {@link #reapprove} diyene kadar.
 *
 * <p>ÖNEMLİ GÜVEN SINIRI: eklentiler sandbox'sız çalışır; yetenek onayları Harpoon API'sinin bir izin
 * düzenidir, bir izolasyon mekanizması DEĞİLDİR.
 */
public final class ExtensionManager implements AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ExtensionManager.class);
    private static final Logger EXT_LOG = LoggerFactory.getLogger("harpoon.extensions");
    /** Aynı eklentinin hatalarından en fazla bu kadarı tanı günlüğüne tek tek yazılır, sonra her 100.'su. */
    private static final int LOGGED_FAILURES = 20;
    private static final long INIT_DEADLINE_MS = 2_000;

    /** Varsayılan: bu kadar ardışık hatadan sonra eklenti karantinaya alınır. */
    public static final int DEFAULT_AUTO_DISABLE_THRESHOLD = 5;

    /** Yüklenmiş tek bir eklentinin anlık durumu. {@code instance} 2. sürüm eklentilerde {@code null}'dır. */
    public record Loaded(String name, Path sourceFile, HarpoonExtension instance, boolean enabled) {}

    public enum State { RUNNING, DISABLED, QUARANTINED, CHANGED_ON_DISK, NEEDS_APPROVAL, MISSING, FAILED_TO_LOAD }

    /** Extensions sekmesi için her şey: yüklü eklentiler ve manifest'te olup yüklenmemiş girdiler. */
    public record Info(String name, Path sourceFile, int apiVersion, State state, Set<ExtensionContext.Capability> requested,
                       Set<ExtensionContext.Capability> approved, String manifestStatus, String lastError,
                       HookExecutor.Metrics metrics) {
    }

    /** Yüklü bir eklentinin çalışma zamanı durumu. */
    private final class Slot {
        final String name;
        final Path source;
        final String sha256;
        final HarpoonExtensionV2 ext;
        final HarpoonExtension legacy;
        final int apiVersion;
        final ExtensionHealth health = new ExtensionHealth();
        final HookExecutor executor;
        final Set<ExtensionContext.Capability> requested;
        final Set<ExtensionContext.Capability> approved = Collections.synchronizedSet(EnumSet.noneOf(ExtensionContext.Capability.class));
        final Map<String, String> settings = Collections.synchronizedMap(new LinkedHashMap<>());
        final AtomicLong loggedFailures = new AtomicLong();
        volatile boolean enabled;

        Slot(String name, Path source, String sha256, HarpoonExtensionV2 ext, HarpoonExtension legacy, boolean enabled) {
            this.name = name;
            this.source = source;
            this.sha256 = sha256;
            this.ext = ext;
            this.legacy = legacy;
            this.apiVersion = legacy != null ? 1 : HarpoonExtensionV2.API_VERSION;
            this.executor = new HookExecutor(name);
            Set<ExtensionContext.Capability> req;
            try {
                req = legacy != null || ext.requestedCapabilities() == null ? Set.of() : Set.copyOf(ext.requestedCapabilities());
            } catch (RuntimeException | LinkageError e) {
                req = Set.of();
            }
            this.requested = req;
            this.enabled = enabled;
        }

        ExtensionContext context(ExtensionContext.Flow flow) {
            return new Context(this, flow);
        }
    }

    /** Hook çağrısı başına bağlam: akış + eklentiye ait günlük, ayarlar ve onaylı yetenekler. */
    private final class Context implements ExtensionContext, ExtensionContext.Logger, ExtensionContext.Settings {
        private final Slot slot;
        private final Flow flow;

        Context(Slot slot, Flow flow) {
            this.slot = slot;
            this.flow = flow;
        }

        @Override
        public Flow flow() {
            return flow;
        }

        @Override
        public ExtensionContext.Logger log() {
            return this;
        }

        @Override
        public Settings settings() {
            return this;
        }

        @Override
        public boolean isApproved(Capability capability) {
            return slot.approved.contains(capability);
        }

        @Override
        public IssueSink issues() {
            require(Capability.ADD_ISSUE);
            return (severity, title, detail) -> {
                require(Capability.ADD_ISSUE);
                Consumer<Issue> sink = issueSink;
                if (sink != null) {
                    String host = flow == null ? "" : flow.host();
                    String path = flow == null || flow.path().isEmpty() ? "/" : flow.path();
                    sink.accept(new Issue(severity == null ? Severity.INFO : severity,
                            "[" + slot.name + "] " + (title == null ? "" : title), detail == null ? "" : detail, host, path));
                }
            };
        }

        @Override
        public ScopeView scope() {
            require(Capability.READ_SCOPE);
            Scope s = scope;
            return host -> s != null && s.contains(host);
        }

        private void require(Capability c) {
            if (!slot.approved.contains(c)) {
                throw new CapabilityDeniedException(c);
            }
        }

        // ---- Logger ----

        @Override
        public void info(String message) {
            EXT_LOG.info("[{}] {}", slot.name, message);
        }

        @Override
        public void warn(String message) {
            EXT_LOG.warn("[{}] {}", slot.name, message);
        }

        @Override
        public void error(String message, Throwable t) {
            EXT_LOG.error("[" + slot.name + "] " + message, t);
        }

        // ---- Settings ----

        @Override
        public String get(String key) {
            return slot.settings.get(key);
        }

        @Override
        public void put(String key, String value) {
            if (key == null || key.isBlank() || key.length() > 200) {
                throw new IllegalArgumentException("setting keys are 1 to 200 characters");
            }
            synchronized (slot.settings) {
                if (value == null) {
                    slot.settings.remove(key);
                } else {
                    if (value.length() > MAX_VALUE_LENGTH) {
                        throw new IllegalArgumentException("setting values are at most " + MAX_VALUE_LENGTH + " characters");
                    }
                    if (!slot.settings.containsKey(key) && slot.settings.size() >= MAX_KEYS) {
                        throw new IllegalArgumentException("at most " + MAX_KEYS + " settings per extension");
                    }
                    slot.settings.put(key, value);
                }
            }
            persist();
        }

        @Override
        public Map<String, String> all() {
            synchronized (slot.settings) {
                return Map.copyOf(slot.settings);
            }
        }
    }

    private final List<Slot> slots = new CopyOnWriteArrayList<>();
    /** Manifest'te olup yüklenemeyen/yüklenmeyen girdiler (değişmiş, eksik ya da derlenemeyen) ve nedenleri. */
    private final Map<String, ExtensionManifest.Entry> unloaded = Collections.synchronizedMap(new LinkedHashMap<>());
    private final Map<String, State> unloadedState = new java.util.concurrent.ConcurrentHashMap<>();
    private final Map<String, String> unloadedReason = new java.util.concurrent.ConcurrentHashMap<>();
    /** Entries {@link #restore} has read but not handled yet; a manifest written meanwhile must still list them. */
    private final Map<String, ExtensionManifest.Entry> restoring = Collections.synchronizedMap(new LinkedHashMap<>());
    /** Set by {@link #close} under the lock on {@link #slots}; nothing is started after that. */
    private boolean closed;
    private final Map<ExtensionHealth.Hook, Long> deadlines = Collections.synchronizedMap(new EnumMap<>(ExtensionHealth.Hook.class));
    private final int autoDisableThreshold;
    private final Path manifestFile;
    /** Bu bilgisayarda onaylanan (yol, SHA-256) çiftleri; proje klasörünün dışında tutulur. */
    private final ExtensionApprovals approvals;
    /** Kuyrukta bekleyen bir manifest yazımı var mı (yazımlar birleştirilir: en fazla bir tane bekler). */
    private final java.util.concurrent.atomic.AtomicBoolean writePending = new java.util.concurrent.atomic.AtomicBoolean();
    private final ExecutorService manifestWriter = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "harpoon-extensions-manifest");
        t.setDaemon(true);
        return t;
    });
    private volatile Consumer<Issue> issueSink;
    private volatile Scope scope;

    public ExtensionManager() {
        this(null, DEFAULT_AUTO_DISABLE_THRESHOLD);
    }

    /** @param autoDisableThreshold ardışık hata sayısı (≥ 1) bu değere ulaşınca eklenti karantinaya alınır */
    public ExtensionManager(int autoDisableThreshold) {
        this(null, autoDisableThreshold);
    }

    /** Projenin {@code extensions.json} dosyasıyla; {@link #restore} çağrılana kadar hiçbir şey yüklenmez. */
    public ExtensionManager(Path manifestFile) {
        this(manifestFile, DEFAULT_AUTO_DISABLE_THRESHOLD);
    }

    public ExtensionManager(Path manifestFile, int autoDisableThreshold) {
        this(manifestFile, autoDisableThreshold, ExtensionApprovals.processWide());
    }

    /**
     * @param approvals where "the owner of this computer approved this file" is kept (the app passes the owner-only
     *                  store in the Harpoon data folder); the project manifest alone never gets code compiled
     */
    public ExtensionManager(Path manifestFile, int autoDisableThreshold, ExtensionApprovals approvals) {
        this.approvals = approvals == null ? ExtensionApprovals.processWide() : approvals;
        if (autoDisableThreshold < 1) {
            throw new IllegalArgumentException("autoDisableThreshold must be >= 1: " + autoDisableThreshold);
        }
        this.autoDisableThreshold = autoDisableThreshold;
        this.manifestFile = manifestFile;
        for (ExtensionHealth.Hook h : ExtensionHealth.Hook.values()) {
            deadlines.put(h, HookExecutor.DEFAULT_DEADLINE_MS);
        }
    }

    public int autoDisableThreshold() {
        return autoDisableThreshold;
    }

    /** Hook başına süre sınırı (ms); varsayılan {@link HookExecutor#DEFAULT_DEADLINE_MS}. */
    public void setDeadline(ExtensionHealth.Hook hook, long millis) {
        deadlines.put(hook, Math.max(1, millis));
    }

    public long deadline(ExtensionHealth.Hook hook) {
        return deadlines.get(hook);
    }

    /** {@link ExtensionContext.Capability#ADD_ISSUE} ile eklenen bulguların gideceği yer (ör. Issues sekmesi). */
    public void setIssueSink(Consumer<Issue> sink) {
        this.issueSink = sink;
    }

    /** {@link ExtensionContext.Capability#READ_SCOPE} için. */
    public void setScope(Scope scope) {
        this.scope = scope;
    }

    // ---- yükleme / yaşam döngüsü ----

    /**
     * Verilen .java dosyasını derleyip yükler ve ETKİN olarak listeye ekler (kullanıcının "Load" eylemi). Aynı
     * isimde ya da aynı dosyadan yüklü bir eklenti varsa onu kapatıp yenisiyle değiştirir; yeni eklentinin hata kaydı sıfırdan başlar.
     * İstenen yetenekler, aynı dosyanın aynı içeriği daha önce onaylanmadıysa reddedilmiş olarak başlar.
     *
     * @throws Exception derleme/yükleme hatası; çağıran (ExtensionsTab) bunu yakalayıp gösterir
     */
    public void load(Path javaFile) throws Exception {
        byte[] source = Files.readAllBytes(javaFile);     // okunan baytlar hem hash'lenir hem derlenir
        String hash = sha256(source);
        ExtensionManifest.Entry previous = manifestEntryFor(javaFile);
        Map<String, String> settings = previous == null ? new LinkedHashMap<>() : new LinkedHashMap<>(previous.settings());
        for (Slot s : slots) {
            if (s.source != null && key(s.source).equals(key(javaFile))) {
                synchronized (s.settings) {
                    settings.putAll(s.settings);    // newer than the file, and there without a project too
                }
            }
        }
        Slot slot = compile(javaFile, source, hash, true);
        approvals.approve(javaFile, hash);                // kullanıcının "Load" eylemi bu bilgisayardaki onaydır
        if (previous != null && previous.sha256().equals(hash)) {
            slot.approved.addAll(previous.approved());
            slot.approved.retainAll(slot.requested);
        }
        slot.settings.putAll(settings);     // also after an edit; only the approvals belong to one version of the code
        unloaded.remove(key(javaFile));
        install(slot);
        persist();
    }

    /**
     * Derlenmeden, süreç içinde oluşturulmuş bir eklentiyi etkin olarak ekler (kaynak dosyası olmadığı için
     * manifest'e yazılmaz). Aynı yürütme sözleşmesi geçerlidir: kendi havuzu, süre sınırı, karantina.
     */
    public void register(HarpoonExtensionV2 ext) {
        install(new Slot(ext.name(), null, "", ext, ext instanceof HarpoonExtensionV2.Legacy l ? l.legacy() : null, true));
    }

    /** Eski (v1) bir eklentiyi adaptör üzerinden ekler. */
    public void register(HarpoonExtension legacy) {
        install(new Slot(legacy.name(), null, "", HarpoonExtensionV2.adapt(legacy), legacy, true));
    }

    /**
     * Projenin manifest'indeki eklentileri yükler. Kaynağı eksik ya da SHA-256'sı değişmiş girdiler YÜKLENMEZ
     * (sırasıyla {@link State#MISSING}, {@link State#CHANGED_ON_DISK}); derlenemeyenler {@link State#FAILED_TO_LOAD}
     * olarak kalır. Manifest proje klasörüyle birlikte gelen bir VERİDİR: içindeki hash yalnızca manifest ile
     * dosyanın birbirini tuttuğunu gösterir. Bu yüzden bir girdi ancak aynı yol ve hash BU BİLGİSAYARDA
     * onaylanmışsa ({@link ExtensionApprovals}) derlenir; aksi halde {@link State#NEEDS_APPROVAL} olarak bekler.
     * Onaylı ama devre dışı ({@code "enabled": false}) bir girdi de DERLENMEZ: sınıfı yüklenmez, static
     * başlatıcısı ve kurucusu çalışmaz. {@link State#DISABLED} (ya da manifest'te karantina nedeni varsa
     * {@link State#QUARANTINED}) olarak listelenir ve ancak {@link #setEnabled} ile etkinleştirilince derlenir.
     * Derleme saniyeler sürebilir: UI iş parçacığından çağırmayın ({@link #restoreInBackground}).
     */
    public void restore() {
        if (manifestFile == null) {
            return;
        }
        Map<ExtensionManifest.Entry, Path> entries = new LinkedHashMap<>();
        for (ExtensionManifest.Entry e : ExtensionManifest.read(manifestFile)) {
            try {
                Path file = Path.of(e.path());
                entries.put(e, file);
                restoring.put(key(file), e);
            } catch (java.nio.file.InvalidPathException ex) {
                LOGGER.warn("Extension manifest entry with an invalid path ignored: {}", ex.getMessage());
            }
        }
        for (Map.Entry<ExtensionManifest.Entry, Path> entry : entries.entrySet()) {
            restore(entry.getKey(), entry.getValue());
            restoring.remove(key(entry.getValue()));   // only now: it is in slots or unloaded
        }
    }

    private void restore(ExtensionManifest.Entry e, Path file) {
        byte[] source = approvedSource(e, file);
        if (source == null) {
            return;
        }
        if (!e.enabled()) {
            // Devre dışı eklentinin kodu, sahibi onu etkinleştirene kadar hiç çalışmaz (static başlatıcı dahil).
            String k = key(file);
            unloaded.put(k, e);
            unloadedState.put(k, e.quarantineReason() != null ? State.QUARANTINED : State.DISABLED);
            unloadedReason.put(k, "approved, SHA-256 " + abbreviate(e.sha256()) + "; not compiled until enabled");
            return;
        }
        try {
            Slot slot = compile(file, source, sha256(source), true);
            slot.approved.addAll(e.approved());
            slot.approved.retainAll(slot.requested);    // the manifest is project data: it cannot grant more
            slot.settings.putAll(e.settings());
            unloaded.remove(key(file));
            install(slot);
        } catch (Exception ex) {
            markUnloaded(e, State.FAILED_TO_LOAD, ex.getMessage() == null ? ex.toString() : ex.getMessage());
        }
    }

    /**
     * Girdinin dosyasını BİR KEZ okur ve derlenebilir olup olmadığını denetler: mutlak yol, dosya var, SHA-256
     * manifest'tekiyle aynı ve bu bilgisayarda onaylı. Uygunsa okunan baytları döner (derlenecek olan da bunlardır);
     * değilse girdiyi uygun durumla yüklenmemiş olarak işaretler ve {@code null} döner.
     */
    private byte[] approvedSource(ExtensionManifest.Entry e, Path file) {
        if (!file.isAbsolute()) {
            // Göreli yol çalışma dizinine göre çözülürdü: kopyalanmış bir proje klasörü, kullanıcının
            // onaylamadığı bir dosyayı yükletebilirdi. Harpoon hep mutlak yol yazar; göreli olan yüklenmez.
            markUnloaded(e, State.FAILED_TO_LOAD, "manifest path is not absolute; add the file again with Load");
            return null;
        }
        if (!Files.isRegularFile(file)) {
            markUnloaded(e, State.MISSING, "source file not found");
            return null;
        }
        byte[] source;
        try {
            source = Files.readAllBytes(file);
        } catch (java.io.IOException ex) {
            markUnloaded(e, State.MISSING, "source file could not be read");
            return null;
        }
        String hash = sha256(source);
        if (!hash.equals(e.sha256())) {
            markUnloaded(e, State.CHANGED_ON_DISK, "source changed since it was approved; re-approve to load it");
            return null;
        }
        if (!approvals.isApproved(file, hash)) {
            // Başkasının hazırladığı (ya da arşivden dönen) bir proje klasörü: hiçbir şey derlenmez, çalışmaz.
            markUnloaded(e, State.NEEDS_APPROVAL, "not approved on this computer; review the file, then "
                    + "approve it to load it");
            return null;
        }
        return source;
    }

    /** {@link #restore} on a background thread; {@code done} runs afterwards (may be null). */
    public void restoreInBackground(Runnable done) {
        Thread t = new Thread(() -> {
            try {
                restore();
            } finally {
                if (done != null) {
                    done.run();
                }
            }
        }, "harpoon-extensions-restore");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Değişmiş (ya da önceden derlenemeyen) bir manifest girdisini kullanıcı onayıyla yeniden yükler: dosyanın
     * GÜNCEL içeriği derlenir, yeni hash kaydedilir ve etkinleştirilir. Yetenek onayları kod değiştiği için
     * yeniden verilmelidir (sıfırlanır).
     */
    public void reapprove(String name) throws Exception {
        ExtensionManifest.Entry e = unloadedByName(name);
        if (e == null) {
            throw new IllegalArgumentException("No extension waiting for approval: " + name);
        }
        Path file = Path.of(e.path());
        if (!file.isAbsolute()) {
            throw new IllegalArgumentException("The manifest path \"" + e.path() + "\" is not absolute. Remove this "
                    + "entry and add the file again with Load.");
        }
        byte[] source = Files.readAllBytes(file);
        String hash = sha256(source);
        Slot slot = compile(file, source, hash, true);
        approvals.approve(file, hash);
        slot.settings.putAll(e.settings());
        unloaded.remove(key(file));
        unloadedState.remove(key(file));
        unloadedReason.remove(key(file));
        install(slot);
        persist();
    }

    /** İsmi verilen eklentiyi (ya da yüklenmemiş manifest girdisini) kaldırır; yoksa hiçbir şey yapmaz. */
    public void remove(String name) {
        for (Slot s : slots) {
            if (s.name.equals(name)) {
                slots.remove(s);
                shutdown(s);
            }
        }
        ExtensionManifest.Entry e = unloadedByName(name);
        if (e != null) {
            String k = key(Path.of(e.path()));
            unloaded.remove(k);
            unloadedState.remove(k);
            unloadedReason.remove(k);
        }
        persist();
    }

    /**
     * İsmi verilen eklentinin etkin/pasif durumunu değiştirir; yoksa hiçbir şey yapmaz. {@code enabled=true}
     * ardışık hata sayacını ve karantinayı sıfırlar (hata geçmişi kalır) ve {@code init} yeniden çağrılır.
     *
     * <p>Devre dışı açıldığı için hiç derlenmemiş bir manifest girdisinde {@code enabled=true} derleme demektir
     * (saniyeler sürebilir, UI iş parçacığından çağırmayın): dosya bir kez okunur, hash ve yerel onay yeniden
     * denetlenir, aynı baytlar derlenir ve eklenti onaylı yetenekleri ve ayarlarıyla etkin olarak kurulur.
     * Değişmiş ya da onaysız bir dosya yüklenmez; {@link State#CHANGED_ON_DISK} / {@link State#NEEDS_APPROVAL}
     * olarak kalır.
     */
    public void setEnabled(String name, boolean enabled) {
        Slot s = slot(name);
        if (s == null) {
            if (enabled) {
                enableUnloaded(name);
            }
            return;
        }
        if (enabled) {
            s.health.reset();
        }
        boolean was = s.enabled;
        s.enabled = enabled;
        if (enabled && !was) {
            init(s);
        }
        persist();
    }

    /** {@link #restore}'un derlemeden listelediği devre dışı / karantinadaki girdiyi yükler ve etkinleştirir. */
    private void enableUnloaded(String name) {
        ExtensionManifest.Entry e = unloadedByName(name);
        if (e == null) {
            return;
        }
        Path file = Path.of(e.path());
        String k = key(file);
        State st = unloadedState.get(k);
        if (st != State.DISABLED && st != State.QUARANTINED) {
            return;   // değişmiş, onaysız, eksik ya da derlenemeyen girdi: yalnızca reapprove() yükler
        }
        byte[] source = approvedSource(e, file);   // açılıştan beri değiştiyse burada CHANGED_ON_DISK olur
        if (source == null) {
            return;
        }
        try {
            Slot slot = compile(file, source, sha256(source), true);
            slot.approved.addAll(e.approved());
            slot.approved.retainAll(slot.requested);    // the manifest is project data: it cannot grant more
            slot.settings.putAll(e.settings());
            unloaded.remove(k);
            unloadedState.remove(k);
            unloadedReason.remove(k);
            install(slot);                         // yeni sağlık kaydı: karantina temizlenir, init çalışır
        } catch (Exception ex) {
            markUnloaded(e, State.FAILED_TO_LOAD, ex.getMessage() == null ? ex.toString() : ex.getMessage());
        }
        persist();
    }

    /** Onaylanan yetenekleri belirler (istenmeyenler yok sayılır). */
    public void approveCapabilities(String name, Set<ExtensionContext.Capability> capabilities) {
        Slot s = slot(name);
        if (s == null) {
            return;
        }
        synchronized (s.approved) {
            s.approved.clear();
            for (ExtensionContext.Capability c : capabilities) {
                if (s.requested.contains(c)) {
                    s.approved.add(c);
                }
            }
        }
        persist();
    }

    /** Anlık, değişmez bir kopya (yalnızca yüklü eklentiler, yükleme sırasıyla). */
    public List<Loaded> loaded() {
        List<Loaded> out = new ArrayList<>();
        for (Slot s : slots) {
            out.add(new Loaded(s.name, s.source, s.legacy, s.enabled));
        }
        return List.copyOf(out);
    }

    /** Yüklü eklentiler ve manifest'te bekleyen girdiler, Extensions sekmesi için. */
    public List<Info> infos() {
        List<Info> out = new ArrayList<>();
        for (Slot s : slots) {
            ExtensionHealth.Snapshot h = s.health.snapshot();
            State st = h.autoDisabled() ? State.QUARANTINED : s.enabled ? State.RUNNING : State.DISABLED;
            String manifest = s.source == null ? "in-process (not in manifest)"
                    : manifestFile == null ? "not saved (no project)" : "approved, SHA-256 " + abbreviate(s.sha256);
            String last = h.recent().isEmpty() ? "" : h.recent().get(0).hook().label() + ": " + h.recent().get(0).summary();
            out.add(new Info(s.name, s.source, s.apiVersion, st, s.requested, approvedCopy(s), manifest, last,
                    s.executor.metrics()));
        }
        synchronized (unloaded) {
            for (Map.Entry<String, ExtensionManifest.Entry> en : unloaded.entrySet()) {
                ExtensionManifest.Entry e = en.getValue();
                State st = unloadedState.getOrDefault(en.getKey(), State.FAILED_TO_LOAD);
                out.add(new Info(e.name().isEmpty() ? Path.of(e.path()).getFileName().toString() : e.name(), Path.of(e.path()),
                        e.apiVersion(), st, Set.of(), e.approved(), unloadedReason.getOrDefault(en.getKey(), ""), "",
                        HookExecutor.Metrics.empty()));
            }
        }
        return List.copyOf(out);
    }

    /** Eklentinin ayarlarının anlık kopyası (yoksa boş). */
    public Map<String, String> settings(String name) {
        Slot s = slot(name);
        if (s == null) {
            return Map.of();
        }
        synchronized (s.settings) {
            return Map.copyOf(s.settings);
        }
    }

    /** İsmi verilen eklentinin hata kaydının anlık görünümü; eklenti yoksa boş görünüm. */
    public ExtensionHealth.Snapshot health(String name) {
        Slot s = slot(name);
        if (s != null) {
            return s.health.snapshot();
        }
        // Derlenmeden listelenen karantinadaki girdi: Errors… penceresi ve banner manifest'teki nedeni görür.
        ExtensionManifest.Entry e = unloadedByName(name);
        if (e != null && e.quarantineReason() != null) {
            ExtensionHealth h = new ExtensionHealth();
            h.restoreQuarantine(e.quarantineReason());
            return h.snapshot();
        }
        return ExtensionHealth.Snapshot.empty();
    }

    // ---- hook uygulama ----

    /** Etkin eklentileri EKLENME SIRASIYLA {@code onRequest} ile uygular (çağıran iş parçacığı en fazla süre sınırı kadar bekler). */
    public byte[] applyRequest(byte[] wire) {
        return applyRequestAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.REQUEST), wire).join();
    }

    /** Etkin eklentileri EKLENME SIRASIYLA {@code onResponse} ile uygular. */
    public byte[] applyResponse(byte[] wire) {
        return applyResponseAsync(ExtensionContext.Flow.unknown(ExtensionContext.Direction.RESPONSE), wire).join();
    }

    /** Proxy yolu için: hiçbir iş parçacığını bloklamadan uygular; sonuç her zaman tamamlanır (fail-open). */
    public CompletableFuture<byte[]> applyRequestAsync(ExtensionContext.Flow flow, byte[] wire) {
        return chain(ExtensionHealth.Hook.REQUEST, flow, wire, null);
    }

    public CompletableFuture<byte[]> applyResponseAsync(ExtensionContext.Flow flow, byte[] wire) {
        return chain(ExtensionHealth.Hook.RESPONSE, flow, wire, null);
    }

    /** The result of a hook chain plus how many hooks were skipped (failed, timed out or were rejected). */
    public record Applied(byte[] wire, int skippedHooks) {
    }

    /** Like {@link #applyRequestAsync}, and also says how many hooks did not run to completion. */
    public CompletableFuture<Applied> applyRequestReporting(ExtensionContext.Flow flow, byte[] wire) {
        java.util.concurrent.atomic.AtomicInteger skipped = new java.util.concurrent.atomic.AtomicInteger();
        return chain(ExtensionHealth.Hook.REQUEST, flow, wire, null, skipped).thenApply(w -> new Applied(w, skipped.get()));
    }

    /** Etkin eklentileri WebSocket veri frame payload'una eklenme sırasıyla uygular. */
    public byte[] applyWebSocketFrame(long connectionId, String direction, String opcode, byte[] payload) {
        ExtensionContext.Direction d = "S2C".equals(direction)
                ? ExtensionContext.Direction.WS_SERVER_TO_CLIENT : ExtensionContext.Direction.WS_CLIENT_TO_SERVER;
        return applyWebSocketFrame(new ExtensionContext.Flow(d, "", 0, false, "", connectionId), opcode, payload);
    }

    /**
     * WebSocket köprüsü için. Çerçeve sırası korunmalı olduğundan çağıran bekler; ancak eklenti kodu kendi
     * havuzunda çalışır ve bekleme eklenti başına süre sınırıyla sınırlıdır.
     */
    public byte[] applyWebSocketFrame(ExtensionContext.Flow flow, String opcode, byte[] payload) {
        return chain(ExtensionHealth.Hook.WEBSOCKET, flow, payload, opcode).join();
    }

    /**
     * WebSocket köprüsünün kullandığı, hiçbir iş parçacığını bloklamayan sürüm: sonuç her zaman tamamlanır
     * (fail-open). Etkin eklenti yoksa dönen future zaten tamamlanmıştır. Çerçeve sırasını çağıran korur.
     */
    public CompletableFuture<byte[]> applyWebSocketFrameAsync(ExtensionContext.Flow flow, String opcode, byte[] payload) {
        return chain(ExtensionHealth.Hook.WEBSOCKET, flow, payload, opcode);
    }

    private CompletableFuture<byte[]> chain(ExtensionHealth.Hook hook, ExtensionContext.Flow flow, byte[] input, String opcode) {
        return chain(hook, flow, input, opcode, null);
    }

    private CompletableFuture<byte[]> chain(ExtensionHealth.Hook hook, ExtensionContext.Flow flow, byte[] input, String opcode,
                                            java.util.concurrent.atomic.AtomicInteger skipped) {
        if (input == null || input.length == 0 || slots.isEmpty()) {
            return CompletableFuture.completedFuture(input);
        }
        CompletableFuture<byte[]> current = CompletableFuture.completedFuture(input);
        boolean any = false;
        for (Slot s : slots) {
            if (s.enabled) {
                any = true;
                current = current.thenCompose(bytes -> call(s, hook, flow, bytes, opcode, skipped));
            }
        }
        return any ? current : CompletableFuture.completedFuture(input);
    }

    private CompletableFuture<byte[]> call(Slot s, ExtensionHealth.Hook hook, ExtensionContext.Flow flow, byte[] current, String opcode,
                                           java.util.concurrent.atomic.AtomicInteger skipped) {
        if (!s.enabled) {
            return CompletableFuture.completedFuture(current);   // zincir sırasında karantinaya alınmış olabilir
        }
        byte[] copy = current.clone();                           // copy in: eklenti orijinali asla görmez
        ExtensionContext ctx = s.context(flow);
        long deadline = deadlines.get(hook);
        return s.executor.<byte[]>submit(() -> switch (hook) {
            case REQUEST -> s.ext.onRequest(copy, ctx);
            case RESPONSE -> s.ext.onResponse(copy, ctx);
            case WEBSOCKET -> s.ext.onWebSocketFrame(opcode, copy, ctx);
            case INIT -> copy;   // init bayt hook'u değildir; buraya gelmez
        }, deadline).thenApply(o -> {
            if (skipped != null && o.kind() != HookExecutor.Kind.OK) {
                skipped.incrementAndGet();
            }
            return o;
        }).thenApply(o -> switch (o.kind()) {
            case OK -> {
                s.health.recordSuccess(hook);
                byte[] r = o.value();
                // null ya da içerik olarak aynı sonuç "değişiklik yok" demektir: orijinal referans korunur.
                yield r == null || Arrays.equals(r, current) ? current : r.clone();   // copy out
            }
            case TIMEOUT -> {
                failure(s, hook, new TimeoutException(hook.label() + " did not finish within " + deadline
                        + " ms; the original bytes were passed through"), o.millis(), flow, o.crowded());
                yield current;
            }
            case REJECTED -> {
                failure(s, hook, new RejectedExecutionException("hook queue is full (" + HookExecutor.QUEUE_CAPACITY
                        + " waiting); the original bytes were passed through"), o.millis(), flow, o.crowded());
                yield current;
            }
            case FAILED -> {
                failure(s, hook, o.error(), o.millis(), flow);
                yield current;
            }
        });
    }

    private void failure(Slot s, ExtensionHealth.Hook hook, Throwable t, long millis, ExtensionContext.Flow flow) {
        failure(s, hook, t, millis, flow, false);
    }

    /** @param crowded skipped only because the extension's workers were busy: never a reason to quarantine */
    private void failure(Slot s, ExtensionHealth.Hook hook, Throwable t, long millis, ExtensionContext.Flow flow,
                         boolean crowded) {
        long flowId = flow == null ? 0 : flow.correlationId();
        long n = s.loggedFailures.incrementAndGet();
        if (n <= LOGGED_FAILURES || n % 100 == 0) {
            LOGGER.warn("Extension \"" + s.name + "\" " + hook.label() + " failed after " + millis + " ms (flow "
                    + flowId + "): " + t, t);
        }
        if (crowded) {
            s.health.recordSkipped(hook, t, millis, flowId);
            return;
        }
        String quarantineReason = null;
        // One lock over both calls, so a reset between them cannot clear the reason being logged.
        synchronized (s.health) {
            if (s.health.recordFailure(hook, t, autoDisableThreshold, millis, flowId)) {
                s.enabled = false;
                quarantineReason = s.health.snapshot().autoDisableReason();
            }
        }
        if (quarantineReason != null) {
            LOGGER.warn("Extension \"{}\" quarantined: {}", LogSafe.of(s.name), LogSafe.of(quarantineReason));
            persist();
        }
    }

    // ---- iç yardımcılar ----

    private Slot compile(Path javaFile, byte[] source, String hash, boolean enabled) throws Exception {
        Object instance = ScriptCompiler.compileAndLoadAny(javaFile,
                new String(source, java.nio.charset.StandardCharsets.UTF_8));
        HarpoonExtension legacy = instance instanceof HarpoonExtension l ? l : null;
        HarpoonExtensionV2 ext = legacy != null ? HarpoonExtensionV2.adapt(legacy) : (HarpoonExtensionV2) instance;
        String name;
        try {
            name = ext.name();
        } catch (RuntimeException | LinkageError e) {
            name = instance.getClass().getSimpleName();
        }
        return new Slot(name == null || name.isBlank() ? instance.getClass().getSimpleName() : name,
                javaFile, hash, ext, legacy, enabled);
    }

    private void install(Slot slot) {
        for (Slot old : slots) {
            // The same file under a new name() is still the same extension: two versions must not run side by side.
            boolean sameFile = old.source != null && slot.source != null && key(old.source).equals(key(slot.source));
            if (old.name.equals(slot.name) || sameFile) {
                slots.remove(old);
                shutdown(old);
            }
        }
        synchronized (slots) {
            if (!closed) {
                slots.add(slot);
                if (slot.enabled) {
                    init(slot);
                }
                return;
            }
        }
        shutdown(slot);   // compiled while the project was being closed: release it instead of starting it
    }

    private void init(Slot s) {
        ExtensionContext ctx = s.context(null);
        s.executor.submit(() -> {
            s.ext.init(ctx);
            return null;
        }, INIT_DEADLINE_MS).thenAccept(o -> {
            if (o.kind() != HookExecutor.Kind.OK) {
                // Hata kaydına da girer: kullanıcı Errors… penceresinde görür (yalnızca günlükte kalmaz).
                Throwable t = o.error() != null ? o.error()
                        : new TimeoutException("init did not finish within " + INIT_DEADLINE_MS + " ms");
                failure(s, ExtensionHealth.Hook.INIT, t, o.millis(), null);
            }
        });
    }

    private void shutdown(Slot s) {
        s.executor.submit(() -> {
            s.ext.close();
            return null;
        }, INIT_DEADLINE_MS).whenComplete((o, e) -> s.executor.close());
    }

    private Slot slot(String name) {
        for (Slot s : slots) {
            if (s.name.equals(name)) {
                return s;
            }
        }
        return null;
    }

    private void markUnloaded(ExtensionManifest.Entry e, State state, String reason) {
        String k = key(Path.of(e.path()));
        unloaded.put(k, e);
        unloadedState.put(k, state);
        unloadedReason.put(k, reason);
        LOGGER.warn("Extension {} not loaded ({}): {}", e.path(), state, reason);
    }

    private ExtensionManifest.Entry unloadedByName(String name) {
        synchronized (unloaded) {
            for (ExtensionManifest.Entry e : unloaded.values()) {
                if (e.name().equals(name) || Path.of(e.path()).getFileName().toString().equals(name)) {
                    return e;
                }
            }
        }
        return null;
    }

    private ExtensionManifest.Entry manifestEntryFor(Path file) {
        if (manifestFile == null) {
            return null;
        }
        String k = key(file);
        for (ExtensionManifest.Entry e : ExtensionManifest.read(manifestFile)) {
            if (key(Path.of(e.path())).equals(k)) {
                return e;
            }
        }
        return null;
    }

    private static Set<ExtensionContext.Capability> approvedCopy(Slot s) {
        synchronized (s.approved) {
            return Set.copyOf(s.approved);
        }
    }

    private static String key(Path file) {
        return file.toAbsolutePath().normalize().toString();
    }

    private static String sha256(byte[] bytes) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String abbreviate(String sha) {
        return sha == null || sha.length() < 12 ? String.valueOf(sha) : sha.substring(0, 12) + "…";
    }

    /**
     * Manifest'i (proje dosyası varsa) arka planda yeniden yazar. Anlık görüntü yazıcı thread'inde, yazma anında
     * alınır: başka bir thread'de (ör. arka planda biten init) önceden alınmış eski bir görüntü sonradan kuyruğa
     * girip daha yeni bir değişikliğin (ör. setEnabled(false)) üzerine yazamaz.
     */
    private void persist() {
        if (manifestFile == null) {
            return;
        }
        if (!writePending.compareAndSet(false, true)) {
            return;   // bekleyen yazım, başladığında güncel durumu zaten alacak
        }
        try {
            manifestWriter.submit(() -> {
                writePending.set(false);   // görüntüden ÖNCE: bundan sonraki her değişiklik yeni bir yazım kuyruğa alır
                try {
                    ExtensionManifest.write(manifestFile, manifestEntries());
                } catch (Exception e) {
                    LOGGER.warn("Could not write {}: {}", manifestFile, e.toString());
                }
            });
        } catch (RejectedExecutionException ignored) {
            writePending.set(false);   // kapanıyor
        }
    }

    private List<ExtensionManifest.Entry> manifestEntries() {
        // Copied before the slots are read: restore() removes an entry here only after it was added there.
        Map<String, ExtensionManifest.Entry> pending;
        synchronized (restoring) {
            pending = new LinkedHashMap<>(restoring);
        }
        List<ExtensionManifest.Entry> entries = new ArrayList<>();
        for (Slot s : slots) {
            if (s.source == null) {
                continue;   // süreç içi kayıt: dosyası yok, manifest'e girmez
            }
            Map<String, String> settings;
            synchronized (s.settings) {
                settings = new LinkedHashMap<>(s.settings);
            }
            entries.add(new ExtensionManifest.Entry(s.name, key(s.source), s.sha256, s.enabled, approvedCopy(s),
                    s.apiVersion, settings, s.enabled ? null : s.health.snapshot().autoDisableReason()));
        }
        synchronized (unloaded) {
            entries.addAll(unloaded.values());
        }
        for (ExtensionManifest.Entry e : entries) {
            pending.remove(key(Path.of(e.path())));
        }
        entries.addAll(pending.values());
        return entries;
    }

    /** Bekleyen manifest yazımını bitirir (testler, kapanış). */
    public void flush() {
        try {
            manifestWriter.submit(() -> { }).get(10, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // best effort
        }
    }

    /** Manifest'i yazar, eklentilerin {@code close()}'unu çağırır ve iş parçacıklarını kapatır. */
    @Override
    public void close() {
        flush();
        synchronized (slots) {
            if (closed) {
                return;
            }
            closed = true;
        }
        for (Slot s : slots) {
            shutdown(s);
        }
        manifestWriter.shutdown();
    }
}
