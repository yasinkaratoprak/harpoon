package com.harpoon.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.slf4j.LoggerFactory;

/**
 * Oturum yönetimi durumu: kayıtlı macro'lar ve bunları tetikleyen {@link SessionRule} listesi.
 * Thread-safe'tir. {@link Scope}/{@link RewriteRules} ile aynı kalıcılık desenini izler:
 * {@link #onChange(Runnable)}, {@link #loadOrCreate(Path)}, {@link #save(Path)}.
 *
 * <p>Dosya biçimi basit, satır-tabanlı ve TAB-ayrılmıştır; iki bölüm {@code ## MACROS} ve
 * {@code ## RULES} başlıklarıyla ayrılır. TAB/satır-sonu içerebilen alanlar
 * {@link RewriteRules} ile aynı kaçış yaklaşımıyla kaçışlanır. Her macro, "ad &lt;TAB&gt; adımSayısı"
 * başlığı ve onu izleyen adımSayısı kadar "şablon &lt;TAB&gt; regex &lt;TAB&gt; değişken" satırıyla yazılır.
 *
 * <p>OAuth2 token profilleri ({@link OAuth2TokenAcquirer}) varsa dosyanın EN BAŞINDA {@code ## OAUTH2} bölümünde
 * durur (eski sürümler bölüm başlığından önceki satırları yok saydığı için dosya geriye uyumlu kalır); profil
 * yoksa bölüm hiç yazılmaz, dosya eskisiyle bayt bayt aynıdır. İstemci sırrı ve refresh token bu dosyaya değil,
 * yanındaki sahip-yalnız {@value #SECRETS_FILE} dosyasına yazılır ({@link CertAuthority#writePrivate}).
 * Kurallar macro'yu da OAuth2 profilini de adıyla seçer ({@link #findAction}).
 */
public final class SessionRules {

    private final List<SessionRule> rules = new CopyOnWriteArrayList<>();
    private final List<Macro> macros = new CopyOnWriteArrayList<>();
    private final List<OAuth2TokenAcquirer> oauth2 = new CopyOnWriteArrayList<>();
    private volatile Runnable onChange = () -> { };

    public static final String SECRETS_FILE = "oauth2.secrets";

    /** The secrets file exists but could not be opened when the project was. */
    private volatile boolean secretsUnreadable;
    private static final String MACRO_HEADER = "## MACROS";
    private static final String RULE_HEADER = "## RULES";
    private static final String OAUTH2_HEADER = "## OAUTH2";

    /** İçerik her değiştiğinde (ekleme/çıkarma) çağrılacak kancayı ayarlar (ör. projeye kaydetmek için). */
    public void onChange(Runnable hook) {
        this.onChange = hook == null ? () -> { } : hook;
    }

    public void add(SessionRule r) {
        if (r != null) {
            rules.add(r);
            onChange.run();
        }
    }

    public void remove(SessionRule r) {
        if (rules.remove(r)) {
            onChange.run();
        }
    }

    public void add(Macro m) {
        if (m != null) {
            macros.removeIf(existing -> existing.name().equals(m.name()));
            macros.add(m);
            onChange.run();
        }
    }

    public void remove(Macro m) {
        if (macros.remove(m)) {
            onChange.run();
        }
    }

    /** Adds or replaces (same name) an OAuth2 token profile. */
    public void add(OAuth2TokenAcquirer a) {
        if (a != null) {
            oauth2.removeIf(existing -> existing.name().equals(a.name()));
            a.onRotate(() -> onChange.run()); // sunucu yeni refresh token verdiyse kalıcılaştır
            oauth2.add(a);
            onChange.run();
        }
    }

    public void remove(OAuth2TokenAcquirer a) {
        if (oauth2.remove(a)) {
            onChange.run();
        }
    }

    public List<OAuth2TokenAcquirer> oauth2() {
        return List.copyOf(oauth2);
    }

    public Optional<OAuth2TokenAcquirer> findOAuth2(String name) {
        if (name == null) {
            return Optional.empty();
        }
        return oauth2.stream().filter(a -> name.equals(a.name())).findFirst();
    }

    /** The macro or OAuth2 profile a rule names (a macro wins when both have the name). */
    public Optional<SessionAction> findAction(String name) {
        Optional<Macro> m = findMacro(name);
        if (m.isPresent()) {
            return Optional.of(m.get());
        }
        return findOAuth2(name).map(a -> a);
    }

    /** Kuralların anlık kopyası. */
    public List<SessionRule> rules() {
        return List.copyOf(rules);
    }

    /** Macro'ların anlık kopyası. */
    public List<Macro> macros() {
        return List.copyOf(macros);
    }

    /** Verilen isimdeki macro'yu döner (yoksa boş). */
    public Optional<Macro> findMacro(String name) {
        if (name == null) {
            return Optional.empty();
        }
        for (Macro m : macros) {
            if (name.equals(m.name())) {
                return Optional.of(m);
            }
        }
        return Optional.empty();
    }

    /** Proje klasöründeki dosyadan macro ve kuralları yükler; dosya yoksa/okunamazsa/bozuksa boş döner. */
    public static SessionRules loadOrCreate(Path file) {
        SessionRules sr = new SessionRules();
        if (file == null || !Files.isReadable(file)) {
            return sr;
        }
        Map<String, String[]> stored = readSecrets(file.resolveSibling(SECRETS_FILE));
        sr.secretsUnreadable = stored == null;
        Map<String, String[]> secrets = stored == null ? Map.of() : stored;
        try {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            int section = 0; // 0=yok, 1=macros, 2=rules, 3=oauth2
            int i = 0;
            while (i < lines.size()) {
                String line = lines.get(i);
                if (line.equals(MACRO_HEADER)) {
                    section = 1;
                    i++;
                    continue;
                }
                if (line.equals(RULE_HEADER)) {
                    section = 2;
                    i++;
                    continue;
                }
                if (line.equals(OAUTH2_HEADER)) {
                    section = 3;
                    i++;
                    continue;
                }
                if (line.isBlank()) {
                    i++;
                    continue;
                }
                if (section == 1) {
                    i = readMacro(sr, lines, i);
                } else if (section == 2) {
                    readRule(sr, line);
                    i++;
                } else if (section == 3) {
                    readOauth2(sr, line, secrets);
                    i++;
                } else {
                    i++; // bölüm başlığı gelmeden gelen satırları yok say
                }
            }
        } catch (IOException e) {
            // okunamadı, boş başla
        }
        return sr;
    }

    /** Bir macro başlığını ve onu izleyen adım satırlarını okur; bir sonraki işlenecek satır dizinini döner. */
    private static int readMacro(SessionRules sr, List<String> lines, int i) {
        String[] head = lines.get(i).split("\t", -1);
        String name = unescape(head[0]);
        int count = 0;
        if (head.length > 1) {
            try {
                count = Integer.parseInt(head[1].strip());
            } catch (NumberFormatException e) {
                count = 0;
            }
        }
        i++;
        List<Macro.Step> steps = new ArrayList<>();
        int k = 0;
        while (k < count && i < lines.size()) {
            String sl = lines.get(i);
            if (sl.equals(MACRO_HEADER) || sl.equals(RULE_HEADER)) {
                break; // bozuk sayaç: bölüm sınırını aşma
            }
            i++;
            k++;
            String[] parts = sl.split("\t", -1);
            if (parts.length < 3) {
                continue;
            }
            String tmpl = unescape(parts[0]);
            String rx = unescape(parts[1]);
            String var = unescape(parts[2]);
            steps.add(new Macro.Step(tmpl, rx.isEmpty() ? null : rx, var));
        }
        sr.macros.removeIf(existing -> existing.name().equals(name));
        sr.macros.add(new Macro(name, steps));
        return i;
    }

    private static void readRule(SessionRules sr, String line) {
        String[] p = line.split("\t", -1);
        if (p.length < 8) {
            return;
        }
        boolean enabled = Boolean.parseBoolean(p[0]);
        SessionRule.TriggerType tt = parseTrigger(p[1]);
        SessionRule.InjectTarget it = parseInject(p[6]);
        sr.rules.add(new SessionRule(enabled, tt, unescape(p[2]), unescape(p[3]),
                unescape(p[4]), unescape(p[5]), it, unescape(p[7])));
    }

    private static void readOauth2(SessionRules sr, String line, Map<String, String[]> secrets) {
        String[] p = line.split("\t", -1);
        if (p.length < 8) {
            return;
        }
        try {
            OAuth2TokenAcquirer.Config c = new OAuth2TokenAcquirer.Config(unescape(p[0]), unescape(p[1]),
                    parseEnum(OAuth2TokenAcquirer.Grant.class, p[2], OAuth2TokenAcquirer.Grant.CLIENT_CREDENTIALS),
                    unescape(p[3]), unescape(p[4]),
                    parseEnum(OAuth2TokenAcquirer.ClientAuth.class, p[5], OAuth2TokenAcquirer.ClientAuth.BASIC),
                    unescape(p[6]), Boolean.parseBoolean(p[7]));
            String[] sec = secrets.getOrDefault(c.name(), new String[2]);
            OAuth2TokenAcquirer a = new OAuth2TokenAcquirer(c, sec[0], sec[1]);
            a.onRotate(() -> sr.onChange.run());
            sr.oauth2.removeIf(existing -> existing.name().equals(c.name()));
            sr.oauth2.add(a);
        } catch (IllegalArgumentException e) {
            // bozuk profil satırı: atla
        }
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String s, E fallback) {
        try {
            return Enum.valueOf(type, LegacyNames.enumConstant(type, s));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    /** {@code name -> [clientSecret, refreshToken]}; missing or damaged file = none, {@code null} = no access. */
    private static Map<String, String[]> readSecrets(Path file) {
        Map<String, String[]> out = new LinkedHashMap<>();
        if (file == null || !Files.isRegularFile(file)) {
            return out;
        }
        try {
            JsonNode root = Json.parse(Files.readAllBytes(file));
            root.properties().forEach(e -> out.put(e.getKey(), new String[]{
                    e.getValue().path("clientSecret").asText(""),
                    e.getValue().hasNonNull("refreshToken") ? e.getValue().get("refreshToken").asText() : null}));
        } catch (IOException e) {
            LoggerFactory.getLogger(SessionRules.class).warn("{} could not be opened; it is left as it is", file, e);
            return null;
        } catch (RuntimeException e) {
            out.clear();
            PrivateFiles.keepDamaged(file, LoggerFactory.getLogger(SessionRules.class));
        }
        return out;
    }

    /** Macro ve kuralları proje klasöründeki dosyaya yazar (en-iyi-çaba; hata yalnızca loglanır). */
    public void save(Path file) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            List<String> lines = new ArrayList<>();
            Map<String, Map<String, String>> secrets = new LinkedHashMap<>();
            List<OAuth2TokenAcquirer> profiles = oauth2();
            if (!profiles.isEmpty()) {
                lines.add(OAUTH2_HEADER);
                for (OAuth2TokenAcquirer a : profiles) {
                    OAuth2TokenAcquirer.Config c = a.config();
                    lines.add(escape(c.name()) + "\t" + escape(c.tokenUrl()) + "\t" + c.grant().name() + "\t"
                            + escape(c.clientId()) + "\t" + escape(c.scope()) + "\t" + c.clientAuth().name() + "\t"
                            + escape(c.variable()) + "\t" + c.bearerPrefix());
                    Map<String, String> sec = new LinkedHashMap<>();
                    if (a.hasClientSecret()) {
                        sec.put("clientSecret", a.clientSecret());
                    }
                    if (a.refreshToken() != null) {
                        sec.put("refreshToken", a.refreshToken());
                    }
                    if (!sec.isEmpty()) {
                        secrets.put(c.name(), sec);
                    }
                }
            }
            lines.add(MACRO_HEADER);
            for (Macro m : macros()) {
                List<Macro.Step> steps = m.steps();
                lines.add(escape(m.name()) + "\t" + steps.size());
                for (Macro.Step s : steps) {
                    String rx = s.extractRegexOrNull() == null ? "" : s.extractRegexOrNull();
                    String var = s.variableName() == null ? "" : s.variableName();
                    lines.add(escape(s.requestTemplate()) + "\t" + escape(rx) + "\t" + escape(var));
                }
            }
            lines.add(RULE_HEADER);
            for (SessionRule r : rules()) {
                lines.add(r.isEnabled() + "\t" + r.triggerType().name() + "\t" + escape(r.triggerParam())
                        + "\t" + escape(r.hostPattern()) + "\t" + escape(r.macroName())
                        + "\t" + escape(r.extractedVariableName()) + "\t" + r.injectTarget().name()
                        + "\t" + escape(r.injectName()));
            }
            TextLines.write(file, lines);
            Path secretsFile = file.resolveSibling(SECRETS_FILE);
            if (secretsUnreadable) {
                return;     // it may be intact: what this session knows must not replace it
            }
            if (secrets.isEmpty()) {
                Files.deleteIfExists(secretsFile);
            } else {
                CertAuthority.writePrivate(secretsFile, Json.write(secrets).getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException e) {
            // the in-memory state stays authoritative
            LoggerFactory.getLogger(SessionRules.class).warn("Could not save {}", file, e);
        }
    }

    private static SessionRule.TriggerType parseTrigger(String s) {
        try {
            return SessionRule.TriggerType.valueOf(LegacyNames.enumConstant(SessionRule.TriggerType.class, s));
        } catch (IllegalArgumentException e) {
            return SessionRule.TriggerType.ALWAYS;
        }
    }

    private static SessionRule.InjectTarget parseInject(String s) {
        try {
            return SessionRule.InjectTarget.valueOf(LegacyNames.enumConstant(SessionRule.InjectTarget.class, s));
        } catch (IllegalArgumentException e) {
            return SessionRule.InjectTarget.HEADER;
        }
    }

    /** TAB/satır-sonu içerebilen metni tek satırlık kayıt için kaçışlar ({@link RewriteRules} ile aynı). */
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
